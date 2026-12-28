#include <fcntl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <liburing.h>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <condition_variable>
#include <list>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include "dir_notify.hpp"
#include "file_io_internal.hpp"
#include "fs.hpp"
#include "console.hpp"
#include "boot.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "ntsync.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {

bool event_signal(u64 event) {
    if (!event) return false;
    NTSTATUS es;
    if (auto ev = ref_as<Event>(event & ~1ull, ObjType::Event, es)) {
        if (ev->sync_fd >= 0) ntsync::event_set(ev->sync_fd);
        return true;
    }
    return false;
}

void complete_plain(u64 event, u64 iosb, NTSTATUS s, u64 info) {
    put_iosb(iosb, s, info);
    event_signal(event);
}

struct PendingOp;
struct FileIoState {
    std::condition_variable drained;
    std::mutex mu;
    std::list<std::shared_ptr<PendingOp>> pending;
};

struct PendingOp : std::enable_shared_from_this<PendingOp> {
    std::shared_ptr<File> file;
    std::weak_ptr<FileIoState> state;
    u64 event_raw = 0, apc_routine = 0, apc_context = 0, iosb = 0;
    u64 iocp_port = 0, iocp_key = 0, pid = 0, auth = 0;
    u64 buf = 0;
    u32 len = 0;
    u64 issuer = 0;
    Thread* owner = nullptr;
    bool writing = false;
    u32 transferred = 0;
    std::shared_ptr<Event> event_obj;
    std::shared_ptr<Thread> apc_thread;
    std::mutex mu;
    enum class Phase { Pending, Cancelling, Completing };
    Phase phase = Phase::Pending; // protected by mu, independent of ring membership
    bool in_ring = false; // protected by IoRing::sq
    u64 offset = 0;
    std::unique_ptr<SocketMessage> message;
    int range_fd = -1;
    std::shared_ptr<DirectoryWatch> watch;

    // Pending requests outlive the submitting syscall. Charge their pins
    // to the process so abrupt exit also drops them via release_all().
    NTSTATUS pin_io() {
        auto status = client().acquire_object(file->server_obj);
        if (!ok(status) || !event_obj) return status;
        status = client().acquire_object(event_obj->server_obj);
        if (!ok(status) && file->server_obj) client().release_object(file->server_obj);
        return status;
    }
    void unpin_io() {
        if (file->server_obj) client().release_object(file->server_obj);
        if (event_obj && event_obj->server_obj) client().release_object(event_obj->server_obj);
    }
    ~PendingOp() { if (range_fd >= 0) ::close(range_fd); }
};

static void post_iocp_direct(u64 server_obj, u64 key, u64 context, NTSTATUS status, u64 info) {
    if (!server_obj) return;
    client().post_completion(server_obj, CompletionPacket{key, context, {status, info}});
}

// Called with File::mu held. The caller releases the request reference after posting.
static NTSTATUS pin_completion(File& file, u64& port, u64& key) {
    if (transferable(file)) return client().file_completion(file.server_obj, 0, port, key);
    if (!file.completion_port) return st::SUCCESS;
    port = file.completion_port->server_obj;
    key = file.completion_key;
    return client().acquire_object(port);
}

static void post_iocp_background(u64 server_obj, u64 key, u64 context, NTSTATUS status, u64 info,
                                 u64 pid, u64 auth) {
    if (!server_obj) return;
    auto& c = client();
    NTSTATUS as = c.attach_factory(pid, auth);
    if (ok(as)) {
        c.post_completion(server_obj, CompletionPacket{key, context, {status, info}});
        c.release_object(server_obj);
    }
    c.disconnect();
}

void complete_io(const std::shared_ptr<File>& f, u64 event_raw, u64 apc_routine, u64 apc_context,
                 u64 iosb, NTSTATUS status, u64 info, bool async_handle) {
    u64 port = 0, key = 0;
    // A successful inline request can be handled by the issuer instead of the
    // port. Requests returned as STATUS_PENDING still post in finish_pending.
    u32 modes = f->notification_modes.load();
    bool skip_port = ok(status) && (modes & File::skip_port_on_success);
    if (async_handle && !skip_port && !apc_routine && apc_context && !(event_raw & 1)) {
        std::lock_guard lk(f->mu);
        if (!ok(pin_completion(*f, port, key))) port = 0;
    }
    put_iosb(iosb, status, info);
    if (event_raw) event_signal(event_raw);
    if (f->sync_fd >= 0 && !(modes & File::skip_handle_event)) ntsync::event_set(f->sync_fd);
    if (apc_routine && ok(status)) {
        if (auto th = thread_ref())
            enqueue_apc(*th, UserApc{apc_routine, apc_context, iosb, 0});
    }
    if (port) {
        post_iocp_direct(port, key, apc_context, status, info);
        client().release_object(port);
    }
}

static void finish_pending(const std::shared_ptr<PendingOp>& op, NTSTATUS status, u64 info) {
    auto& f = op->file;
    // Once the final CQE wins, a reused OVERLAPPED must not match this
    // request again. Close still waits for notification before releasing IOCP.
    {
        std::lock_guard lk(op->mu);
        op->phase = PendingOp::Phase::Completing;
    }
    // Retire the pins before waking a waiter that can immediately query.
    if (f->server_obj || (op->event_obj && op->event_obj->server_obj)) {
        auto& c = client();
        if (ok(c.attach_factory(op->pid, op->auth))) op->unpin_io();
        c.disconnect();
    }
    put_iosb(op->iosb, status, info);
    if (op->event_obj && op->event_obj->sync_fd >= 0) ntsync::event_set(op->event_obj->sync_fd);
    if (f->sync_fd >= 0 && !(f->notification_modes.load() & File::skip_handle_event))
        ntsync::event_set(f->sync_fd);
    if (op->apc_routine && op->apc_thread)
        enqueue_apc(*op->apc_thread, UserApc{op->apc_routine, op->apc_context, op->iosb, 0});
    if (op->iocp_port)
        post_iocp_background(op->iocp_port, op->iocp_key, op->apc_context, status, info, op->pid, op->auth);
    if (auto st = op->state.lock()) {
        std::lock_guard lk(st->mu);
        st->pending.remove(op);
        // The issuer cannot leave rundown until we finish all guest access.
        auto& owner = *op->owner;
        std::lock_guard issuer_lock(owner.io_mu);
        owner.issued_io.remove(op.get());
        if (owner.issued_io.empty()) owner.io_drained.notify_all();
        if (st->pending.empty()) st->drained.notify_all();
    }
}

// Each seqpacket carries a length and (for nonempty messages) a memfd.
// A fixed-size envelope avoids AF_UNIX's datagram size limit. MSG_PEEK
// duplicates the same open file description, so its offset is the unread
// cursor even across handle transfers. Leave it queued until the last byte
// so poll still sees a partially consumed message.
struct PipePacket {
    u32 length = 0;
    int fd = -1;
    ~PipePacket() { if (fd >= 0) ::close(fd); }

    NTSTATUS transfer(int socket, bool sending) {
        iovec io{&length, sizeof(length)};
        alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
        msghdr msg{};
        msg.msg_iov = &io;
        msg.msg_iovlen = 1;
        if (!sending || fd >= 0) {
            msg.msg_control = control;
            msg.msg_controllen = sizeof(control);
        }
        if (sending && fd >= 0) {
            auto* c = CMSG_FIRSTHDR(&msg);
            c->cmsg_level = SOL_SOCKET;
            c->cmsg_type = SCM_RIGHTS;
            c->cmsg_len = CMSG_LEN(sizeof(int));
            std::memcpy(CMSG_DATA(c), &fd, sizeof(fd));
        }
        ssize_t n;
        do {
            n = sending ? ::sendmsg(socket, &msg, MSG_DONTWAIT | MSG_NOSIGNAL)
                        : ::recvmsg(socket, &msg, MSG_PEEK | MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        } while (n < 0 && errno == EINTR);
        if (n < 0) return errno == EAGAIN ? st::PENDING : errno_status(errno);
        if (!n) return st::PIPE_BROKEN;
        if (!sending && length) {
            auto* c = CMSG_FIRSTHDR(&msg);
            if (!c || c->cmsg_type != SCM_RIGHTS) return st::INSUFFICIENT_RESOURCES;
            std::memcpy(&fd, CMSG_DATA(c), sizeof(fd));
        }
        return st::SUCCESS;
    }

    u32 remaining() const {
        return length ? length - static_cast<u32>(::lseek(fd, 0, SEEK_CUR)) : 0;
    }
};

static NTSTATUS pipe_message_try(File& f, u64 buf, u32 len, bool writing, u32& done) {
    PipePacket packet;
    if (writing) {
        packet.length = len;
        if (len) {
            packet.fd = ::memfd_create("pipe-message", MFD_CLOEXEC);
            if (packet.fd < 0) return errno_status(errno);
            for (u32 pos = 0; pos < len;) {
                ssize_t n = ::pwrite(packet.fd, gp<void>(buf + pos), len - pos, pos);
                if (n < 0 && errno == EINTR) continue;
                if (n < 0) return errno_status(errno);
                pos += n;
            }
        }
        NTSTATUS s = packet.transfer(f.fd, true);
        if (s == st::SUCCESS) done = len;
        return s;
    }
    std::lock_guard lk(f.mu);
    NTSTATUS s = packet.transfer(f.fd, false);
    if (s != st::SUCCESS) return s;
    u32 remaining = packet.remaining();
    while (done < std::min(len, remaining)) {
        ssize_t n = ::read(packet.fd, gp<void>(buf + done), std::min(len, remaining) - done);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return errno_status(errno);
        if (!n) return st::PIPE_BROKEN;
        done += n;
    }
    if (done < remaining) return f.pipe_read_message ? st::BUFFER_OVERFLOW : st::SUCCESS;
    ssize_t n;
    do n = ::recv(f.fd, nullptr, 0, MSG_DONTWAIT); while (n < 0 && errno == EINTR);
    return n < 0 ? errno_status(errno) : st::SUCCESS;
}

NTSTATUS pipe_peek(File& f, PipePeek& out, u32 capacity, u32& copied) {
    std::lock_guard lk(f.mu);
    out = {3, 0, 0, 0};  // FILE_PIPE_CONNECTED_STATE
    if (!f.pipe_message) {
        if (::ioctl(f.fd, FIONREAD, &out.available) < 0) return errno_status(errno);
        char probe;
        void* dest = capacity ? static_cast<void*>(&out + 1) : &probe;
        ssize_t n;
        do n = ::recv(f.fd, dest, capacity ? capacity : 1, MSG_PEEK | MSG_DONTWAIT);
        while (n < 0 && errno == EINTR);
        if (n < 0) return errno == EAGAIN ? st::SUCCESS : errno_status(errno);
        if (!n) return st::PIPE_BROKEN;
        copied = capacity ? n : 0;
        return st::SUCCESS;
    }
    // Walk the envelopes without removing them. Only the first message
    // contributes data, but PeekNamedPipe reports the total across all.
    int offset = 0;
    if (::setsockopt(f.fd, SOL_SOCKET, SO_PEEK_OFF, &offset, sizeof(offset))) return errno_status(errno);
    NTSTATUS status = st::SUCCESS;
    for (;;) {
        PipePacket packet;
        NTSTATUS s = packet.transfer(f.fd, false);
        if (s != st::SUCCESS) {
            if (s != st::PENDING && !(s == st::PIPE_BROKEN && out.messages)) status = s;
            break;
        }
        out.available += packet.remaining();
        if (out.messages++) continue;
        out.first_length = out.available;
        if (capacity && out.first_length) {
            ssize_t n;
            do n = ::pread(packet.fd, &out + 1, std::min(capacity, out.first_length), packet.length - out.first_length);
            while (n < 0 && errno == EINTR);
            if (n < 0) {
                status = errno_status(errno);
                break;
            }
            copied = n;
        }
        if (copied < out.first_length) status = st::BUFFER_OVERFLOW;
    }
    offset = -1;
    ::setsockopt(f.fd, SOL_SOCKET, SO_PEEK_OFF, &offset, sizeof(offset));
    return status;
}

// One ring and one completion consumer per host process. The file's pending
// list owns each request until its final CQE, including after ASYNC_CANCEL.
namespace {
class IoRing {
    io_uring ring{};
    std::mutex sq;
    bool ready = false;
    // Count submitted SQEs until their CQEs have been consumed, including
    // cancel acknowledgments. Reserve half the CQ for one cancel per request.
    unsigned outstanding = 0;
    // PendingOp pointers are aligned; odd CQE tags identify one-shot
    // socket event subscriptions without a guest IO_STATUS_BLOCK.
    u64 next_watch = 1;
    std::map<u64, std::function<void(int)>> watches;

    void flush() {
        // No SQPOLL: one producer at a time publishes exactly one SQE.
        // After publication the kernel may still consume it on a later enter;
        // never report a synchronous failure and free its guest buffers.
        while (io_uring_sq_ready(&ring)) {
            int n = io_uring_submit(&ring);
            if (n == -EINTR) continue;
            if (n == -EAGAIN || n == -EBUSY || !n) {
                std::this_thread::yield();
                continue;
            }
            if (n < 0) {
                LOG_WARN("[io] io_uring_submit failed: %s", strerror(-n));
                std::terminate();
            }
        }
    }

    io_uring_sqe* reserve(bool control = false) {
        if (!control && outstanding >= ring.cq.ring_entries / 2) return nullptr;
        auto* entry = io_uring_get_sqe(&ring);
        if (!entry) {
            flush();
            entry = io_uring_get_sqe(&ring);
        }
        if (!entry) std::terminate(); // impossible with a drained, serialized SQ
        ++outstanding;
        return entry;
    }

    NTSTATUS resubmit(PendingOp& op) {
        std::lock_guard lk(op.mu);
        if (op.phase == PendingOp::Phase::Cancelling) return st::CANCELLED;
        return submit(op) ? st::PENDING : st::INSUFFICIENT_RESOURCES;
    }

    void consume() {
        for (;;) {
            io_uring_cqe* cqe;
            int r = io_uring_wait_cqe(&ring, &cqe);
            if (r == -EINTR) continue;
            if (r < 0) std::terminate(); // outstanding guest buffers are still owned by the kernel
            auto* p = static_cast<PendingOp*>(io_uring_cqe_get_data(cqe));
            int result = cqe->res;
            io_uring_cqe_seen(&ring, cqe);
            std::unique_lock lk(sq);
            --outstanding;
            if (!p) continue; // cancellation acknowledgment, not the original completion
            u64 id = reinterpret_cast<u64>(p);
            if (id & 1) {
                auto watch = watches.extract(id);
                lk.unlock();
                if (watch && result >= 0) watch.mapped()(result);
                continue;
            }
            p->in_ring = false;
            lk.unlock();
            auto op = p->shared_from_this();
            NTSTATUS status = st::SUCCESS;
            if (result < 0) {
                if (op->message) status = socket_error(-result);
                else status = result == -ECANCELED ? st::CANCELLED : errno_status(-result);
                if (op->range_fd >= 0) {
                    auto& c = client();
                    if (ok(c.attach_factory(op->pid, op->auth)))
                        c.file_range(op->file->server_obj, RangeOp::Cancel, 0, 0, 0, op->offset);
                    c.disconnect();
                }
            } else if (op->watch) {
                status = op->watch->collect(op->buf, op->len, op->offset, op->transferred);
                if (status == st::PENDING) {
                    status = resubmit(*op);
                    if (status == st::PENDING) continue;
                }
            } else if (op->range_fd >= 0) {
                // POLLIN is a grant, not a byte count.
                status = st::SUCCESS;
            } else if (op->message && op->message->accepted) {
                auto& m = *op->message;
                auto accepted = std::move(m.accepted);
                m.accepted = nullptr;
                status = accepted(result, op->transferred);
                if (status == st::PENDING) {
                    status = resubmit(*op);
                    if (status == st::PENDING) continue;
                }
            } else if (op->message && op->message->connecting && !op->message->buffers.empty()) {
                // Keep one cancellation identity across connect and partial sends.
                auto& m = *op->message;
                auto& data = m.buffers.front();
                op->transferred += result;
                data.iov_base = static_cast<u8*>(data.iov_base) + result;
                data.iov_len -= result;
                if (m.sending && !result) status = socket_error(EPIPE);
                else if (data.iov_len) {
                    m.sending = true;
                    status = resubmit(*op);
                    if (status == st::PENDING) continue;
                }
            } else if (op->message && op->message->sending && !op->message->msg.msg_name) {
                op->transferred += result;
                if (op->message->advance_send(result)) {
                    status = result ? resubmit(*op) : socket_error(EPIPE);
                    if (status == st::PENDING) continue;
                }
            } else if (op->message && op->message->collect) {
                op->transferred = op->message->collect();
            } else if (op->message) {
                auto& d = *op->message;
                if (d.address_length) {
                    export_address(d.source, d.destination, d.msg.msg_namelen);
                    *d.address_length = d.msg.msg_namelen;
                }
                if (d.msg.msg_flags & MSG_TRUNC) status = st::BUFFER_OVERFLOW;
                op->transferred = result;
                if (d.attach) status = d.attach();
            } else if (op->file->pipe_message) {
                status = pipe_message_try(*op->file, op->buf, op->len, op->writing, op->transferred);
                if (status == st::PENDING) {
                    status = resubmit(*op);
                    if (status == st::PENDING) continue;
                }
            } else if (!result && op->len) {
                status = op->file->dev == File::Dev::Pipe ? st::PIPE_BROKEN : st::END_OF_FILE;
            } else {
                op->transferred += result;
                if (op->writing && op->transferred < op->len) {
                    status = resubmit(*op);
                    if (status == st::PENDING) continue;
                }
            }
            if (op->message && op->message->connected) op->message->connected(status);
            // Release the AcceptEx reservation before signaling completion.
            if (op->message && op->message->attach) op->message.reset();
            finish_pending(op, status, op->transferred);
        }
    }

public:
    IoRing() {
        io_uring_params params{};
        params.flags = IORING_SETUP_CQSIZE;
        params.cq_entries = 2048;
        int r = io_uring_queue_init_params(256, &ring, &params);
        if (r < 0) {
            LOG_INFO("[io] io_uring initialization failed: %s", strerror(-r));
            return;
        }
        try {
            std::thread(&IoRing::consume, this).detach();
            ready = true;
            LOG_INFO("[io] io_uring enabled");
        } catch (const std::system_error&) {
            io_uring_queue_exit(&ring);
        }
    }

    bool submit(PendingOp& op) {
        std::lock_guard lk(sq);
        if (!ready) return false;
        auto* entry = reserve();
        if (!entry) return false;
        auto fd = op.file->fd;
        auto* buf = gp<void>(op.buf + op.transferred);
        auto len = op.len - op.transferred;
        if (op.watch) {
            io_uring_prep_poll_add(entry, op.watch->fd, POLLIN);
        } else if (op.range_fd >= 0) {
            io_uring_prep_poll_add(entry, op.range_fd, POLLIN);
        } else if (op.message) {
            auto& m = *op.message;
            if (m.connect_target) fd = m.connect_target->fd;
            if (m.accepted_fd >= 0) fd = m.accepted_fd;
            if (m.connecting && !m.sending)
                io_uring_prep_connect(entry, fd, reinterpret_cast<sockaddr*>(&m.destination), m.peer_length);
            else if (m.accepted) io_uring_prep_accept(entry, fd, reinterpret_cast<sockaddr*>(&m.destination), &m.peer_length, SOCK_CLOEXEC);
            else if (m.poll_fd >= 0) io_uring_prep_poll_add(entry, m.poll_fd, POLLIN);
            else if (m.sending) io_uring_prep_sendmsg(entry, fd, &m.msg, MSG_NOSIGNAL);
            else io_uring_prep_recvmsg(entry, fd, &m.msg, m.flags);
        } else if (op.file->dev == File::Dev::Pipe) {
            if (op.file->pipe_message) io_uring_prep_poll_add(entry, fd, op.writing ? POLLOUT : POLLIN);
            else if (op.writing) io_uring_prep_send(entry, fd, buf, len, MSG_NOSIGNAL);
            else io_uring_prep_recv(entry, fd, buf, len, 0);
        } else if (op.writing) {
            io_uring_prep_write(entry, fd, buf, len, op.offset + op.transferred);
        } else {
            io_uring_prep_read(entry, fd, buf, len, op.offset);
        }
        io_uring_sqe_set_data(entry, &op);
        op.in_ring = true;
        flush();
        return true;
    }

    u64 watch(int fd, short mask, std::function<void(int)> notify) {
        std::lock_guard lk(sq);
        if (!ready) return 0;
        auto* entry = reserve();
        if (!entry) return 0;
        u64 id = next_watch;
        next_watch += 2;
        io_uring_prep_poll_add(entry, fd, mask);
        io_uring_sqe_set_data64(entry, id);
        flush();
        watches.emplace(id, std::move(notify));
        return id;
    }

    void unwatch(u64 id) {
        std::lock_guard lk(sq);
        if (!watches.erase(id)) return;
        auto* entry = reserve(true);
        io_uring_prep_poll_remove(entry, id);
        io_uring_sqe_set_data(entry, nullptr);
        flush();
    }

    void cancel(PendingOp& op) {
        std::lock_guard lk(sq);
        // Between stages the cancelling phase prevents resubmission. Never send
        // a cancel for an already consumed tag that can be reused later.
        if (!op.in_ring) return;
        auto* entry = reserve(true);
        io_uring_prep_cancel(entry, &op, 0);
        io_uring_sqe_set_data(entry, nullptr);
        flush();
    }
};

IoRing& io_ring() {
    // Guest process teardown uses _exit; never destruct a live consumer.
    static auto* ring = new IoRing;
    return *ring;
}
}  // namespace

u64 watch_socket(int fd, short mask, std::function<void(int)> notify) {
    return io_ring().watch(fd, mask, std::move(notify));
}

void unwatch_socket(u64 id) {
    if (id) io_ring().unwatch(id);
}

static bool request_cancel(PendingOp& op) {
    std::lock_guard lk(op.mu);
    if (op.phase == PendingOp::Phase::Completing) return false;
    if (op.phase == PendingOp::Phase::Pending) {
        op.phase = PendingOp::Phase::Cancelling;
        io_ring().cancel(op);
    }
    return true;
}

void Thread::rundown_io() {
    std::unique_lock lk(io_mu);
    for (auto* op : issued_io) request_cancel(*op);
    // Include previously cancelled and completing requests, but never
    // wait for another issuer sharing the file.
    io_drained.wait(lk, [&] { return issued_io.empty(); });
}

NTSTATUS cancel_file_ops(File& f, u64 request, u64 issuer, bool closing) {
    std::shared_ptr<FileIoState> state;
    {
        std::lock_guard lk(f.mu);
        state = f.io_state;
    }
    if (!state) return st::NOT_FOUND;
    bool matched = false;
    std::unique_lock lk(state->mu);
    for (auto& op : state->pending) {
        if (issuer && op->issuer != issuer) continue;
        if (request && op->iosb != request) continue;
        if (request_cancel(*op)) matched = true;
    }
    // NtCancelIoFile[Ex] only requests cancellation. The original operation
    // retains all buffers and may still complete successfully. Last-close is
    // a lifetime barrier, including for previously requested cancellations.
    if (closing) state->drained.wait(lk, [&] { return state->pending.empty(); });
    return matched ? st::SUCCESS : st::NOT_FOUND;
}

static ssize_t pipe_read_try(int fd, u64 buf, u32 len, bool& again, NTSTATUS& err) {
    again = false;
    err = st::SUCCESS;
    if (!len) return 0;
    ssize_t n = ::recv(fd, gp<void>(buf), len, MSG_DONTWAIT);
    if (n >= 0) return n;
    if (errno == ENOTSOCK) {
        pollfd p{fd, POLLIN, 0};
        int r = ::poll(&p, 1, 0);
        if (r == 0) {
            again = true;
            return -1;
        }
        if (r < 0) {
            if (errno == EINTR) {
                again = true;
                return -1;
            }
            err = errno_status(errno);
            return -1;
        }
        n = ::read(fd, gp<void>(buf), len);
        if (n >= 0) return n;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        again = true;
        return -1;
    }
    err = errno_status(errno);
    return -1;
}

NTSTATUS submit_pending(const std::shared_ptr<File>& f, u64 event_raw, u64 apc_routine,
                        u64 apc_context, u64 iosb, u64 buf, u32 len, bool writing, u32 sent,
                        u64 offset, std::unique_ptr<SocketMessage> message, int range_fd,
                        std::shared_ptr<DirectoryWatch> watch) {
    auto op = std::make_shared<PendingOp>();
    op->range_fd = range_fd;
    op->watch = std::move(watch);
    op->message = std::move(message);
    op->file = f;
    op->event_raw = event_raw;
    op->issuer = t_self->tid;
    op->owner = t_self;
    op->writing = writing;
    op->transferred = sent;
    if (event_raw) {
        NTSTATUS es;
        op->event_obj = ref_as<Event>(event_raw & ~1ull, ObjType::Event, es);
        if (!op->event_obj) return es;
    }
    op->apc_routine = apc_routine;
    op->apc_context = apc_context;
    op->iosb = iosb;
    op->buf = buf;
    op->len = len;
    op->pid = process().pid;
    op->auth = process().auth;
    if (apc_routine) op->apc_thread = thread_ref();
    op->offset = offset;
    std::unique_lock file_lock(f->mu);
    if (f->locally_closed) {
        put_iosb(iosb, st::CANCELLED, 0);
        return st::CANCELLED;
    }
    if (!apc_routine && apc_context && !(event_raw & 1)) {
        auto status = pin_completion(*f, op->iocp_port, op->iocp_key);
        if (!ok(status)) return status;
    }
    auto pin_status = op->pin_io();
    if (!ok(pin_status)) {
        if (op->iocp_port) client().release_object(op->iocp_port);
        return pin_status;
    }
    if (!f->io_state) f->io_state = std::make_shared<FileIoState>();
    auto& st = f->io_state;
    op->state = st;
    // Acquire the list lock before dropping File::mu: close must see
    // either a rejected submission or a fully published ring operation.
    std::lock_guard lk(st->mu);
    file_lock.unlock();
    put_iosb(iosb, st::PENDING, 0);
    if (op->event_obj) ntsync::event_reset(op->event_obj->sync_fd);
    if (f->sync_fd >= 0) ntsync::event_reset(f->sync_fd);
    st->pending.push_back(op);
    std::lock_guard issuer_lock(t_self->io_mu);
    t_self->issued_io.push_back(op.get());
    if (!io_ring().submit(*op)) {
        st->pending.remove(op);
        t_self->issued_io.pop_back();
        op->unpin_io();
        if (op->iocp_port) client().release_object(op->iocp_port);
        put_iosb(iosb, st::INSUFFICIENT_RESOURCES, 0);
        if (f->sync_fd >= 0) ntsync::event_set(f->sync_fd);
        return st::INSUFFICIENT_RESOURCES;
    }
    return st::PENDING;
}

static NTSTATUS pipe_message_io(const std::shared_ptr<File>& f, u64 event, u64 routine, u64 context,
                                u64 iosb, u64 buf, u32 len, bool writing, bool async_handle) {
    for (;;) {
        u32 done = 0;
        NTSTATUS s = pipe_message_try(*f, buf, len, writing, done);
        if (s != st::PENDING) {
            complete_io(f, event, routine, context, iosb, s, done, async_handle);
            return s;
        }
        if (async_handle) return submit_pending(f, event, routine, context, iosb, buf, len, writing);
        pollfd pfd{f->fd, static_cast<short>(writing ? POLLOUT : POLLIN), 0};
        int r;
        do r = ::poll(&pfd, 1, -1); while (r < 0 && errno == EINTR && !thread_terminating());
        if (r < 0) return errno_status(errno);
    }
}

// ---- read/write ----------------------------------------------------------------------------

NTSYS(NtLockFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    if (!f->server_obj || f->dev != File::Dev::Disk) return st::INVALID_PARAMETER;
    auto& as = AddressSpace::get();
    if (!as.readable(c.arg(5), 8) || !as.readable(c.arg(6), 8) || !as.writable(c.arg(4), 16))
        return st::ACCESS_VIOLATION;
    u64 start = *gp<u64>(c.arg(5)), length = *gp<u64>(c.arg(6));
    auto op = c.flag(9) ? RangeOp::Exclusive : RangeOp::Shared;
    static std::atomic<u64> next_ticket{1};
    u64 ticket = c.flag(8) ? 0 : next_ticket.fetch_add(1, std::memory_order_relaxed);
    int fd = -1;
    s = client().file_range(f->server_obj, op, start, length, c.arg32(7), ticket, &fd);
    if (s == st::PENDING) {
        if (!file_is_sync(*f)) {
            s = submit_pending(f, c.arg(1), c.arg(2), c.arg(3), c.arg(4), 0, 0, false, 0, ticket, {}, fd);
            if (s == st::PENDING) return s;
        } else {
            pollfd ready{fd, POLLIN, 0};
            int r;
            do r = ::poll(&ready, 1, -1); while (r < 0 && errno == EINTR && !thread_terminating());
            s = r > 0 ? st::SUCCESS : st::THREAD_IS_TERMINATING;
            ::close(fd);
        }
        if (!ok(s)) client().file_range(f->server_obj, RangeOp::Cancel, 0, 0, 0, ticket);
    }
    if (ok(s)) complete_io(f, c.arg(1), c.arg(2), c.arg(3), c.arg(4), s, 0, !file_is_sync(*f));
    else put_iosb(c.arg(4), s, 0);
    return s;
}

NTSYS(NtUnlockFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    if (!f->server_obj || f->dev != File::Dev::Disk) return st::INVALID_PARAMETER;
    auto& as = AddressSpace::get();
    if (!as.readable(c.arg(2), 8) || !as.readable(c.arg(3), 8) || !as.writable(c.arg(1), 16))
        return st::ACCESS_VIOLATION;
    s = client().file_range(f->server_obj, RangeOp::Unlock, *gp<u64>(c.arg(2)), *gp<u64>(c.arg(3)), c.arg32(4));
    put_iosb(c.arg(1), s, 0);
    return s;
}

static NTSTATUS check_range(const File& f, RangeOp op, u64 at, u32 len, u64 key, u64 iosb) {
    if (!f.server_obj || !len) return st::SUCCESS;
    if (key && !AddressSpace::get().readable(key, 4)) return st::ACCESS_VIOLATION;
    NTSTATUS s = client().file_range(f.server_obj, op, at, len, key ? *gp<u32>(key) : 0);
    if (!ok(s)) put_iosb(iosb, s, 0);
    return s;
}

NTSYS(NtReadFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s, nullptr, 1);
    if (!f) return s;
    u64 event_raw = c.arg(1), apc_routine = c.arg(2), apc_context = c.arg(3), iosb = c.arg(4);
    u64 buf = c.arg(5);
    u32 len = c.arg32(6);
    u64 off_ptr = c.arg(7);
    bool async_handle = !file_is_sync(*f);
    if (async_handle && f->dev == File::Dev::Disk && off_ptr && *gp<i64>(off_ptr) >= 0 && len) {
        s = check_range(*f, RangeOp::Read, *gp<u64>(off_ptr), len, c.arg(8), iosb);
        if (!ok(s)) return s;
        return submit_pending(f, event_raw, apc_routine, apc_context, iosb, buf, len, false, 0, *gp<u64>(off_ptr));
    }
    if (f->dev == File::Dev::Console) {
        u64 done = 0;
        NTSTATUS cs = console_read(*f, buf, len, done);
        complete_plain(event_raw, iosb, cs, done);
        return cs;
    }
    if (f->dev == File::Dev::Pipe) {
        if (f->pipe_message)
            return pipe_message_io(f, event_raw, apc_routine, apc_context, iosb, buf, len, false, async_handle);
        if (!async_handle) {
            ssize_t n;
            do {
                if (thread_terminating()) return st::THREAD_IS_TERMINATING;
                n = ::read(f->fd, gp<void>(buf), len);
            } while (n < 0 && errno == EINTR);
            if (n < 0) {
                NTSTATUS e = errno_status(errno);
                put_iosb(iosb, e, 0);
                return e;
            }
            if (n == 0 && len) {
                put_iosb(iosb, st::PIPE_BROKEN, 0);
                event_signal(event_raw);
                return st::PIPE_BROKEN;
            }
            complete_io(f, event_raw, apc_routine, apc_context, iosb, st::SUCCESS, static_cast<u64>(n), false);
            return st::SUCCESS;
        }
        if (!len) {
            complete_io(f, event_raw, apc_routine, apc_context, iosb, st::SUCCESS, 0, true);
            return st::SUCCESS;
        }
        bool again = false;
        NTSTATUS err = st::SUCCESS;
        ssize_t n = pipe_read_try(f->fd, buf, len, again, err);
        if (n < 0 && !again) {
            put_iosb(iosb, err, 0);
            return err;
        }
        if (n < 0) return submit_pending(f, event_raw, apc_routine, apc_context, iosb, buf, len);
        if (n == 0) {
            put_iosb(iosb, st::PIPE_BROKEN, 0);
            event_signal(event_raw);
            return st::PIPE_BROKEN;
        }
        complete_io(f, event_raw, apc_routine, apc_context, iosb, st::SUCCESS, static_cast<u64>(n), true);
        return st::SUCCESS;
    }
    if (f->dev == File::Dev::Null) {
        if (async_handle) {
            complete_io(f, event_raw, apc_routine, apc_context, iosb, st::SUCCESS, 0, true);
            return st::SUCCESS;
        }
        ssize_t n = ::read(f->fd, gp<void>(buf), len);
        if (n < 0) {
            NTSTATUS e = errno_status(errno);
            put_iosb(iosb, e, 0);
            return e;
        }
        complete_io(f, event_raw, apc_routine, apc_context, iosb, st::SUCCESS, static_cast<u64>(n), false);
        return st::SUCCESS;
    }
    ssize_t n;
    {
        std::lock_guard lk(f->mu);
        i64 off = off_ptr ? *gp<i64>(off_ptr) : -2;
        if (off == -1) {
            put_iosb(iosb, st::INVALID_PARAMETER, 0);
            return st::INVALID_PARAMETER;
        }
        u64 at = (off == -2) ? static_cast<u64>(f->pos()) : static_cast<u64>(off);
        s = check_range(*f, RangeOp::Read, at, len, c.arg(8), iosb);
        if (!ok(s)) return s;
        n = off == -2 ? ::read(f->fd, gp<void>(buf), len)
                      : pread(f->fd, gp<void>(buf), len, static_cast<off_t>(at));
        if (n > 0 && off != -2 && !async_handle)
            f->set_pos(static_cast<i64>(at + static_cast<u64>(n)));
    }
    if (n < 0) {
        NTSTATUS e = errno_status(errno);
        put_iosb(iosb, e, 0);
        return e;
    }
    if (n == 0 && len) {
        put_iosb(iosb, st::END_OF_FILE, 0);
        event_signal(event_raw);
        return st::END_OF_FILE;
    }
    complete_io(f, event_raw, apc_routine, apc_context, iosb, st::SUCCESS, static_cast<u64>(n), async_handle);
    return st::SUCCESS;
}

NTSYS(NtWriteFile) {
    NTSTATUS s;
    u32 granted;
    auto f = file_of(c.arg(0), s, &granted, 6);
    if (!f) return s;
    u64 event_raw = c.arg(1), apc_routine = c.arg(2), apc_context = c.arg(3), iosb = c.arg(4);
    u64 buf = c.arg(5);
    u32 len = c.arg32(6);
    u64 off_ptr = c.arg(7);
    bool async_handle = !file_is_sync(*f);
    bool append_only = f->dev == File::Dev::Disk && !(granted & 2);
    if (!append_only && async_handle && f->dev == File::Dev::Disk && off_ptr && *gp<i64>(off_ptr) >= 0 && len) {
        s = check_range(*f, RangeOp::Write, *gp<u64>(off_ptr), len, c.arg(8), iosb);
        if (!ok(s)) return s;
        return submit_pending(f, event_raw, apc_routine, apc_context, iosb, buf, len, true, 0, *gp<u64>(off_ptr));
    }
    ssize_t n;
    if (f->dev == File::Dev::Console) {
        u64 done = 0;
        NTSTATUS cs = console_write(*f, buf, len, done);
        complete_plain(event_raw, iosb, cs, done);
        return cs;
    }
    if (f->pipe_message)
        return pipe_message_io(f, event_raw, apc_routine, apc_context, iosb, buf, len, true, async_handle);
    if (async_handle && f->dev == File::Dev::Pipe && len) {
        do n = ::send(f->fd, gp<void>(buf), len, MSG_DONTWAIT | MSG_NOSIGNAL); while (n < 0 && errno == EINTR);
        if (n < 0 && errno != EAGAIN) return errno_status(errno);
        if (n < len) return submit_pending(f, event_raw, apc_routine, apc_context, iosb, buf, len, true, n < 0 ? 0 : n);
        complete_io(f, event_raw, apc_routine, apc_context, iosb, st::SUCCESS, n, true);
        return st::SUCCESS;
    }
    if (f->dev == File::Dev::Pipe || f->dev == File::Dev::Null) {
        do {
            if (thread_terminating()) return st::THREAD_IS_TERMINATING;
            n = ::write(f->fd, gp<void>(buf), len);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            NTSTATUS e = errno_status(errno);
            put_iosb(iosb, e, 0);
            return e;
        }
        complete_io(f, event_raw, apc_routine, apc_context, iosb, st::SUCCESS, static_cast<u64>(n), async_handle);
        return st::SUCCESS;
    }
    {
        std::lock_guard lk(f->mu);
        i64 off = append_only ? -1 : off_ptr ? *gp<i64>(off_ptr) : -2;
        u64 at;
        if (off == -1) {
            struct stat sb;
            fstat(f->fd, &sb);
            at = static_cast<u64>(sb.st_size);
        } else {
            at = (off == -2) ? static_cast<u64>(f->pos()) : static_cast<u64>(off);
        }
        s = check_range(*f, RangeOp::Write, at, len, c.arg(8), iosb);
        if (!ok(s)) return s;
        n = off == -2 ? ::write(f->fd, gp<void>(buf), len)
                      : pwrite(f->fd, gp<void>(buf), len, static_cast<off_t>(at));
        if (n > 0 && off != -2 && (off == -1 || !async_handle))
            f->set_pos(static_cast<i64>(at + static_cast<u64>(n)));
    }
    if (n < 0) {
        NTSTATUS e = errno_status(errno);
        put_iosb(iosb, e, 0);
        return e;
    }
    complete_io(f, event_raw, apc_routine, apc_context, iosb, st::SUCCESS, static_cast<u64>(n), async_handle);
    return st::SUCCESS;
}

NTSYS(NtFlushBuffersFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    if (f->dev == File::Dev::Disk && f->fd >= 0) fsync(f->fd);
    put_iosb(c.arg(1), st::SUCCESS, 0);
    return st::SUCCESS;
}

NTSYS(NtFlushBuffersFileEx) {
    put_iosb(c.arg(4), st::SUCCESS, 0);
    return st::SUCCESS;
}

NTSYS(NtCancelIoFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    if (!AddressSpace::get().writable(c.arg(1), sizeof(IoStatusBlock))) return st::ACCESS_VIOLATION;
    cancel_file_ops(*f, 0, t_self->tid);
    put_iosb(c.arg(1), st::SUCCESS, 0);
    return st::SUCCESS;
}

NTSYS(NtCancelIoFileEx) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    if (!AddressSpace::get().writable(c.arg(2), sizeof(IoStatusBlock))) return st::ACCESS_VIOLATION;
    NTSTATUS r = cancel_file_ops(*f, c.arg(1));
    put_iosb(c.arg(2), r, 0);
    return r;
}

}  // namespace nt
