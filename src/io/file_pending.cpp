#include "file_pending.hpp"

#include <liburing.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
#include <condition_variable>
#include <cstring>
#include <exception>
#include <functional>
#include <list>
#include <map>
#include <mutex>
#include <system_error>
#include <thread>
#include <utility>

#include "afd.hpp"
#include "condrv_transport.hpp"
#include "driver_file.hpp"
#include "dir_notify.hpp"
#include "file_completion.hpp"
#include "fs.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "ntsync.hpp"
#include "object.hpp"
#include "pipe_message.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {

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
    std::unique_ptr<condrv::RawRequest> console;
    std::unique_ptr<DriverRequest> driver;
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

// The detached consumer owns its TLS client. AttachFactory registers no guest
// thread, so it cannot keep the last guest thread from calling _exit, which
// closes the socket even though the consumer never runs TLS destructors.
bool attach_pending_io(u64 pid, u64 auth) {
    static thread_local u64 attached_pid = 0, attached_auth = 0;
    if (attached_pid && attached_pid == pid && attached_auth == auth) return true;
    auto& c = client();
    if (attached_pid) c.disconnect();
    if (!ok(c.attach_factory(pid, auth))) {
        c.disconnect();
        attached_pid = attached_auth = 0;
        return false;
    }
    attached_pid = pid;
    attached_auth = auth;
    return true;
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
        if (attach_pending_io(op->pid, op->auth)) op->unpin_io();
    }
    publish_io(*f, {op->event_raw, op->apc_routine, op->apc_context, op->iosb, op->iocp_port, op->iocp_key},
               IoDisposition::Pending, status, info, true,
               {op->event_obj.get(), op->apc_thread.get(), op->pid, op->auth});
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

    NTSTATUS collect_console(PendingOp& op, int result) {
        // Claim the result before Take: a cancellation that won the race
        // with POLLIN must discard it without touching guest memory.
        bool cancelled;
        {
            std::lock_guard lk(op.mu);
            cancelled = op.phase == PendingOp::Phase::Cancelling;
            op.phase = PendingOp::Phase::Completing;
        }
        if (!attach_pending_io(op.pid, op.auth)) return st::UNSUCCESSFUL;
        NTSTATUS status;
        if (cancelled || result == -ECANCELED) status = st::CANCELLED;
        else if (result < 0) status = errno_status(-result);
        else if (!(result & POLLIN)) status = st::PIPE_DISCONNECTED;
        else status = op.console->finish(*op.file, op.writing, op.buf, op.len, op.transferred);
        if (op.console->id) condrv::cancel(*op.file, op.console->id);
        return status;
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
            if (op->driver) {
                bool cancelled;
                {
                    std::lock_guard guard(op->mu);
                    cancelled = op->phase == PendingOp::Phase::Cancelling;
                    op->phase = PendingOp::Phase::Completing;
                }
                u64 info = 0;
                if (cancelled || result < 0) {
                    if (attach_pending_io(op->pid, op->auth)) op->driver->cancel();
                    status = cancelled || result == -ECANCELED ? st::CANCELLED : errno_status(-result);
                } else status = op->driver->finish(info);
                op->driver.reset();
                finish_pending(op, status, info);
                continue;
            }
            if (op->console) {
                status = collect_console(*op, result);
                op->console.reset();
            } else if (result < 0) {
                if (op->message) status = socket_error(-result);
                else status = result == -ECANCELED ? st::CANCELLED : errno_status(-result);
                if (op->range_fd >= 0 && attach_pending_io(op->pid, op->auth))
                    client().file_range(op->file->server_obj, RangeOp::Cancel, 0, 0, 0, op->offset);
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
                d.finish_message();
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
        if (op.driver) {
            io_uring_prep_poll_add(entry, op.driver->notify.value, POLLIN);
        } else if (op.console) {
            io_uring_prep_poll_add(entry, op.console->notify, POLLIN);
        } else if (op.watch) {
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

static NTSTATUS submit_request(const std::shared_ptr<File>& f, u64 event_raw, u64 apc_routine,
                               u64 apc_context, u64 iosb, u64 buf, u32 len, bool writing, u32 sent,
                               u64 offset, std::unique_ptr<SocketMessage> message, int range_fd,
                               std::shared_ptr<DirectoryWatch> watch,
                               std::unique_ptr<condrv::RawRequest> console = {},
                               std::unique_ptr<DriverRequest> driver = {}) {
    auto op = std::make_shared<PendingOp>();
    op->range_fd = range_fd;
    op->watch = std::move(watch);
    op->message = std::move(message);
    op->console = std::move(console);
    op->driver = std::move(driver);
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
    if (IoCompletion{event_raw, apc_routine, apc_context, iosb}.wants_port()) {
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
    st->pending.push_back(op);
    std::lock_guard issuer_lock(t_self->io_mu);
    t_self->issued_io.push_back(op.get());
    auto status = op->console ? op->console->start(*f, writing, buf, len) : st::SUCCESS;
    if (op->driver) status = op->driver->start(*f);
    bool reset = ok(status);
    if (reset) {
        put_iosb(iosb, st::PENDING, 0);
        if (op->event_obj) ntsync::event_reset(op->event_obj->sync_fd);
        if (f->sync_fd >= 0) ntsync::event_reset(f->sync_fd);
        if (io_ring().submit(*op)) return st::PENDING;
        status = st::INSUFFICIENT_RESOURCES;
    }
    if (op->console && op->console->id) condrv::cancel(*f, op->console->id);
    if (op->driver) op->driver->cancel();
    st->pending.remove(op);
    t_self->issued_io.pop_back();
    op->unpin_io();
    if (op->iocp_port) client().release_object(op->iocp_port);
    put_iosb(iosb, status, 0);
    if (reset && (op->console || op->driver) && op->event_obj) ntsync::event_set(op->event_obj->sync_fd);
    if (reset && f->sync_fd >= 0) ntsync::event_set(f->sync_fd);
    return status;
}

NTSTATUS submit_driver(Call& c, const std::shared_ptr<File>& f, DriverRequest request) {
    return submit_request(f, c.arg(1), c.arg(2), c.arg(3), c.arg(4), 0, 0, false, 0, 0, {}, -1, {}, {},
                          std::make_unique<DriverRequest>(std::move(request)));
}

NTSTATUS submit_console(const std::shared_ptr<File>& f, u64 event_raw, u64 apc_routine,
                        u64 apc_context, u64 iosb, u64 buf, u32 len, bool writing) {
    if (!AddressSpace::get().writable(iosb, sizeof(IoStatusBlock))) return st::ACCESS_VIOLATION;
    return submit_request(f, event_raw, apc_routine, apc_context, iosb, buf, len, writing, 0,
                          0, {}, -1, {}, std::make_unique<condrv::RawRequest>());
}

NTSTATUS submit_pending(const std::shared_ptr<File>& f, u64 event_raw, u64 apc_routine,
                        u64 apc_context, u64 iosb, u64 buf, u32 len, bool writing, u32 sent,
                        u64 offset, int range_fd, std::shared_ptr<DirectoryWatch> watch) {
    return submit_request(f, event_raw, apc_routine, apc_context, iosb, buf, len, writing, sent,
                          offset, {}, range_fd, std::move(watch));
}

NTSTATUS submit_socket(const std::shared_ptr<File>& f, u64 event_raw, u64 apc_routine,
                       u64 apc_context, u64 iosb, u32 sent, std::unique_ptr<SocketMessage> message) {
    return submit_request(f, event_raw, apc_routine, apc_context, iosb, 0, 0, false, sent,
                          0, std::move(message), -1, {});
}

}  // namespace nt
