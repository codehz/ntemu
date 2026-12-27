// File services.
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <liburing.h>
#include "afd.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <condition_variable>
#include <list>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include "fs.hpp"
#include "console.hpp"
#include "boot.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "ntsync.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE 1
#endif
namespace nt {

constexpr u32 FILE_ATTRIBUTE_READONLY = 0x1, FILE_ATTRIBUTE_HIDDEN = 0x2, FILE_ATTRIBUTE_SYSTEM = 0x4,
              FILE_ATTRIBUTE_DIRECTORY = 0x10, FILE_ATTRIBUTE_ARCHIVE = 0x20, FILE_ATTRIBUTE_NORMAL = 0x80;

constexpr u32 FILE_SUPERSEDE = 0, FILE_OPEN = 1, FILE_CREATE = 2, FILE_OPEN_IF = 3, FILE_OVERWRITE = 4,
              FILE_OVERWRITE_IF = 5;
constexpr u32 FILE_SUPERSEDED = 0, FILE_OPENED = 1, FILE_CREATED = 2, FILE_OVERWRITTEN = 3;
constexpr u32 FILE_DIRECTORY_FILE = 0x1, FILE_NON_DIRECTORY_FILE = 0x40, FILE_DELETE_ON_CLOSE = 0x1000,
              FILE_SYNCHRONOUS_IO_NONALERT = 0x20;

static u64 nt_time(const struct stat& sb) {
    return static_cast<u64>(sb.st_mtim.tv_sec) * 10000000ull + sb.st_mtim.tv_nsec / 100 +
           116444736000000000ull;
}

static u64 nt_time(const struct statx_timestamp& ts) {
    return static_cast<u64>(ts.tv_sec) * 10000000ull + static_cast<u64>(ts.tv_nsec) / 100 +
           116444736000000000ull;
}

static u32 attributes_of(const struct stat& sb) {
    if (S_ISDIR(sb.st_mode)) return FILE_ATTRIBUTE_DIRECTORY;
    if (S_ISFIFO(sb.st_mode) || S_ISSOCK(sb.st_mode)) return FILE_ATTRIBUTE_NORMAL;
    u32 a = FILE_ATTRIBUTE_ARCHIVE;
    if (!(sb.st_mode & S_IWUSR)) a |= FILE_ATTRIBUTE_READONLY;
    return a;
}

struct BasicInfo {
    u64 CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    u32 FileAttributes, pad;
};

static BasicInfo basic_with_statx(const struct stat& sb, const struct statx* sx) {
    u64 t = nt_time(sb);
    BasicInfo b{t, t, t, t, attributes_of(sb), 0};
    if (!sx) return b;
    auto pick = [&](u32 bit, const struct statx_timestamp& ts, u64 fallback) {
        return (sx->stx_mask & bit) ? nt_time(ts) : fallback;
    };
    b.CreationTime = (sx->stx_mask & STATX_BTIME) ? nt_time(sx->stx_btime) : t;
    b.LastAccessTime = pick(STATX_ATIME, sx->stx_atime, t);
    b.LastWriteTime = pick(STATX_MTIME, sx->stx_mtime, t);
    b.ChangeTime = pick(STATX_CTIME, sx->stx_ctime, t);
    return b;
}

static BasicInfo basic_of_fd(int fd, const struct stat& sb) {
    struct statx sx{};
    bool ok = fd >= 0 && ::statx(fd, "", AT_EMPTY_PATH | AT_STATX_SYNC_AS_STAT,
                                 STATX_BTIME | STATX_ATIME | STATX_MTIME | STATX_CTIME, &sx) == 0;
    return basic_with_statx(sb, ok ? &sx : nullptr);
}

static NTSTATUS errno_status(int e) {
    switch (e) {
        case ENOENT: return st::OBJECT_NAME_NOT_FOUND;
        case ENOTDIR: return st::OBJECT_PATH_NOT_FOUND;
        case EEXIST: return st::OBJECT_NAME_COLLISION;
        case EACCES:
        case EPERM: return st::ACCESS_DENIED;
        case EISDIR: return st::FILE_IS_A_DIRECTORY;
        case ENOTEMPTY: return st::DIRECTORY_NOT_EMPTY;
        case ENOSPC: return 0xC000007F;
        case EPIPE: return st::PIPE_BROKEN;
    }
    return st::UNSUCCESSFUL;
}



static std::shared_ptr<File> file_of(u64 h, NTSTATUS& s) { return ref_as<File>(h, ObjType::File, s); }

constexpr u32 kFileSyncOptions = 0x10 | 0x20;  // FILE_SYNCHRONOUS_IO_ALERT | NONALERT

static bool file_is_sync(const File& f) { return (f.options & kFileSyncOptions) != 0; }

static void init_file_wait(File& f) {
    if (!file_is_sync(f) && !f.directory && f.sync_fd < 0)
        f.sync_fd = ntsync::create_event(ntsync_device_fd(), true, true);
}

static bool event_signal(u64 event) {
    if (!event) return false;
    NTSTATUS es;
    if (auto ev = ref_as<Event>(event & ~1ull, ObjType::Event, es)) {
        if (ev->sync_fd >= 0) ntsync::event_set(ev->sync_fd);
        return true;
    }
    return false;
}

static void complete_plain(u64 event, u64 iosb, NTSTATUS s, u64 info) {
    put_iosb(iosb, s, info);
    event_signal(event);
}

struct PendingOp;
struct KsecDevice : File {
    std::vector<std::shared_ptr<Event>> notifications;
};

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
    bool cancel_requested = false;
    bool completing = false;
    bool in_ring = false; // protected by IoRing::sq
    u64 offset = 0;
    std::unique_ptr<SocketMessage> message;
};

static void post_iocp_direct(u64 server_obj, u64 key, u64 context, NTSTATUS status, u64 info) {
    if (!server_obj) return;
    client().post_completion(server_obj, CompletionPacket{key, context, {status, info}});
}

static void post_iocp_background(u64 server_obj, u64 key, u64 context, NTSTATUS status, u64 info,
                                 u64 pid, u64 auth) {
    if (!server_obj) return;
    auto& c = client();
    NTSTATUS as = c.attach_factory(pid, auth);
    if (ok(as)) c.post_completion(server_obj, CompletionPacket{key, context, {status, info}});
    c.disconnect();
}

static void complete_io(const std::shared_ptr<File>& f, u64 event_raw, u64 apc_routine, u64 apc_context,
                        u64 iosb, NTSTATUS status, u64 info, bool async_handle) {
    put_iosb(iosb, status, info);
    if (event_raw) event_signal(event_raw);
    if (f && f->sync_fd >= 0) ntsync::event_set(f->sync_fd);
    if (apc_routine && ok(status)) {
        if (auto th = thread_ref())
            enqueue_apc(*th, UserApc{apc_routine, apc_context, iosb, 0});
    }
    if (async_handle && !apc_routine && apc_context && !(event_raw & 1)) {
        std::lock_guard lk(f->mu);
        if (f->completion_port)
            post_iocp_direct(f->completion_port->server_obj, f->completion_key, apc_context, status, info);
    }
}

static void finish_pending(const std::shared_ptr<PendingOp>& op, NTSTATUS status, u64 info) {
    auto& f = op->file;
    // Once the final CQE wins, a reused OVERLAPPED must not match this
    // request again. Close still waits for notification before releasing IOCP.
    {
        std::lock_guard lk(op->mu);
        op->completing = true;
    }
    put_iosb(op->iosb, status, info);
    if (op->event_obj && op->event_obj->sync_fd >= 0) ntsync::event_set(op->event_obj->sync_fd);
    if (f && f->sync_fd >= 0) ntsync::event_set(f->sync_fd);
    if (op->apc_routine && op->apc_thread)
        enqueue_apc(*op->apc_thread, UserApc{op->apc_routine, op->apc_context, op->iosb, 0});
    if (op->iocp_port && !op->apc_routine && op->apc_context && !(op->event_raw & 1))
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

struct PipePeek {
    u32 state, available, messages, first_length;
};

static NTSTATUS pipe_peek(File& f, PipePeek& out, u32 capacity, u32& copied) {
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
            } else if (op->message && op->message->accepted) {
                auto& m = *op->message;
                auto accepted = std::move(m.accepted);
                m.accepted = nullptr;
                status = accepted(result, op->transferred);
                if (status == st::PENDING) {
                    std::lock_guard lk(op->mu);
                    if (op->cancel_requested) status = st::CANCELLED;
                    else if (submit(*op)) continue;
                    else status = st::INSUFFICIENT_RESOURCES;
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
                    std::lock_guard lk(op->mu);
                    m.sending = true;
                    if (op->cancel_requested) status = st::CANCELLED;
                    else if (submit(*op)) continue;
                    else status = st::INSUFFICIENT_RESOURCES;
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
                    std::lock_guard lk(op->mu);
                    if (op->cancel_requested) status = st::CANCELLED;
                    else if (submit(*op)) continue;
                    else status = st::INSUFFICIENT_RESOURCES;
                }
            } else if (!result && op->len) {
                status = op->file->dev == File::Dev::Pipe ? st::PIPE_BROKEN : st::END_OF_FILE;
            } else {
                op->transferred += result;
                if (op->writing && op->transferred < op->len) {
                    std::lock_guard lk(op->mu);
                    if (op->cancel_requested) status = st::CANCELLED;
                    else if (submit(*op)) continue;
                    else status = st::INSUFFICIENT_RESOURCES;
                }
            }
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
        if (op.message) {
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
        // Between stages cancel_requested prevents resubmission. Never send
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
    if (op.completing) return false;
    if (!op.cancel_requested) {
        op.cancel_requested = true;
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

static NTSTATUS cancel_file_ops(File& f, u64 request, u64 issuer = 0, bool closing = false) {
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

static NTSTATUS submit_pending(const std::shared_ptr<File>& f, u64 event_raw, u64 apc_routine,
                               u64 apc_context, u64 iosb, u64 buf, u32 len, bool writing = false, u32 sent = 0,
                               u64 offset = 0, std::unique_ptr<SocketMessage> message = {}) {
    auto op = std::make_shared<PendingOp>();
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
    if (f->completion_port) {
        op->iocp_port = f->completion_port->server_obj;
        op->iocp_key = f->completion_key;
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

// NtCreateNamedPipeFile with an empty name under \Device\NamedPipe creates anonymous pipe
// instances; the following open on the same root connects the client end.
static thread_local std::vector<std::u16string> t_pending_anon_pipes;

static std::u16string canonical_pipe_path(std::u16string p) {
    for (char16_t& c : p)
        if (c == u'/') c = u'\\';
    const std::u16string up = upcase(p);
    for (std::u16string_view prefix : {u"\\??\\PIPE", u"\\\\.\\PIPE", u"\\DOSDEVICES\\PIPE"}) {
        size_t n = prefix.size();
        if (up.starts_with(prefix) && (up.size() == n || up[n] == u'\\')) {
            p.replace(0, n, u"\\Device\\NamedPipe");
            return p;
        }
    }
    return p;
}

// ---- open/create ---------------------------------------------------------------------------

static NTSTATUS open_file(Call& c, u64 handle_out, u32 access, u64 attrs, u64 iosb, u32 disposition, u32 options,
                          u32 share, u32 file_attributes, u64 ea_buf = 0, u32 ea_len = 0) {
    std::u16string path;
    NTSTATUS s = object_path(attrs, path);
    if (!nt::ok(s)) return s;
    path = canonical_pipe_path(std::move(path));
    LOG_TRACE("[file] open %s (access %x disp %u opts %x share %x)", narrow(path).c_str(), access, disposition, options, share);
    {
        std::shared_ptr<File> cf;
        bool handled = false;
        NTSTATUS cs = console_open(attrs, path, access, options, disposition, ea_buf, ea_len, cf, handled);
        if (handled) {
            if (!nt::ok(cs)) return cs;
            init_file_wait(*cf);
            *gp<u64>(handle_out) = handles().insert(cf, access, handle_attributes(attrs));
            put_iosb(iosb, st::SUCCESS, FILE_OPENED);
            return st::SUCCESS;
        }
    }
    ResolvedPath rp;
    s = resolve_nt_path(path, rp);
    if (!nt::ok(s)) {
        LOG_TRACE("[file] open %s: bad path 0x%x", narrow(path).c_str(), s);
        return s;
    }
    if (!rp.device.empty()) {
        const std::u16string d = upcase(rp.device);
        std::shared_ptr<File> f;
        // Without an open packet, a single component is a caller-selected
        // name for an AFD control handle, not a transport endpoint.
        if (d == u"AFD" || d == u"AFD\\ENDPOINT" ||
            (!ea_len && d.starts_with(u"AFD\\") && d.size() > 4 && d.find(u'\\', 4) == d.npos)) {
            s = afd_open(f, ea_buf, ea_len);
            if (!ok(s)) return s;
        } else if (d == u"MOUNTPOINTMANAGER") {
            f = std::make_shared<File>();
            f->dev = File::Dev::MountMgr;
        } else if (d == u"CNG") {
            f = std::make_shared<File>();
            f->dev = File::Dev::Cng;
        } else if (d == u"KSECDD") {
            f = std::make_shared<KsecDevice>();
            f->dev = File::Dev::Ksec;
        } else if (d == u"NULL" || d == u"NUL") {
            f = std::make_shared<File>();
            f->fd = ::open("/dev/null", O_RDWR | O_CLOEXEC);
            f->owns_fd = true;
            f->dev = File::Dev::Null;
        } else if (d.rfind(u"NAMEDPIPE", 0) == 0) {
            std::u16string up = upcase(path);
            const bool root = up == u"\\DEVICE\\NAMEDPIPE" || up == u"\\DEVICE\\NAMEDPIPE\\";
            if (root && (options & FILE_NON_DIRECTORY_FILE) && !t_pending_anon_pipes.empty()) {
                std::u16string anon = t_pending_anon_pipes.back();
                t_pending_anon_pipes.pop_back();
                auto pi = client().open_pipe(anon, options);
                if (!nt::ok(pi.status)) return pi.status;
                auto pf = std::make_shared<File>();
                pf->fd = pi.fd;
                pf->owns_fd = true;
                pf->dev = File::Dev::Pipe;
                pf->pipe_name = pi.name;
                pf->pipe_message = pi.message;
                pf->nt_path = pi.name;
                pf->access = access;
                pf->options = options;
                pf->server_obj = pi.objid;
                init_file_wait(*pf);
                *gp<u64>(handle_out) = handles().insert(pf, access, handle_attributes(attrs));
                put_iosb(iosb, st::SUCCESS, FILE_OPENED);
                return st::SUCCESS;
            }
            if (root) {
                f = std::make_shared<File>();
                f->directory = true;
                f->dev = File::Dev::Pipe;
                f->nt_path = path;
                f->options = options;
                init_file_wait(*f);
                *gp<u64>(handle_out) = handles().insert(f, access, handle_attributes(attrs));
                put_iosb(iosb, st::SUCCESS, FILE_OPENED);
                return st::SUCCESS;
            }
            auto pi = client().open_pipe(path, options);
            if (!nt::ok(pi.status)) return pi.status;
            auto pf = std::make_shared<File>();
            pf->fd = pi.fd;
            pf->owns_fd = true;
            pf->dev = File::Dev::Pipe;
            pf->pipe_name = pi.name;
            pf->pipe_message = pi.message;
            pf->nt_path = path;
            pf->access = access;
            pf->options = options;
            pf->server_obj = pi.objid;
            init_file_wait(*pf);
            *gp<u64>(handle_out) = handles().insert(pf, access, handle_attributes(attrs));
            put_iosb(iosb, st::SUCCESS, FILE_OPENED);
            return st::SUCCESS;
        } else {
            LOG_TRACE("[file] device %s not available (%s)", narrow(rp.device).c_str(), narrow(path).c_str());
            return st::OBJECT_NAME_NOT_FOUND;
        }
        f->nt_path = path;
        f->options = options;
        init_file_wait(*f);
        *gp<u64>(handle_out) = handles().insert(f, access, handle_attributes(attrs));
        put_iosb(iosb, st::SUCCESS, FILE_OPENED);
        return st::SUCCESS;
    }
    if (!rp.parent_exists) return st::OBJECT_PATH_NOT_FOUND;

    auto fi = client().open_file(rp.host, path, access, disposition, options, share, file_attributes);
    if (!nt::ok(fi.status)) {
        LOG_TRACE("[file] open %s rejected 0x%x", narrow(path).c_str(), fi.status);
        return fi.status;
    }
    auto f = std::make_shared<File>();
    f->fd = fi.fd;
    f->owns_fd = true;
    f->directory = fi.directory;
    f->dev = File::Dev::Disk;
    f->host_path = rp.host;
    f->nt_path = path;
    f->access = access;
    f->options = options;
    f->delete_on_close = fi.delete_pending;
    f->server_obj = fi.objid;
    init_file_wait(*f);
    *gp<u64>(handle_out) = handles().insert(f, access, handle_attributes(attrs));
    put_iosb(iosb, st::SUCCESS, fi.info);
    LOG_TRACE("[file] open %s -> handle %llx server %llu (%s)", narrow(path).c_str(),
              (unsigned long long)*gp<u64>(handle_out), (unsigned long long)fi.objid, fi.directory ? "dir" : "file");
    (void)c;
    return st::SUCCESS;
}

NTSYS(NtCreateFile) {
    return open_file(c, c.arg(0), c.arg32(1), c.arg(2), c.arg(3), c.arg32(7), c.arg32(8), c.arg32(6), c.arg32(5), c.arg(9), c.arg32(10));
}

NTSYS(NtOpenFile) {
    return open_file(c, c.arg(0), c.arg32(1), c.arg(2), c.arg(3), FILE_OPEN, c.arg32(5), c.arg32(4), 0);
}

void File::close_io() {
    if (dev == Dev::Afd) {
        std::lock_guard lk(mu);
        if (local_close_fd >= 0) {
            while (::eventfd_write(local_close_fd, 1) < 0 && errno == EINTR) {}
        }
    }
    cancel_file_ops(*this, 0, 0, true);
    std::shared_ptr<Object> port;
    {
        std::lock_guard lk(mu);
        port = std::move(completion_port);
    }
    if (port) client().release_object(port->server_obj);
}

NTSYS(NtClose) {
    u64 h = c.arg(0);
    u64 id = 0;
    auto status = handles().close(h, id);
    if (ok(status) && id) client().release_object(id);
    return status;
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
    for (;;) {
        s = client().file_range(f->server_obj, op, start, length, c.arg32(7));
        if (s != st::LOCK_NOT_GRANTED || c.flag(8) || !file_is_sync(*f)) break;
        if (thread_terminating()) return st::THREAD_IS_TERMINATING;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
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
    auto f = file_of(c.arg(0), s);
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
        n = pread(f->fd, gp<void>(buf), len, static_cast<off_t>(at));
        if (n > 0 && (off == -2 || !async_handle))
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
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    u64 event_raw = c.arg(1), apc_routine = c.arg(2), apc_context = c.arg(3), iosb = c.arg(4);
    u64 buf = c.arg(5);
    u32 len = c.arg32(6);
    u64 off_ptr = c.arg(7);
    bool async_handle = !file_is_sync(*f);
    if (async_handle && f->dev == File::Dev::Disk && off_ptr && *gp<i64>(off_ptr) >= 0 && len) {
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
        i64 off = off_ptr ? *gp<i64>(off_ptr) : -2;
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
        n = pwrite(f->fd, gp<void>(buf), len, static_cast<off_t>(at));
        if (n > 0 && (off == -2 || off == -1 || !async_handle))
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

// ---- information --------------------------------------------------------------------------

static void file_stat_info(u64 buf, u32 cls, const struct stat& sb, const BasicInfo& bi, u32 access) {
    *gp<u64>(buf) = sb.st_ino;
    std::memcpy(gp<void>(buf + 8), &bi, 32);
    *gp<u64>(buf + 40) = align_up(static_cast<u64>(sb.st_size), 4096);
    *gp<u64>(buf + 48) = sb.st_size;
    *gp<u32>(buf + 56) = bi.FileAttributes;
    *gp<u32>(buf + 64) = sb.st_nlink;
    if (cls == 77) {
        *gp<u32>(buf + 68) = 7; // FILE_DEVICE_DISK
        *gp<u64>(buf + 80) = 0xC1D00001;
        *gp<u64>(buf + 88) = sb.st_ino;
    } else *gp<u32>(buf + 68) = access;
}

static NTSTATUS fill_file_info(File* f, u32 cls, u64 buf, u32 len, u32& written) {
    struct stat sb {};
    bool have = f->fd >= 0 && fstat(f->fd, &sb) == 0;
    auto need = [&](u32 n) {
        written = n;
        return len >= n;
    };
    std::u16string nt = f->nt_path;
    if (nt.rfind(u"\\??\\", 0) == 0) nt = nt.substr(4);
    std::u16string name_no_drive = nt.size() > 2 && nt[1] == u':' ? nt.substr(2) : nt;
    if (!name_no_drive.empty() && name_no_drive[0] != u'\\') name_no_drive = u"\\" + name_no_drive;
    switch (cls) {
        case 23: {  // FilePipeInformation
            if (f->dev != File::Dev::Pipe) return st::INVALID_DEVICE_REQUEST;
            if (!need(8)) return st::INFO_LENGTH_MISMATCH;
            std::lock_guard lk(f->mu);
            *gp<u32>(buf) = f->pipe_read_message;
            *gp<u32>(buf + 4) = 0;
            return st::SUCCESS;
        }
        case 4: {  // FileBasicInformation
            if (!need(sizeof(BasicInfo))) return st::INFO_LENGTH_MISMATCH;
            BasicInfo bi = (have && f->dev == File::Dev::Disk) ? basic_of_fd(f->fd, sb) : BasicInfo{};
            if (f->dev != File::Dev::Disk) bi.FileAttributes = FILE_ATTRIBUTE_NORMAL;
            std::memcpy(gp<void>(buf), &bi, sizeof(bi));
            return st::SUCCESS;
        }
        case 5: {  // FileStandardInformation
            if (!need(0x18)) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, 0x18);
            if (have && f->dev == File::Dev::Disk) {
                *gp<u64>(buf) = align_up(static_cast<u64>(sb.st_size), 4096);
                *gp<u64>(buf + 8) = static_cast<u64>(sb.st_size);
                *gp<u32>(buf + 16) = static_cast<u32>(sb.st_nlink);
                gp<u8>(buf)[21] = S_ISDIR(sb.st_mode) ? 1 : 0;
            } else {
                *gp<u32>(buf + 16) = 1;
            }
            bool delete_pending = f->delete_on_close;
            if (f->server_obj) {
                bool dp = false;
                if (nt::ok(client().query_file(f->server_obj, dp))) delete_pending = dp;
            }
            gp<u8>(buf)[20] = delete_pending ? 1 : 0;
            return st::SUCCESS;
        }
        case 6: {  // FileInternalInformation
            if (!need(8)) return st::INFO_LENGTH_MISMATCH;
            *gp<u64>(buf) = have ? static_cast<u64>(sb.st_ino) : 0;
            return st::SUCCESS;
        }
        case 7: {  // FileEaInformation
            if (!need(4)) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = 0;
            return st::SUCCESS;
        }
        case 8: {  // FileAccessInformation
            if (!need(4)) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = f->access;
            return st::SUCCESS;
        }
        case 48:    // FileNormalizedNameInformation
        case 9: {  // FileNameInformation
            u32 n = static_cast<u32>(name_no_drive.size() * 2);
            written = 4 + n;
            if (len < 4) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = n;
            u32 copy = std::min<u32>(n, len - 4);
            std::memcpy(gp<void>(buf + 4), name_no_drive.data(), copy);
            if (copy < n) {
                written = len;
                return st::BUFFER_OVERFLOW;
            }
            return st::SUCCESS;
        }
        case 14: {  // FilePositionInformation
            if (!need(8)) return st::INFO_LENGTH_MISMATCH;
            *gp<u64>(buf) = static_cast<u64>(f->pos());
            return st::SUCCESS;
        }
        case 16: {  // FileModeInformation
            if (!need(4)) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = f->options & 0x103E;
            return st::SUCCESS;
        }
        case 17: {  // FileAlignmentInformation
            if (!need(4)) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = 0;
            return st::SUCCESS;
        }
        case 18: {  // FileAllInformation
            u32 w;
            if (len < 0x68) {
                written = 0x68;
                return st::INFO_LENGTH_MISMATCH;
            }
            fill_file_info(f, 4, buf, 0x28, w);
            fill_file_info(f, 5, buf + 0x28, 0x18, w);
            fill_file_info(f, 6, buf + 0x40, 8, w);
            fill_file_info(f, 7, buf + 0x48, 4, w);
            fill_file_info(f, 8, buf + 0x4C, 4, w);
            fill_file_info(f, 14, buf + 0x50, 8, w);
            fill_file_info(f, 16, buf + 0x58, 4, w);
            fill_file_info(f, 17, buf + 0x5C, 4, w);
            NTSTATUS s = fill_file_info(f, 9, buf + 0x60, len - 0x60, w);
            written = 0x60 + w;
            return s;
        }
        case 34: {  // FileNetworkOpenInformation
            if (!need(0x38)) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, 0x38);
            if (have) {
                BasicInfo bi = basic_of_fd(f->fd, sb);
                std::memcpy(gp<void>(buf), &bi, 32);
                *gp<u64>(buf + 32) = align_up(static_cast<u64>(sb.st_size), 4096);
                *gp<u64>(buf + 40) = static_cast<u64>(sb.st_size);
                *gp<u32>(buf + 48) = bi.FileAttributes;
            }
            return st::SUCCESS;
        }
        case 35: {  // FileAttributeTagInformation
            if (!need(8)) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = have ? attributes_of(sb) : FILE_ATTRIBUTE_NORMAL;
            *gp<u32>(buf + 4) = 0;
            return st::SUCCESS;
        }
        case 43: {  // FileIoPriorityHintInformation
            if (!need(4)) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = 2;
            return st::SUCCESS;
        }
        case 59: {  // FileIdInformation
            if (!need(24)) return st::INFO_LENGTH_MISMATCH;
            *gp<u64>(buf) = have ? static_cast<u64>(sb.st_dev) : 0;
            *gp<u64>(buf + 8) = have ? static_cast<u64>(sb.st_ino) : 0;
            *gp<u64>(buf + 16) = 0;
            return st::SUCCESS;
        }
        case 68: // FileStatInformation
        case 77: { // FileStatBasicInformation
            if (!need(cls == 77 ? 104 : 72)) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, written);
            if (have) file_stat_info(buf, cls, sb, basic_of_fd(f->fd, sb), f->access);
            return st::SUCCESS;
        }
    }
    LOG_TRACE("[file] NtQueryInformationFile class %u not supported", cls);
    return st::INVALID_INFO_CLASS;
}

NTSYS(NtQueryInformationFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    u32 written = 0;
    s = fill_file_info(f.get(), c.arg32(4), c.arg(2), c.arg32(3), written);
    if (nt::ok(s) || s == st::BUFFER_OVERFLOW || s == st::INFO_LENGTH_MISMATCH) put_iosb(c.arg(1), s, written);
    return s;
}

NTSYS(NtSetInformationFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    u64 buf = c.arg(2);
    u32 len = c.arg32(3);
    u32 cls = c.arg32(4);
    switch (cls) {
        case 23: {  // FilePipeInformation
            if (f->dev != File::Dev::Pipe) return st::INVALID_DEVICE_REQUEST;
            if (len < 8) return st::INFO_LENGTH_MISMATCH;
            if (!AddressSpace::get().readable(buf, 8)) return st::ACCESS_VIOLATION;
            u32 mode = *gp<u32>(buf);
            if (mode > 1 || (mode && !f->pipe_message)) return st::INVALID_PARAMETER;
            if (!f->pipe_message) break;
            std::lock_guard lk(f->mu);
            s = client().set_pipe_mode(f->server_obj, mode);
            if (!ok(s)) return s;
            f->pipe_read_message = mode;
            break;
        }
        case 4: {  // FileBasicInformation
            if (len < 0x28) return st::INFO_LENGTH_MISMATCH;
            // Attributes are not really enforced; ignore.
            break;
        }
        case 30:     // FileCompletionInformation
        case 61: {   // FileReplaceCompletionInformation
            if (len < 16) return st::INFO_LENGTH_MISMATCH;
            if (!buf || !AddressSpace::get().readable(buf, 16)) return st::ACCESS_VIOLATION;
            u64 port_handle = *gp<u64>(buf);
            u64 key = *gp<u64>(buf + 8);
            std::shared_ptr<Object> port;
            std::lock_guard lk(f->mu);
            if (f->locally_closed) return st::INVALID_HANDLE;
            if (file_is_sync(*f) || (cls == 30 && (!port_handle || f->completion_port))) return st::INVALID_PARAMETER;
            if (port_handle) {
                port = ref_as<Object>(port_handle, ObjType::IoCompletion, s);
                if (!port) return s;
                if (port->server_obj) {
                    NTSTATUS as = client().acquire_object(port->server_obj);
                    if (!nt::ok(as)) return as;
                }
            }
            if (f->completion_port) client().release_object(f->completion_port->server_obj);
            f->completion_port = port;
            f->completion_key = key;
            break;
        }
        case 13:
        case 64: {  // disposition: delete on close
            NTSTATUS rs = f->server_obj ? client().set_file_delete(f->server_obj, true) : st::SUCCESS;
            if (!nt::ok(rs)) return rs;
            f->delete_on_close = true;
            break;
        }
        case 14: {  // FilePositionInformation
            if (len < 8) return st::INFO_LENGTH_MISMATCH;
            std::lock_guard lk(f->mu);
            f->set_pos(*gp<i64>(buf));
            break;
        }
        case 19: break;  // FileAllocationInformation
        case 20: {  // FileEndOfFileInformation
            if (len < 8) return st::INFO_LENGTH_MISMATCH;
            if (f->fd >= 0 && f->dev == File::Dev::Disk && ftruncate(f->fd, *gp<i64>(buf)) != 0)
                return errno_status(errno);
            break;
        }
        case 10:
        case 65: {  // FileRenameInformation(Ex)
            u32 flags = cls == 65 ? *gp<u32>(buf) : gp<const u8>(buf)[0];
            bool replace = cls == 65 ? (flags & 1) : flags != 0;
            u64 root = *gp<u64>(buf + 8);
            u32 nlen = *gp<u32>(buf + 16);
            std::u16string name(gp<const char16_t>(buf + 20), nlen / 2);
            if (root) {
                auto r = handles().get(root);
                if (!r || r->type != ObjType::File) return st::INVALID_HANDLE;
                name = static_cast<File*>(r.get())->nt_path + u"\\" + name;
            }
            ResolvedPath rp;
            s = resolve_nt_path(name, rp);
            if (!nt::ok(s)) return s;
            int rflags = replace ? 0 : RENAME_NOREPLACE;
            if (::syscall(SYS_renameat2, AT_FDCWD, f->host_path.c_str(), AT_FDCWD, rp.host.c_str(), rflags) != 0)
                return errno_status(errno);
            f->host_path = rp.host;
            f->nt_path = dos_to_nt(rp.dos);
            if (f->server_obj) {
                NTSTATUS rs = client().rename_file(f->server_obj, f->host_path, f->nt_path);
                if (!nt::ok(rs)) return rs;
            }
            break;
        }
        default:
            LOG_TRACE("[file] NtSetInformationFile class %u accepted/ignored", cls);
            break;
    }
    put_iosb(c.arg(1), st::SUCCESS, 0);
    return st::SUCCESS;
}

// ---- attributes and directory --------------------------------------------------------------

static NTSTATUS attributes_from_path(u64 attrs, struct stat& sb, NTSTATUS& error, BasicInfo* basic = nullptr) {
    std::u16string path;
    error = object_path(attrs, path);
    if (!nt::ok(error)) return error;
    LOG_TRACE("[file] attributes %s", narrow(path).c_str());
    ResolvedPath rp;
    error = resolve_nt_path(path, rp);
    if (!nt::ok(error)) return error;
    if (!rp.exists) {
        error = st::OBJECT_NAME_NOT_FOUND;
        return error;
    }
    if (stat(rp.host.c_str(), &sb) != 0) {
        error = errno_status(errno);
        return error;
    }
    if (basic) {
        struct statx sx{};
        bool ok = ::statx(AT_FDCWD, rp.host.c_str(), AT_STATX_SYNC_AS_STAT,
                          STATX_BTIME | STATX_ATIME | STATX_MTIME | STATX_CTIME, &sx) == 0;
        *basic = basic_with_statx(sb, ok ? &sx : nullptr);
    }
    error = st::SUCCESS;
    return st::SUCCESS;
}

NTSYS(NtQueryInformationByName) {
    u32 cls = c.arg32(4);
    if (cls != 68 && cls != 77) return st::INVALID_INFO_CLASS;
    u32 size = cls == 77 ? 104 : 72;
    if (c.arg32(3) < size) return st::INFO_LENGTH_MISMATCH;
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(1), sizeof(IoStatusBlock)) || !vm.writable(c.arg(2), size)) return st::ACCESS_VIOLATION;
    struct stat sb;
    BasicInfo bi{};
    NTSTATUS s;
    attributes_from_path(c.arg(0), sb, s, &bi);
    if (ok(s)) {
        std::memset(gp<void>(c.arg(2)), 0, size);
        file_stat_info(c.arg(2), cls, sb, bi, 0);
    }
    put_iosb(c.arg(1), s, ok(s) ? size : 0);
    return s;
}

NTSYS(NtQueryAttributesFile) {
    struct stat sb;
    BasicInfo bi{};
    NTSTATUS s;
    attributes_from_path(c.arg(0), sb, s, &bi);
    if (!nt::ok(s)) return s;
    std::memcpy(gp<void>(c.arg(1)), &bi, sizeof(bi));
    return st::SUCCESS;
}

NTSYS(NtQueryFullAttributesFile) {
    struct stat sb;
    BasicInfo bi{};
    NTSTATUS s;
    attributes_from_path(c.arg(0), sb, s, &bi);
    if (!nt::ok(s)) return s;
    std::memset(gp<void>(c.arg(1)), 0, 0x38);
    std::memcpy(gp<void>(c.arg(1)), &bi, 32);
    *gp<u64>(c.arg(1) + 32) = align_up(static_cast<u64>(sb.st_size), 4096);
    *gp<u64>(c.arg(1) + 40) = static_cast<u64>(sb.st_size);
    *gp<u32>(c.arg(1) + 48) = bi.FileAttributes;
    return st::SUCCESS;
}

NTSYS(NtQueryVolumeInformationFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    u64 buf = c.arg(2);
    u32 len = c.arg32(3);
    u32 cls = c.arg32(4);
    u32 written = 0;
    NTSTATUS r = st::SUCCESS;
    switch (cls) {
        case 1: {  // FileFsVolumeInformation
            const char16_t* label = u"Windows";
            const u32 label_bytes = 7 * 2;
            const u32 need = 0x12 + label_bytes;
            written = std::min(len, need);
            if (len < 0x12) {
                r = st::INFO_LENGTH_MISMATCH;
                break;
            }
            if (len < need) r = st::BUFFER_OVERFLOW;
            std::memset(gp<void>(buf), 0, written);
            *gp<u64>(buf) = 134000000000000000ull;
            *gp<u32>(buf + 8) = 0xC1D00001;  // volume serial
            *gp<u32>(buf + 12) = label_bytes;
            *gp<u8>(buf + 16) = 0;  // SupportsObjects
            std::memcpy(gp<void>(buf + 18), label, written - 18);
            break;
        }
        case 2: {  // FileFsLabelInformation
            const char16_t* label = u"Windows";
            const u32 label_bytes = 7 * 2;
            const u32 need = 4 + label_bytes;
            written = need;
            if (len < need) {
                r = st::INFO_LENGTH_MISMATCH;
                break;
            }
            *gp<u32>(buf) = label_bytes;
            std::memcpy(gp<void>(buf + 4), label, label_bytes);
            break;
        }
        case 3: {  // FileFsSizeInformation
            constexpr u32 need = 0x18;
            written = need;
            if (len < need) {
                r = st::INFO_LENGTH_MISMATCH;
                break;
            }
            *gp<u64>(buf) = 1ull << 24;
            *gp<u64>(buf + 8) = 1ull << 22;
            *gp<u32>(buf + 16) = 8;
            *gp<u32>(buf + 20) = 512;
            break;
        }
        case 4: {  // FileFsDeviceInformation {DeviceType, Characteristics}
            constexpr u32 need = 8;
            written = need;
            if (len < need) {
                r = st::INFO_LENGTH_MISMATCH;
                break;
            }
            u32 type = 7;  // FILE_DEVICE_DISK
            u32 chars = 0;
            switch (f->dev) {
                case File::Dev::Pipe: type = 0x11; break;  // FILE_DEVICE_NAMED_PIPE
                case File::Dev::Null: type = 0x15; break;  // FILE_DEVICE_NULL
                case File::Dev::Console: type = 0x50; break;  // FILE_DEVICE_CONSOLE
                default: break;
            }
            *gp<u32>(buf) = type;
            *gp<u32>(buf + 4) = chars;
            break;
        }
        case 5: {  // FileFsAttributeInformation
            const char16_t* fsname = u"NTFS";
            const u32 name_bytes = 4 * 2;
            const u32 need = 0x0C + name_bytes + 2;
            written = need;
            if (len < need) {
                r = st::INFO_LENGTH_MISMATCH;
                break;
            }
            std::memset(gp<void>(buf), 0, need);
            *gp<u32>(buf) = 0x00000003;      // FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK
            *gp<u32>(buf + 4) = 255;         // MaximumComponentNameLength
            *gp<u32>(buf + 8) = name_bytes;  // FileSystemNameLength
            std::memcpy(gp<void>(buf + 12), fsname, name_bytes);
            break;
        }
        case 7: {  // FileFsFullSizeInformation
            constexpr u32 need = 0x20;
            written = need;
            if (len < need) {
                r = st::INFO_LENGTH_MISMATCH;
                break;
            }
            *gp<u64>(buf) = 1ull << 24;
            *gp<u64>(buf + 8) = 1ull << 22;
            *gp<u64>(buf + 16) = 1ull << 22;
            *gp<u32>(buf + 24) = 8;
            *gp<u32>(buf + 28) = 512;
            break;
        }
        default:
            LOG_TRACE("[file] NtQueryVolumeInformationFile class %u not supported", cls);
            r = st::INVALID_INFO_CLASS;
            break;
    }
    put_iosb(c.arg(1), r, written);
    return r;
}

NTSYS(NtDeviceIoControlFile) {
    // (FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, IoControlCode,
    //  InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength)
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    u64 iosb = c.arg(4), event = c.arg(1);
    u32 code = c.arg32(5);
    u64 inbuf = c.arg(6);
    u32 inlen = c.arg32(7);
    u64 outbuf = c.arg(8);
    u32 outlen = c.arg32(9);
    if (f->dev == File::Dev::MountMgr) {
        // IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATH / PATHS: counted target name
        // in, MOUNTMGR_VOLUME_PATHS containing a UTF-16 MULTI_SZ out.
        if (code != 0x6d0030 && code != 0x6d0034) return st::INVALID_DEVICE_REQUEST;
        if (inlen < 2 || outlen < 4) return st::BUFFER_TOO_SMALL;
        auto& as = AddressSpace::get();
        if (!as.readable(inbuf, inlen) || !as.writable(outbuf, outlen)) return st::ACCESS_VIOLATION;
        u32 bytes = *gp<u16>(inbuf);
        if (bytes % 2 || bytes > inlen - 2) return st::INVALID_PARAMETER;
        auto volume = upcase(std::u16string(gp<char16_t>(inbuf + 2), bytes / 2));
        char16_t paths[] = u"C:\0";
        if (volume == u"\\DEVICE\\HARDDISKVOLUME4") paths[0] = u'Z';
        else if (volume != u"\\DEVICE\\HARDDISKVOLUME3") return st::OBJECT_NAME_NOT_FOUND;
        *gp<u32>(outbuf) = sizeof(paths);
        if (outlen < 4 + sizeof(paths)) {
            put_iosb(iosb, st::BUFFER_OVERFLOW, 4);
            return st::BUFFER_OVERFLOW;
        }
        std::memcpy(gp<void>(outbuf + 4), paths, sizeof(paths));
        complete_io(f, event, c.arg(2), c.arg(3), iosb, st::SUCCESS, 4 + sizeof(paths), !file_is_sync(*f));
        return st::SUCCESS;
    }
    if (f->dev == File::Dev::Ksec) {
        if (code == 0x390400) {
            if (inlen < 8 || !AddressSpace::get().readable(inbuf, inlen)) return st::INVALID_PARAMETER;
            auto* request = gp<const u32>(inbuf);
            if (request[0] != 0x1a2b3c4d) return st::INVALID_PARAMETER;
            LOG_TRACE("[ksec] configuration request %x", request[1]);
            // Configuration is immutable; hold registrations until device close.
            if (request[1] == 0x10500 && inlen == 104) {
                auto notify = ref_as<Event>(*gp<u64>(inbuf + 96), ObjType::Event, s);
                if (!notify) return s;
                {
                    std::lock_guard lk(f->mu);
                    static_cast<KsecDevice&>(*f).notifications.push_back(std::move(notify));
                }
                complete_io(f, event, c.arg(2), c.arg(3), iosb, st::SUCCESS, 0, !file_is_sync(*f));
                return st::SUCCESS;
            }
            // BCryptResolveProviders: user-mode RNG interface, default provider.
            // Pointer fields on this wire are offsets, with -1 denoting NULL.
            if (request[1] == 0x20000 && inlen >= 48 && request[10] == 1 &&
                *gp<u64>(inbuf + 8) == UINT64_MAX && *gp<u64>(inbuf + 32) == UINT64_MAX) {
                // Resolve either the RNG interface or an explicit RNG function.
                auto function = *gp<u64>(inbuf + 24);
                if (function == UINT64_MAX) {
                    if (request[4] != 6) return st::NOT_SUPPORTED;
                } else if ((request[4] && request[4] != 6) || function < 48 || function > inlen - 8 ||
                           std::memcmp(gp<void>(inbuf + function), u"RNG", 8)) {
                    return st::NOT_SUPPORTED;
                }
                struct ProviderRefs {
                    u64 count, array, entry;
                    u64 interface, function, provider, properties, property_array, user, kernel;
                    u64 image, flags;
                    char16_t algorithm[4], name[32], dll[24];
                };
                static constexpr ProviderRefs refs{
                    1, offsetof(ProviderRefs, entry), offsetof(ProviderRefs, interface),
                    6, offsetof(ProviderRefs, algorithm), offsetof(ProviderRefs, name), 0, UINT64_MAX,
                    offsetof(ProviderRefs, image), UINT64_MAX, offsetof(ProviderRefs, dll), 0,
                    u"RNG", u"Microsoft Primitive Provider", u"bcryptprimitives.dll"};
                static_assert(offsetof(ProviderRefs, image) == 80 && sizeof(ProviderRefs) == 216);
                if (outlen < 8) return st::BUFFER_TOO_SMALL;
                if (!AddressSpace::get().writable(outbuf, outlen)) return st::ACCESS_VIOLATION;
                if (outlen < sizeof(refs)) {
                    const u32 needed[] = {st::BUFFER_TOO_SMALL, sizeof(refs)};
                    std::memcpy(gp<void>(outbuf), needed, sizeof(needed));
                    put_iosb(iosb, st::BUFFER_OVERFLOW, sizeof(needed));
                    return st::BUFFER_OVERFLOW;
                }
                std::memcpy(gp<void>(outbuf), &refs, sizeof(refs));
                complete_io(f, event, c.arg(2), c.arg(3), iosb, st::SUCCESS, sizeof(refs), !file_is_sync(*f));
                return st::SUCCESS;
            }
            return st::NOT_SUPPORTED;
        }
        return st::INVALID_DEVICE_REQUEST;
    }
    if (f->dev == File::Dev::Cng) {
        if (code == 0x390008) {
            if (outlen && !AddressSpace::get().writable(outbuf, outlen)) return st::ACCESS_VIOLATION;
            for (u32 done = 0; done < outlen;) {
                auto n = ::getrandom(gp<void>(outbuf + done), outlen - done, 0);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) return st::UNSUCCESSFUL;
                done += n;
            }
            complete_io(f, event, c.arg(2), c.arg(3), iosb, st::SUCCESS, outlen, !file_is_sync(*f));
            return st::SUCCESS;
        }
        return st::INVALID_DEVICE_REQUEST;
    }
    if (f->dev == File::Dev::Afd) {
        u64 bytes = 0;
        std::unique_ptr<SocketMessage> packet;
        s = afd_ioctl(*f, c, bytes, packet);
        if (s == st::PENDING)
            return submit_pending(f, event, c.arg(2), c.arg(3), iosb, 0, 0, false, 0, 0, std::move(packet));
        if (ok(s)) complete_io(f, event, c.arg(2), c.arg(3), iosb, s, bytes, !file_is_sync(*f));
        else put_iosb(iosb, s, bytes);
        return s;
    }
    if (f->dev != File::Dev::Console) {
        LOG_TRACE("[ioctl] %x on non-console device", code);
        if (iosb) put_iosb(iosb, st::INVALID_DEVICE_REQUEST, 0);
        event_signal(event);
        return st::INVALID_DEVICE_REQUEST;
    }
    u64 info = 0;
    NTSTATUS r = console_ioctl(*f, code, inbuf, inlen, outbuf, outlen, info);
    if (iosb) put_iosb(iosb, r, info);
    event_signal(event);
    return r;
}

NTSYS(NtFsControlFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    u64 iosb = c.arg(4), event = c.arg(1);
    if (f->dev == File::Dev::Console) {
        u64 info = 0;
        NTSTATUS r = console_ioctl(*f, c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9), info);
        if (iosb) put_iosb(iosb, r, info);
        event_signal(event);
        return r;
    }
    if (f->dev == File::Dev::Pipe) {
        u32 code = c.arg32(5);
        NTSTATUS r = st::INVALID_DEVICE_REQUEST;
        if (code == 0x00110018 && f->directory) {  // FSCTL_PIPE_WAIT
            u64 buf = c.arg(6);
            u32 len = c.arg32(7);
            if (len < 14) return st::INVALID_PARAMETER;
            if (!AddressSpace::get().readable(buf, len)) return st::ACCESS_VIOLATION;
            u32 bytes = *gp<u32>(buf + 8);
            if (!bytes || bytes % 2 || bytes > len - 14) return st::INVALID_PARAMETER;
            std::u16string name = u"\\Device\\NamedPipe\\";
            name.append(gp<char16_t>(buf + 14), bytes / 2);
            i64 fallback = 0;
            u64 deadline = 0;
            for (;;) {
                int fd = -1;
                r = client().wait_pipe(name, fd, fallback);
                if (r != st::PENDING) break;
                if (!deadline) {
                    i64 ticks = *gp<u8>(buf + 12) ? *gp<i64>(buf) : fallback;
                    u64 now = system_time_100ns();
                    deadline = ticks <= 0 ? now - u64(ticks) : u64(ticks);
                }
                pollfd pfd{fd, POLLIN, 0};
                for (;;) {
                    u64 now = system_time_100ns();
                    if (now >= deadline) {
                        r = st::IO_TIMEOUT;
                        break;
                    }
                    int ms = std::min<u64>((deadline - now + 9999) / 10000, INT32_MAX);
                    int n = ::poll(&pfd, 1, ms);
                    if (n > 0) break;
                    if (n < 0 && errno != EINTR) {
                        r = errno_status(errno);
                        break;
                    }
                }
                ::close(fd);
                if (r != st::PENDING) break;
            }
            complete_plain(event, iosb, r, 0);
            return r;
        }
        if (code == 0x0011400c) {  // FSCTL_PIPE_PEEK
            u64 buf = c.arg(8);
            u32 len = c.arg32(9), copied = 0;
            if (len < sizeof(PipePeek)) return st::BUFFER_TOO_SMALL;
            if (!AddressSpace::get().writable(buf, len)) return st::ACCESS_VIOLATION;
            r = pipe_peek(*f, *gp<PipePeek>(buf), len - sizeof(PipePeek), copied);
            complete_plain(event, iosb, r, ok(r) || r == st::BUFFER_OVERFLOW ? sizeof(PipePeek) + copied : 0);
            return r;
        }
        if (code == 0x00110008 && f->pipe_server_end) {  // FSCTL_PIPE_LISTEN
            // The client can win the race with ConnectNamedPipe. In that case
            // no overlapped request was queued, so do not signal completion.
            int fd = -1;
            r = client().listen_pipe(f->server_obj, fd);
            if (!ok(r)) return r;
            if (!file_is_sync(*f)) {
                auto listen = std::make_unique<SocketMessage>();
                listen->poll_fd = fd;
                listen->collect = [] { return 0u; };
                return submit_pending(f, event, c.arg(2), c.arg(3), iosb, 0, 0, false, 0, 0, std::move(listen));
            }
            pollfd pfd{fd, POLLIN, 0};
            int n;
            do n = ::poll(&pfd, 1, -1); while (n < 0 && errno == EINTR && !thread_terminating());
            if (n < 0) r = errno_status(errno);
            ::close(fd);
        } else if (code == 0x00110004) r = st::SUCCESS;  // PIPE_DISCONNECT
        LOG_TRACE("[pipe] fsctl %x -> 0x%x", code, r);
        if (iosb) put_iosb(iosb, r, 0);
        event_signal(event);
        return r;
    }
    if (iosb) put_iosb(iosb, st::INVALID_DEVICE_REQUEST, 0);
    event_signal(event);
    return st::INVALID_DEVICE_REQUEST;
}

NTSYS(NtCreateNamedPipeFile) {
    u64 handle_out = c.arg(0);
    u32 access = c.arg32(1);
    u64 attrs = c.arg(2);
    u64 iosb = c.arg(3);
    if (!handle_out) return st::ACCESS_VIOLATION;
    std::u16string path;
    NTSTATUS s = object_path(attrs, path);
    if (!nt::ok(s)) return s;
    path = canonical_pipe_path(std::move(path));
    std::u16string up = upcase(path);
    const bool root = path.empty() || up == u"\\DEVICE\\NAMEDPIPE" || up == u"\\DEVICE\\NAMEDPIPE\\";
    if (!root) {
        if (up.rfind(u"\\DEVICE\\NAMEDPIPE\\", 0) != 0) {
            if (path.rfind(u"\\Device\\", 0) == 0) path = u"\\Device\\NamedPipe\\" + path.substr(8);
            else path = u"\\Device\\NamedPipe\\" + path;
        }
    } else {
        path.clear();
    }
    u32 options = c.arg32(6);
    bool message = c.arg32(7) & 1, read_message = c.arg32(8) & 1;
    if (read_message && !message) return st::INVALID_PARAMETER;
    if (!c.arg32(10)) return st::INVALID_PARAMETER;
    if (c.arg(13) && !AddressSpace::get().readable(c.arg(13), 8)) return st::ACCESS_VIOLATION;
    i64 timeout = c.arg(13) ? *gp<i64>(c.arg(13)) : 0;
    auto pi = client().create_pipe(path, options, message, read_message, c.arg32(5) == FILE_CREATE,
                                   c.arg32(10), timeout ? timeout : -500000);
    if (!nt::ok(pi.status)) return pi.status;
    auto f = std::make_shared<File>();
    f->fd = pi.fd;
    f->owns_fd = true;
    f->dev = File::Dev::Pipe;
    f->pipe_name = pi.name;
    f->pipe_server_end = true;
    f->pipe_message = pi.message;
    f->pipe_read_message = read_message;
    f->nt_path = pi.name;
    f->access = access;
    f->options = options;
    f->server_obj = pi.objid;
    init_file_wait(*f);
    if (root) t_pending_anon_pipes.push_back(pi.name);
    *gp<u64>(handle_out) = handles().insert(f, access, handle_attributes(attrs));
    put_iosb(iosb, st::SUCCESS, 2);  // FILE_CREATED
    return st::SUCCESS;
}

// ---- directory enumeration ------------------------------------------------------------------

struct LinuxDirent64 {
    u64 d_ino;
    i64 d_off;
    u16 d_reclen;
    u8 d_type;
    char d_name[];
};

static char16_t lower_ascii(char16_t c) {
    return (c >= u'A' && c <= u'Z') ? static_cast<char16_t>(c - u'A' + u'a') : c;
}

static bool wildcard_match(const std::u16string& s, const std::u16string& pat) {
    size_t si = 0, pi = 0, star = static_cast<size_t>(-1), mark = 0;
    while (si < s.size()) {
        if (pi < pat.size()) {
            char16_t c = pat[pi];
            if (c == u'*' || c == u'<') {  // DOS_STAR ('<') is emitted by kernelbase
                star = pi++;
                mark = si;
                continue;
            }
            if (c == u'?' || c == u'>') {
                ++si;
                ++pi;
                continue;
            }
            if (c == u'"') {  // DOS_DOT: dot, or end-of-name
                if (s[si] == u'.') {
                    ++si;
                    ++pi;
                    continue;
                }
            } else if (lower_ascii(c) == lower_ascii(s[si])) {
                ++si;
                ++pi;
                continue;
            }
        }
        if (star != static_cast<size_t>(-1)) {
            pi = star + 1;
            si = ++mark;
        } else {
            return false;
        }
    }
    while (pi < pat.size() && (pat[pi] == u'*' || pat[pi] == u'<' || pat[pi] == u'"')) ++pi;
    return pi == pat.size();
}

static u32 directory_name_offset(u32 cls) {
    switch (cls) {
        case 1: return 0x40;   // FileDirectoryInformation
        case 2: return 0x44;   // FileFullDirectoryInformation
        case 3: return 94;     // FileBothDirectoryInformation
        case 12: return 12;    // FileNamesInformation
        case 37: return 104;   // FileIdBothDirectoryInformation
        case 38: return 80;    // FileIdFullDirectoryInformation
        case 60: return 88;    // FileIdExtdDirectoryInformation
        default: return static_cast<u32>(-1);
    }
}

static BasicInfo directory_entry_basic(int dirfd, const char* name, struct stat& sb) {
    if (fstatat(dirfd, name, &sb, AT_SYMLINK_NOFOLLOW) != 0) {
        sb = {};
        return BasicInfo{};
    }
    struct statx sx{};
    bool ok = ::statx(dirfd, name, AT_SYMLINK_NOFOLLOW | AT_STATX_SYNC_AS_STAT,
                      STATX_BTIME | STATX_ATIME | STATX_MTIME | STATX_CTIME, &sx) == 0;
    return basic_with_statx(sb, ok ? &sx : nullptr);
}

static void fill_directory_entry(u32 cls, u64 p, u32 index, const std::u16string& name, const struct stat& sb,
                                 const BasicInfo& bi, u32 name_off) {
    u32 name_bytes = static_cast<u32>(name.size() * 2);
    std::memcpy(gp<void>(p + name_off), name.data(), name_bytes);
    if (cls == 12) {
        *gp<u32>(p + 0) = 0;
        *gp<u32>(p + 4) = index;
        *gp<u32>(p + 8) = name_bytes;
        return;
    }
    *gp<u32>(p + 0) = 0;  // NextEntryOffset, patched when another entry follows
    *gp<u32>(p + 4) = index;
    *gp<u64>(p + 8) = bi.CreationTime;
    *gp<u64>(p + 16) = bi.LastAccessTime;
    *gp<u64>(p + 24) = bi.LastWriteTime;
    *gp<u64>(p + 32) = bi.ChangeTime;
    u64 size = static_cast<u64>(sb.st_size);
    *gp<u64>(p + 40) = size;
    *gp<u64>(p + 48) = align_up(size, 4096);
    *gp<u32>(p + 56) = bi.FileAttributes;
    *gp<u32>(p + 60) = name_bytes;
    *gp<u32>(p + 64) = 0;  // EaSize
    if (cls == 3 || cls == 37) {
        *gp<u8>(p + 68) = 0;  // ShortNameLength
    }
    if (cls == 37) *gp<u64>(p + 96) = static_cast<u64>(sb.st_ino);
    if (cls == 38) *gp<u64>(p + 72) = static_cast<u64>(sb.st_ino);
    if (cls == 60) {
        *gp<u32>(p + 68) = 0;  // ReparsePointTag
        *gp<u64>(p + 72) = static_cast<u64>(sb.st_ino);
        *gp<u64>(p + 80) = 0;
    }
}

static NTSTATUS query_directory(Call& c, bool extended) {
    u64 event = c.arg(1);
    u64 iosb = c.arg(4);
    u64 buf = c.arg(5);
    u32 len = c.arg32(6);
    u32 cls = c.arg32(7);
    bool single = false, restart = false;
    u64 name_ptr = 0;
    if (!extended) {
        single = c.flag(8);
        name_ptr = c.arg(9);
        restart = c.flag(10);
    } else {
        u32 flags = c.arg32(8);
        single = (flags & 0x2) != 0;
        restart = (flags & 0x1) != 0;
        name_ptr = c.arg(9);
    }
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    if (!f->directory || f->fd < 0) return st::NOT_A_DIRECTORY;
    if (len && (!buf || !AddressSpace::get().writable(buf, len))) return st::ACCESS_VIOLATION;
    u32 name_off = directory_name_offset(cls);
    if (name_off == static_cast<u32>(-1)) return st::INVALID_INFO_CLASS;

    std::lock_guard lk(f->mu);
    if (!f->dir_pattern_set) {
        f->dir_pattern = name_ptr ? read_ustr(name_ptr) : std::u16string();
        f->dir_pattern_set = true;
    }
    const std::u16string& pattern = f->dir_pattern;
    if (restart && ::lseek(f->fd, 0, SEEK_SET) < 0) {
        s = errno_status(errno);
        complete_plain(event, iosb, s, 0);
        return s;
    }
    LOG_TRACE("[file] query dir handle %llx cls %u len %u single=%d restart=%d pattern='%s'",
              (unsigned long long)c.arg(0), cls, len, single, restart, narrow(pattern).c_str());
    off_t resume = ::lseek(f->fd, 0, SEEK_CUR);
    if (resume < 0) resume = 0;

    u8 dent_buf[8192];
    u32 used = 0, count = 0, index = 0, prev_off = 0;
    bool stop = false;
    while (!stop) {
        ssize_t n = ::syscall(SYS_getdents64, f->fd, dent_buf, sizeof(dent_buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            s = errno_status(errno);
            complete_plain(event, iosb, s, 0);
            return s;
        }
        if (n == 0) break;
        for (ssize_t off = 0; off < n;) {
            auto* de = reinterpret_cast<LinuxDirent64*>(dent_buf + off);
            if (!de->d_reclen || off + de->d_reclen > n) {
                off = n;
                break;
            }
            off += de->d_reclen;
            const char* dname = de->d_name;
            if (!std::strcmp(dname, ".") || !std::strcmp(dname, "..")) {
                resume = de->d_off;
                continue;
            }
            std::u16string name = widen(std::string(dname));
            if (!pattern.empty() && !wildcard_match(name, pattern)) {
                resume = de->d_off;
                continue;
            }
            u32 name_bytes = static_cast<u32>(name.size() * 2);
            u32 need = name_off + name_bytes;
            u32 padded = (need + 7) & ~7u;
            if (used == 0 && padded > len) {
                ::lseek(f->fd, resume, SEEK_SET);
                complete_plain(event, iosb, st::INFO_LENGTH_MISMATCH, need);
                return st::INFO_LENGTH_MISMATCH;
            }
            if (used + padded > len) {
                stop = true;
                break;
            }
            if (count) *gp<u32>(buf + prev_off) = used - prev_off;
            struct stat sb {};
            BasicInfo bi = directory_entry_basic(f->fd, dname, sb);
            std::memset(gp<void>(buf + used), 0, padded);
            fill_directory_entry(cls, buf + used, index++, name, sb, bi, name_off);
            prev_off = used;
            used += padded;
            ++count;
            resume = de->d_off;
            if (single) {
                stop = true;
                break;
            }
        }
    }
    ::lseek(f->fd, resume, SEEK_SET);
    if (!count) {
        complete_plain(event, iosb, st::NO_MORE_FILES, 0);
        return st::NO_MORE_FILES;
    }
    complete_plain(event, iosb, st::SUCCESS, used);
    return st::SUCCESS;
}

NTSYS(NtQueryDirectoryFile) { return query_directory(c, false); }
NTSYS(NtQueryDirectoryFileEx) { return query_directory(c, true); }

}  // namespace nt
