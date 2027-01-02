#include <sys/stat.h>
#include <sys/socket.h>
#include <unistd.h>
#include <poll.h>
#include <atomic>
#include <cerrno>
#include <memory>
#include <mutex>
#include <cstring>

#include "file_completion.hpp"
#include "file_handle.hpp"
#include "driver_file.hpp"
#include "file_pending.hpp"
#include "pipe_message.hpp"
#include "fs.hpp"
#include "console.hpp"
#include "kernel_client.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {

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
            s = submit_pending(f, c.arg(1), c.arg(2), c.arg(3), c.arg(4), 0, 0, false, 0, ticket, fd);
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
    // The acquire load is the range check, just like a server check before local I/O.
    // Never bypass key validation or the server's overflow rejection.
    if (len <= UINT64_MAX - at && handles().range_unlocked(f.server_obj)) return st::SUCCESS;
    NTSTATUS s = client().file_range(f.server_obj, op, at, len, key ? *gp<u32>(key) : 0);
    if (!ok(s)) put_iosb(iosb, s, 0);
    return s;
}

NTSYS(NtReadFile) {
    NTSTATUS s;
    u32 granted;
    auto f = file_of(c.arg(0), s, &granted, 1);
    if (!f) return s;
    if (f->dev == File::Dev::Driver) return driver_io_call(c, f, granted, driver_io::Op::Read);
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
        duplicate_access(ObjType::File, 0x1f01ff, granted);
        if (!(granted & 1)) return st::ACCESS_DENIED;
        if (async_handle && static_cast<ConKind>(f->con) == ConKind::CurrentIn)
            return submit_console(f, event_raw, apc_routine, apc_context, iosb, buf, len, false);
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

// CopyFileW uses explicit offsets even for synchronous disk handles.
// Complete inline without changing either handle's current file position.
NTSYS(NtCopyFileChunk) {
    NTSTATUS status;
    auto source = file_of(c.arg(0), status, nullptr, 1);
    if (!source) return status;
    auto destination = file_of(c.arg(1), status, nullptr, 2);
    if (!destination) return status;
    if (source->dev != File::Dev::Disk || destination->dev != File::Dev::Disk ||
        source->directory || destination->directory) return st::INVALID_DEVICE_REQUEST;
    auto& vm = AddressSpace::get();
    u64 event = c.arg(2), iosb = c.arg(3);
    if (!vm.writable(iosb, 16) || !vm.readable(c.arg(5), 8) || !vm.readable(c.arg(6), 8))
        return st::ACCESS_VIOLATION;
    if (event && !ref_as<Event>(event & ~1ull, ObjType::Event, status)) return status;
    if (c.arg(7) || c.arg(8)) return st::NOT_SUPPORTED;
    if (c.arg32(9)) return st::INVALID_PARAMETER;
    off_t from, to;
    std::memcpy(&from, gp<void>(c.arg(5)), sizeof(from));
    std::memcpy(&to, gp<void>(c.arg(6)), sizeof(to));
    u32 length = c.arg32(4);
    if (from < 0 || to < 0 || from > INT64_MAX-length || to > INT64_MAX-length) return st::INVALID_PARAMETER;
    u32 done = 0;
    status = st::SUCCESS;
    while (done < length) {
        auto n = ::copy_file_range(source->fd, &from, destination->fd, &to, length-done, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { status = errno_status(errno); break; }
        if (!n) break;
        done += n;
    }
    complete_io(destination, event, 0, 0, iosb, status, done, !file_is_sync(*destination));
    return status;
}

NTSYS(NtWriteFile) {
    NTSTATUS s;
    u32 granted;
    auto f = file_of(c.arg(0), s, &granted, 6);
    if (!f) return s;
    if (f->dev == File::Dev::Driver) return driver_io_call(c, f, granted, driver_io::Op::Write);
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
        duplicate_access(ObjType::File, 0x1f01ff, granted);
        if (!(granted & 6)) return st::ACCESS_DENIED;
        if (async_handle && static_cast<ConKind>(f->con) == ConKind::CurrentOut)
            return submit_console(f, event_raw, apc_routine, apc_context, iosb, buf, len, true);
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
