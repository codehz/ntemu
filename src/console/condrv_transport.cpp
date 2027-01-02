#include "condrv_transport.hpp"
#include "console.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "wire/native_condrv.hpp"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif

namespace nt::condrv {
namespace {
proto::BufOut request(const File& f, u32 code) {
    proto::BufOut out;
    out.w32(code);
    out.wbytes(f.con_key);
    return out;
}

struct Fd {
    int value = -1;
    Fd() = default;
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    ~Fd() { if (value >= 0) ::close(value); }
};

// One channel per conhost, shared by all its server handles and threads.
std::mutex channel_mutex;
Fd channel;

NTSTATUS register_server(const proto::BufOut& q) {
    std::lock_guard lock(channel_mutex);
    Fd fd;
    auto r = client().console_request(q, -1, &fd.value);
    auto status = r.r32();
    if (!r.ok || r.at != r.n) return st::UNSUCCESSFUL;
    if (status != st::SUCCESS) return status;
    if (fd.value >= 0) {
        int type;
        socklen_t len = sizeof(type);
        if (::getsockopt(fd.value, SOL_SOCKET, SO_TYPE, &type, &len) || type != SOCK_SEQPACKET)
            return st::UNSUCCESSFUL;
    }
    std::swap(channel.value, fd.value);
    return status;
}

// Normalize the driver's reply to the runtime layout. Like console_request,
// the returned view is valid until this thread's next request. Never hold
// the channel lock across the wait for a pending ReadIo.
proto::BufIn server_request(proto::BufOut& q, NativeCommand cmd, int* notify = nullptr, u64 source = 0) {
    size_t payload = cmd.code == WriteOutput || cmd.code == CompleteIo ? cmd.length : 0;
    std::unique_lock lock(channel_mutex);
    if (channel.value < 0) {
        lock.unlock();
        if (payload) q.raw(gp<void>(source), payload);
        return client().console_request(q, -1, notify);
    }
    static thread_local auto buffer = std::make_unique_for_overwrite<proto::RecvBuffer>();
    auto failure = [](NTSTATUS status) {
        std::memcpy(buffer->data(), &status, sizeof(status));
        return proto::BufIn(std::span(*buffer).first(sizeof(status)));
    };
    // The kernel gathers validated conhost bytes directly into the packet.
    iovec parts[] = {{&cmd, sizeof(cmd)}, {gp<void>(source), payload}};
    msghdr msg{};
    msg.msg_iov = parts;
    msg.msg_iovlen = 2;
    ssize_t n;
    do n = ::sendmsg(channel.value, &msg, MSG_NOSIGNAL); while (n < 0 && errno == EINTR);
    if (n < 0 && errno == EFAULT) return failure(st::ACCESS_VIOLATION);
    if (n != ssize_t(sizeof(cmd) + payload)) return failure(st::PIPE_DISCONNECTED);

    NativeReply reply{};
    const size_t prefix = cmd.code == ReadInput || cmd.code == WriteOutput ? 8 : 4;
    parts[0] = {&reply, sizeof(reply)};
    parts[1] = {buffer->data() + prefix, buffer->size() - prefix};
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))];
    msg.msg_control = control;
    msg.msg_controllen = CMSG_LEN(sizeof(int)); // Room for exactly one fd, not alignment padding.
    do n = ::recvmsg(channel.value, &msg, MSG_CMSG_CLOEXEC); while (n < 0 && errno == EINTR);
    if (n < 0) return failure(st::PIPE_DISCONNECTED);
    Fd fd;
    if (auto c = CMSG_FIRSTHDR(&msg)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS || c->cmsg_len != CMSG_LEN(sizeof(int)))
            return failure(st::UNSUCCESSFUL);
        std::memcpy(&fd.value, CMSG_DATA(c), sizeof(int));
    }
    if (!n) return failure(st::PIPE_DISCONNECTED);
    size_t bytes = cmd.code == ReadIo || cmd.code == ReadInput ? reply.length : 0;
    bool pending = reply.status == st::PENDING;
    if ((msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) || n != ssize_t(sizeof(reply) + bytes) ||
        reply.length > cmd.length || (cmd.code == CompleteIo && reply.length) ||
        pending != (fd.value >= 0) || (pending && (!notify || reply.length)))
        return failure(st::UNSUCCESSFUL);
    if (pending) std::swap(*notify, fd.value);
    std::memcpy(buffer->data(), &reply, prefix);
    return proto::BufIn(std::span(*buffer).first(prefix + bytes));
}

NTSTATUS wait_ready(int fd, int timeout) {
    if (fd < 0) return st::PIPE_DISCONNECTED;
    pollfd p{fd, POLLIN, 0};
    int n;
    do n = ::poll(&p, 1, timeout); while (n < 0 && errno == EINTR);
    return n > 0 && (p.revents & POLLIN) ? st::SUCCESS : st::PIPE_DISCONNECTED;
}

NTSTATUS wait_server(int fd) {
    // A driver crash closes the channel but cannot close our eventfd copy.
    // Wait for either completion or peer hangup without holding the RPC lock.
    std::unique_lock lock(channel_mutex);
    if (channel.value < 0) {
        lock.unlock();
        return wait_ready(fd, -1);
    }
    pollfd fds[]{{fd, POLLIN, 0}, {channel.value, 0, 0}};
    lock.unlock();
    int n;
    do n = ::poll(fds, 2, -1); while (n < 0 && errno == EINTR);
    return n > 0 && (fds[0].revents & POLLIN) ? st::SUCCESS : st::PIPE_DISCONNECTED;
}

NTSTATUS transfer(const File& f, u32 code, u64 id, Transfer t, u64& info) {
    bool write = code == WriteOutput;
    if (write && !t.size) t.offset = 0;
    if (t.size > max_transfer || t.offset > max_transfer || (write && t.size > max_transfer - t.offset))
        return st::INVALID_PARAMETER;
    auto& vm = AddressSpace::get();
    if (t.size && !(write ? vm.readable(t.data, t.size) : vm.writable(t.data, t.size)))
        return st::ACCESS_VIOLATION;

    auto q = request(f, code);
    q.w64(id);
    const auto prefix = q.b.size();
    if (prefix + 8 >= proto::kMaxPayload) return st::INVALID_PARAMETER;
    const u32 limit = proto::kMaxPayload - 8 - (write ? prefix : 0);
    u32 done = 0;
    do {
        u32 chunk = std::min(limit, t.size - done);
        q.b.resize(prefix);
        q.w32(t.offset + done);
        q.w32(chunk);
        auto r = server_request(q, {code, chunk, id, t.offset + done, 0, 0}, nullptr, t.data + done);
        auto status = r.r32();
        if (!ok(status)) return status;
        u32 count = r.r32();
        if (!r.ok || count > chunk || r.n - r.at != (write ? 0 : count)) return st::UNSUCCESSFUL;
        if (write && count != chunk) return st::UNSUCCESSFUL;
        if (!write && count) {
            if (!vm.writable(t.data + done, count)) return st::ACCESS_VIOLATION;
            std::memcpy(gp<void>(t.data + done), r.p + r.at, count);
        }
        done += count;
        if (count < chunk) break;
    } while (done < t.size);
    info = done;
    return st::SUCCESS;
}

NTSTATUS complete(const File& f, Complete c) {
    auto q = request(f, CompleteIo);
    q.w64(c.id);
    q.w32(c.status);
    q.w64(c.information);
    auto& w = c.write;
    if (w.size && q.b.size() + 8 + w.size > proto::kMaxPayload) {
        u64 written;
        auto s = transfer(f, WriteOutput, c.id, w, written);
        if (!ok(s)) return s;
        w.size = 0;
    }
    q.w32(w.size ? w.offset : 0);
    q.w32(w.size);
    if (w.size && !AddressSpace::get().readable(w.data, w.size)) return st::ACCESS_VIOLATION;
    auto r = server_request(q, {CompleteIo, w.size, c.id, w.size ? w.offset : 0, c.status, c.information},
                            nullptr, w.data);
    auto status = r.r32();
    return r.ok ? status : st::UNSUCCESSFUL;
}

bool store(int fd, std::span<const u8> bytes, off_t offset) {
    return bytes.empty() || ::pwrite(fd, bytes.data(), bytes.size(), offset) == ssize_t(bytes.size());
}
} // namespace

NTSTATUS enqueue(const File& target, Function fn, std::span<const u8> input,
                 std::span<const u8> output, u64& id, int& notify) {
    auto q = request(target, Submit);
    q.w32(static_cast<u32>(fn));
    q.w32(target.con);
    q.w64(target.con_object);
    q.w32(input.size());
    q.w32(output.size());
    Fd data;
    if (input.size() + output.size() > InlineLimit) {
        data.value = ::memfd_create("ntemu-condrv", MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL);
        constexpr int seals = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
        if (data.value < 0 || !store(data.value, input, 0) || !store(data.value, output, input.size()) ||
            ::fcntl(data.value, F_ADD_SEALS, seals) < 0) return st::INSUFFICIENT_RESOURCES;
    } else {
        if (!input.empty()) q.raw(input.data(), input.size());
        if (!output.empty()) q.raw(output.data(), output.size());
    }
    auto r = client().console_request(q, data.value, &notify);
    auto status = r.r32();
    if (!r.ok) return st::UNSUCCESSFUL;
    if (!ok(status) || fn == Function::Close) return status;
    id = r.r64();
    return r.ok ? status : st::UNSUCCESSFUL;
}

void cancel(const File& target, u64 id) try {
    auto q = request(target, Cancel);
    q.w64(id);
    client().console_request(q);
} catch (const std::bad_alloc&) {
    // Best effort: allocation failure must not suppress local completion.
}

NTSTATUS submit(const File& target, Function fn, std::span<const u8> input, std::span<u8> output, u64& info) {
    info = 0;
    if (input.size() > max_transfer || output.size() > max_transfer) return st::INVALID_PARAMETER;
    u64 id = 0;
    {
        Fd notify;
        auto s = enqueue(target, fn, input, output, id, notify.value);
        if (!ok(s) || fn == Function::Close) return s;
        s = wait_ready(notify.value, -1);
        if (!ok(s)) return s;
    }
    return take(target, id, output, info);
}

NTSTATUS take(const File& target, u64 id, std::span<u8> output, u64& info) {
    auto q = request(target, Take);
    q.w64(id);
    Fd data;
    auto r = client().console_request(q, -1, &data.value);
    auto status = r.r32();
    if (!ok(status) && r.at == r.n) return status;
    auto information = r.r64();
    if (!r.ok) return st::UNSUCCESSFUL;
    if (output.size() > InlineLimit) {
        if (data.value < 0 || ::pread(data.value, output.data(), output.size(), 0) != ssize_t(output.size()))
            return st::UNSUCCESSFUL;
    } else {
        if (r.n - r.at != output.size()) return st::UNSUCCESSFUL;
        if (!output.empty()) std::memcpy(output.data(), r.p + r.at, output.size());
    }
    info = information;
    return status;
}

NTSTATUS server_io(File& f, u32 code, u64 in, u32 len, u64 out, u32 size, u64& info) {
    auto& vm = AddressSpace::get();
    info = 0;
    auto kind = static_cast<ConKind>(f.con);
    LOG_TRACE("[condrv] server ioctl=%x in=%u out=%u", code, len, size);
    if (code == LaunchServer) {
        if (kind != ConKind::Reference) return st::INVALID_HANDLE;
        auto q = request(f, code);
        q.w32(g_verbose);
        Fd fd;
        auto s = client().console_request(q, diagnostic_fd, &fd.value).r32();
        if (!ok(s)) return s;
        s = wait_ready(fd.value, 10000);
        if (!ok(s)) return s;
        return client().console_request(request(f, GetServerPid)).r32();
    }
    if (code == GetServerPid) {
        if (size < sizeof(u64)) return st::BUFFER_TOO_SMALL;
        if (!vm.writable(out, sizeof(u64))) return st::ACCESS_VIOLATION;
        auto r = client().console_request(request(f, code));
        auto s = r.r32();
        if (!ok(s)) return s;
        auto pid = r.r64();
        if (!r.ok) return st::UNSUCCESSFUL;
        std::memcpy(gp<void>(out), &pid, sizeof(pid));
        info = sizeof(pid);
        return st::SUCCESS;
    }
    if (kind != ConKind::Server) return st::INVALID_HANDLE;
    if (len && !vm.readable(in, len)) return st::ACCESS_VIOLATION;
    if (code == SetServerInformation) {
        if (len != sizeof(u64)) return st::INVALID_PARAMETER;
        u64 handle;
        std::memcpy(&handle, gp<void>(in), sizeof(handle));
        auto obj = handles().get(handle);
        if (!obj || obj->type != ObjType::Event) return st::INVALID_HANDLE;
        auto q = request(f, code);
        q.w64(obj->server_obj);
        return register_server(q);
    }
    if (code == ReadInput || code == WriteOutput) {
        if (len != sizeof(Operation)) return st::INVALID_PARAMETER;
        Operation op;
        std::memcpy(&op, gp<void>(in), sizeof(op));
        return transfer(f, code, op.id, op.transfer, info);
    }
    // A pending ReadIo retries only the read, never the attached completion.
    if (code == CompleteIo || (code == ReadIo && len)) {
        if (len != sizeof(Complete)) return st::INVALID_PARAMETER;
        Complete c;
        std::memcpy(&c, gp<void>(in), sizeof(c));
        auto s = complete(f, c);
        if (!ok(s) || code == CompleteIo) return s;
    }
    if (code == ReadIo) {
        if (size < sizeof(Descriptor)) return st::BUFFER_TOO_SMALL;
        if (!vm.writable(out, size)) return st::ACCESS_VIOLATION;
        auto q = request(f, code);
        u32 capacity = std::min<u32>(size, proto::kMaxPayload - 4);
        q.w32(capacity);
        for (;;) {
            Fd fd;
            auto r = server_request(q, {ReadIo, capacity, 0, 0, 0, 0}, &fd.value);
            auto status = r.r32();
            if (status == st::PENDING) {
                auto s = wait_server(fd.value);
                if (!ok(s)) return s;
                continue;
            }
            if (!ok(status)) return status;
            if (!r.ok || r.n - r.at > size || r.n - r.at < sizeof(Descriptor)) return st::UNSUCCESSFUL;
            if (!vm.writable(out, r.n - r.at)) return st::ACCESS_VIOLATION;
            info = r.n - r.at;
            std::memcpy(gp<void>(out), r.p + r.at, info);
            return st::SUCCESS;
        }
    }
    return st::INVALID_DEVICE_REQUEST;
}
} // namespace nt::condrv
