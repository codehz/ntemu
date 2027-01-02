#include "condrv_transport.hpp"
#include "console.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "wire/native_condrv.hpp"
#include "wire/driver_io.hpp"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <mutex>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace nt::condrv {
namespace {
proto::BufOut request(const File& f, u32 code) {
    proto::BufOut out;
    out.w32(code);
    out.wbytes(f.con_key);
    return out;
}

using driver_io::Fd;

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
    int type;
    socklen_t len = sizeof(type);
    if (fd.value < 0 || ::getsockopt(fd.value, SOL_SOCKET, SO_TYPE, &type, &len) || type != SOCK_SEQPACKET)
        return st::UNSUCCESSFUL;
    std::swap(channel.value, fd.value);
    return status;
}

// Conhost talks directly to the driver. The channel lock covers one packet
// exchange, never the wait for a pending ReadIo.
NativeReply server_request(NativeCommand cmd, u64 data, int* notify = nullptr) {
    std::lock_guard lock(channel_mutex);
    if (channel.value < 0) return {st::PIPE_DISCONNECTED, 0};
    bool read = cmd.code == ReadIo || cmd.code == ReadInput;
    size_t payload = read ? 0 : cmd.length;
    iovec parts[] = {{&cmd, sizeof(cmd)}, {gp<void>(data), payload}};
    msghdr msg{};
    msg.msg_iov = parts;
    msg.msg_iovlen = 2;
    ssize_t n;
    do n = ::sendmsg(channel.value, &msg, MSG_NOSIGNAL); while (n < 0 && errno == EINTR);
    if (n < 0 && errno == EFAULT) return {st::ACCESS_VIOLATION, 0};
    if (n != ssize_t(sizeof(cmd) + payload)) return {st::PIPE_DISCONNECTED, 0};

    NativeReply reply{};
    static proto::RecvBuffer buffer;
    parts[0] = {&reply, sizeof(reply)};
    parts[1] = {buffer.data(), read ? cmd.length : 0};
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))];
    msg.msg_control = control;
    msg.msg_controllen = CMSG_LEN(sizeof(int)); // Room for exactly one fd, not alignment padding.
    do n = ::recvmsg(channel.value, &msg, MSG_CMSG_CLOEXEC); while (n < 0 && errno == EINTR);
    if (n < 0) return {st::PIPE_DISCONNECTED, 0};
    Fd fd;
    if (auto c = CMSG_FIRSTHDR(&msg)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS || c->cmsg_len != CMSG_LEN(sizeof(int)))
            return {st::UNSUCCESSFUL, 0};
        std::memcpy(&fd.value, CMSG_DATA(c), sizeof(int));
    }
    if (!n) return {st::PIPE_DISCONNECTED, 0};
    size_t bytes = read ? reply.length : 0;
    bool pending = reply.status == st::PENDING;
    if ((msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) || n != ssize_t(sizeof(reply) + bytes) ||
        reply.length > cmd.length || (cmd.code == CompleteIo && reply.length) ||
        pending != (fd.value >= 0) || (pending && (!notify || reply.length)))
        return {st::UNSUCCESSFUL, 0};
    if (pending) {
        std::swap(*notify, fd.value);
        return reply;
    }
    if (!ok(reply.status)) return reply;
    if (cmd.code == ReadIo && bytes < sizeof(Descriptor)) return {st::UNSUCCESSFUL, 0};
    if (bytes) {
        if (!AddressSpace::get().writable(data, bytes)) return {st::ACCESS_VIOLATION, 0};
        std::memcpy(gp<void>(data), buffer.data(), bytes);
    }
    return reply;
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
    // Wait for either completion or peer hangup without holding the channel lock.
    std::unique_lock lock(channel_mutex);
    if (channel.value < 0) return st::PIPE_DISCONNECTED;
    pollfd fds[]{{fd, POLLIN, 0}, {channel.value, 0, 0}};
    lock.unlock();
    int n;
    do n = ::poll(fds, 2, -1); while (n < 0 && errno == EINTR);
    return n > 0 && (fds[0].revents & POLLIN) ? st::SUCCESS : st::PIPE_DISCONNECTED;
}

NTSTATUS transfer(u32 code, u64 id, Transfer t, u64& info) {
    bool write = code == WriteOutput;
    if (write && !t.size) t.offset = 0;
    if (t.size > max_transfer || t.offset > max_transfer || (write && t.size > max_transfer - t.offset))
        return st::INVALID_PARAMETER;
    auto& vm = AddressSpace::get();
    if (t.size && !(write ? vm.readable(t.data, t.size) : vm.writable(t.data, t.size)))
        return st::ACCESS_VIOLATION;

    u32 done = 0;
    do {
        u32 chunk = std::min<u32>(proto::kMaxPayload, t.size - done);
        auto reply = server_request({code, chunk, id, t.offset + done, 0, 0}, t.data + done);
        if (!ok(reply.status)) return reply.status;
        if (write && reply.length != chunk) return st::UNSUCCESSFUL;
        done += reply.length;
        if (reply.length < chunk) break;
    } while (done < t.size);
    info = done;
    return st::SUCCESS;
}

NTSTATUS complete(Complete c) {
    auto& w = c.write;
    if (w.size > proto::kMaxPayload) {
        u64 written;
        auto s = transfer(WriteOutput, c.id, w, written);
        if (!ok(s)) return s;
        w.size = 0;
    }
    if (w.size && !AddressSpace::get().readable(w.data, w.size)) return st::ACCESS_VIOLATION;
    return server_request({CompleteIo, w.size, c.id, w.size ? w.offset : 0, c.status, c.information}, w.data).status;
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
    driver_io::Fd data;
    if (!driver_io::capture(q.b, data, input, output)) return st::INSUFFICIENT_RESOURCES;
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
        return transfer(code, op.id, op.transfer, info);
    }
    // A pending ReadIo retries only the read, never the attached completion.
    if (code == CompleteIo || (code == ReadIo && len)) {
        if (len != sizeof(Complete)) return st::INVALID_PARAMETER;
        Complete c;
        std::memcpy(&c, gp<void>(in), sizeof(c));
        auto s = complete(c);
        if (!ok(s) || code == CompleteIo) return s;
    }
    if (code == ReadIo) {
        if (size < sizeof(Descriptor)) return st::BUFFER_TOO_SMALL;
        if (!vm.writable(out, size)) return st::ACCESS_VIOLATION;
        u32 capacity = std::min<u32>(size, proto::kMaxPayload);
        for (;;) {
            Fd fd;
            auto reply = server_request({ReadIo, capacity, 0, 0, 0, 0}, out, &fd.value);
            if (reply.status == st::PENDING) {
                auto s = wait_server(fd.value);
                if (!ok(s)) return s;
                continue;
            }
            if (!ok(reply.status)) return reply.status;
            info = reply.length;
            return st::SUCCESS;
        }
    }
    return st::INVALID_DEVICE_REQUEST;
}
} // namespace nt::condrv
