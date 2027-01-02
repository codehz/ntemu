#include "condrv_transport.hpp"
#include "console.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include <poll.h>
#include <unistd.h>

namespace nt::condrv {
namespace {
proto::BufOut request(const File& f, u32 code) {
    proto::BufOut out;
    out.w32(code);
    out.wbytes(f.con_sock);
    return out;
}

NTSTATUS wait_ready(int fd, int timeout) {
    if (fd < 0) return st::PIPE_DISCONNECTED;
    pollfd p{fd, POLLIN, 0};
    int n;
    do n = ::poll(&p, 1, timeout); while (n < 0 && errno == EINTR);
    ::close(fd);
    return n > 0 && (p.revents & POLLIN) ? st::SUCCESS : st::PIPE_DISCONNECTED;
}
} // namespace

NTSTATUS server_io(File& f, u32 code, u64 in, u32 len, u64 out, u32 size, u64& info) {
    auto& vm = AddressSpace::get();
    auto q = request(f, code);
    auto kind = static_cast<ConKind>(f.con);
    LOG_TRACE("[condrv] server ioctl=%x in=%u out=%u", code, len, size);
    if (code == LaunchServer) {
        if (kind != ConKind::Reference) return st::INVALID_HANDLE;
        q.w32(g_verbose);
        int fd = -1;
        auto s = client().console_request(q, diagnostic_fd, &fd).r32();
        if (!ok(s)) return s;
        s = wait_ready(fd, 10000);
        if (!ok(s)) return s;
        return client().console_request(request(f, GetServerPid)).r32();
    }
    if (code == GetServerPid) {
        if (size < sizeof(u64)) return st::BUFFER_TOO_SMALL;
        if (!vm.writable(out, sizeof(u64))) return st::ACCESS_VIOLATION;
        auto r = client().console_request(q);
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
        q.w64(obj->server_obj);
        return client().console_request(q).r32();
    }
    if (code == ReadIo && !len) {
        if (size < sizeof(Descriptor)) return st::BUFFER_TOO_SMALL;
        if (!vm.writable(out, size)) return st::ACCESS_VIOLATION;
        q.w32(std::min<u32>(size, proto::kMaxPayload - 4));
        for (;;) {
            int fd = -1;
            auto r = client().console_request(q, -1, &fd);
            auto status = r.r32();
            if (status == st::PENDING) {
                auto s = wait_ready(fd, -1);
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
