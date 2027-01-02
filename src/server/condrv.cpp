#include "server_internal.hpp"
#include "abi/condrv.hpp"
#include "condrv_queue.hpp"
#include <sys/eventfd.h>

namespace nt::server {
struct ConsoleDevice {
    u64 host = 0, owner = 0;
    u32 session = 0;
    std::shared_ptr<Object> input_event;
    ConDrvQueue queue;
    int ready = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    void signal() {
        if (ready < 0) return;
        ::eventfd_write(ready, 1);
        ::close(ready);
        ready = -1;
    }
    ~ConsoleDevice() { signal(); }
};

void Server::disconnect_console(u64 pid) {
    for (auto it = console_devices.begin(); it != console_devices.end();) {
        auto& device = *it->second;
        if (device.host == pid) {
            device.queue.disconnect();
            it = console_devices.erase(it);
            continue;
        }
        if (device.owner == pid) device.queue.disconnect();
        ++it;
    }
}

void Server::handle_condrv(Conn& conn, BufIn& in, int fd) {
    using namespace condrv;
    struct Received {
        int fd;
        ~Received() { if (fd >= 0) ::close(fd); }
    } received{fd};
    auto code = in.r32();
    auto key = in.rbytes();
    auto caller = ss.procs.find(conn.pid);
    auto valid = [&] { return in.ok && in.at == in.n; };
    if (!in.ok || !key.starts_with("condrv:") || key.size() > 128 || caller == ss.procs.end() ||
        caller->second->exited || !caller->second->system_kind.empty())
        return reply_status(conn, st::ACCESS_DENIED);
    auto session = caller->second->proc->session_id;
    BufOut out;
    if (code == LaunchServer) {
        auto log = in.r32();
        if (!valid() || log > 3 || fd < 0 || console_devices.contains(key))
            return reply_status(conn, st::INVALID_PARAMETER);
        auto device = std::make_shared<ConsoleDevice>();
        if (device->ready < 0 || device->queue.event_fd() < 0)
            return reply_status(conn, st::INSUFFICIENT_RESOURCES);
        device->owner = conn.pid;
        device->session = session;
        auto status = launch_conhost(conn, key, log, fd, device->host);
        if (!ok(status)) return reply_status(conn, status);
        console_devices.emplace(key, device);
        out.w32(st::SUCCESS);
        return reply(conn, out, device->ready);
    }
    auto it = console_devices.find(key);
    if (it == console_devices.end()) return reply_status(conn, st::PIPE_DISCONNECTED);
    auto& device = *it->second;
    if (session != device.session) return reply_status(conn, st::ACCESS_DENIED);
    if (code == GetServerPid && valid() && (device.owner == conn.pid || device.host == conn.pid)) {
        out.w32(st::SUCCESS);
        out.w64(device.host);
        return reply(conn, out);
    }
    if (conn.pid != device.host) return reply_status(conn, st::ACCESS_DENIED);
    if (code == SetServerInformation) {
        auto id = in.r64();
        if (!valid() || device.input_event) return reply_status(conn, st::INVALID_PARAMETER);
        NTSTATUS status;
        auto event = lookup_held(conn, id, ObjType::Event, status);
        if (!event) return reply_status(conn, status);
        device.input_event = std::move(event);
        return reply_status(conn, st::SUCCESS);
    }
    if (code == ReadIo) {
        auto size = in.r32();
        if (!valid() || size < sizeof(Descriptor) || size > proto::kMaxPayload - 4 || !device.input_event)
            return reply_status(conn, st::INVALID_PARAMETER);
        device.signal();
        out.b.resize(sizeof(u32) + size);
        u64 count = 0;
        auto s = device.queue.read(std::span(out.b).subspan(sizeof(u32)), count);
        std::memcpy(out.b.data(), &s, sizeof(s));
        out.b.resize(sizeof(u32) + count);
        return reply(conn, out, s == st::PENDING ? device.queue.event_fd() : -1);
    }
    reply_status(conn, st::INVALID_DEVICE_REQUEST);
}
} // namespace nt::server
