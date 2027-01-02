#include "server_internal.hpp"
#include "console.hpp"
#include "wire/condrv.hpp"
#include "condrv_queue.hpp"
#include <sys/eventfd.h>

namespace nt::server {
using condrv::Function;

struct ConsoleDevice {
    struct Member {
        condrv::Connection cookies{};
        int control = -1;
        ~Member() { if (control >= 0) ::close(control); }
    };
    struct Pending {
        u64 pid;
        Function fn;
    };
    u64 host = 0, owner = 0;
    u32 session = 0;
    bool hidden = true;
    std::shared_ptr<Object> input_event;
    ConDrvQueue queue;
    std::map<u64, Member> members;
    std::map<u64, Pending> pending;
    std::map<u64, std::pair<u64, u64>> endpoints; // endpoint -> owning client and opaque cookie
    u64 next_endpoint = 1;
    int ready = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    void signal() {
        if (ready < 0) return;
        ::eventfd_write(ready, 1);
        ::close(ready);
        ready = -1;
    }
    ~ConsoleDevice() { signal(); }

    void release(u64 pid) {
        auto m = members.find(pid);
        if (m == members.end()) return;
        auto process = m->second.cookies.process;
        for (auto it = endpoints.begin(); it != endpoints.end();) {
            if (it->second.first != pid) { ++it; continue; }
            queue.push({0, process, it->second.second, Function::Close, 0, 0, 0}, {}, {}, -1);
            it = endpoints.erase(it);
        }
        members.erase(m);
        queue.push({0, process, 0, Function::Disconnect, 0, 0, 0}, {}, {}, -1);
    }
};

void Server::disconnect_console(u64 pid) {
    for (auto it = console_devices.begin(); it != console_devices.end();) {
        auto& device = *it->second;
        if (device.host == pid) {
            device.queue.disconnect();
            for (auto& [member, entry] : device.members) {
                auto p = ss.procs.find(member);
                if (p != ss.procs.end() && p->second->live_console == it->first) p->second->live_console.clear();
            }
            it = console_devices.erase(it);
            continue;
        }
        std::erase_if(device.pending, [&](auto& item) {
            if (item.second.pid != pid) return false;
            device.queue.cancel(item.first);
            return true;
        });
        if (device.owner == pid && device.members.empty()) device.queue.disconnect();
        device.release(pid);
        ++it;
    }
}

namespace {
bool load_transfer(BufIn& in, int fd, std::vector<u8>& input, std::vector<u8>& output) {
    auto ni = in.r32(), no = in.r32();
    if (!in.ok || ni > condrv::max_transfer || no > condrv::max_transfer) return false;
    if (ni + no <= condrv::InlineLimit) {
        if (fd >= 0 || in.n - in.at != ni + no) return false;
        input.assign(in.p + in.at, in.p + in.at + ni);
        output.assign(in.p + in.at + ni, in.p + in.n);
        return true;
    }
    if (fd < 0 || in.n != in.at) return false;
    int seals = ::fcntl(fd, F_GET_SEALS);
    constexpr int required = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW;
    if (seals < 0 || (seals & required) != required) return false;
    input.resize(ni);
    output.resize(no);
    return ::pread(fd, input.data(), ni, 0) == ni && ::pread(fd, output.data(), no, ni) == no;
}
} // namespace

NTSTATUS Server::create_console(Conn& conn, const std::string& key, int log, int trace,
                                proto::ConsoleMode mode, const int* tty, int& ready) {
    if (console_devices.contains(key)) return st::INVALID_PARAMETER;
    auto device = std::make_shared<ConsoleDevice>();
    if (device->ready < 0 || device->queue.event_fd() < 0) return st::INSUFFICIENT_RESOURCES;
    device->owner = conn.pid;
    device->session = ss.procs.at(conn.pid)->proc->session_id;
    auto backend = std::getenv("NTEMU_DISPLAY");
    if (!device->session || (mode == proto::ConsoleMode::Terminal &&
        ((backend && !std::strcmp(backend, "headless")) ||
         (!std::getenv("DISPLAY") && !std::getenv("WAYLAND_DISPLAY"))))) mode = proto::ConsoleMode::Hidden;
    device->hidden = mode == proto::ConsoleMode::Hidden;
    auto status = launch_conhost(conn, key, log, trace, device->host, mode, tty);
    if (!ok(status)) return status;
    ready = device->ready;
    console_devices.emplace(key, std::move(device));
    return st::SUCCESS;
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
    if (!in.ok || caller == ss.procs.end() || caller->second->exited)
        return reply_status(conn, st::ACCESS_DENIED);
    auto& ps = *caller->second;
    auto session = ps.proc->session_id;
    BufOut out;
    if (code == 3) {
        auto target = in.r64();
        auto event = in.r32(), flags = in.r32();
        auto source = in.r64();
        auto csr = csr_reservation(conn.pid);
        if (!valid() || !conn.host_socket || !csr || !csr->ready || csr->draining || csr->pid != conn.pid ||
            (event > 2 && event != 5 && event != 6)) return reply_status(conn, st::ACCESS_DENIED);
        for (auto& [name, d] : console_devices) {
            if (d->host != source || d->session != session) continue;
            auto m = d->members.find(target);
            if (m == d->members.end()) break;
            LOG_TRACE("[condrv] control target=%llu event=%u flags=%x", (unsigned long long)target, event, flags);
            u8 value = event;
            auto sent = ::send(m->second.control, &value, 1, MSG_DONTWAIT | MSG_NOSIGNAL);
            return reply_status(conn, sent == 1 ? st::SUCCESS : st::PIPE_DISCONNECTED);
        }
        return reply_status(conn, st::ACCESS_DENIED);
    }
    if (!key.starts_with("condrv:") || key.size() > 128 || !ps.system_kind.empty())
        return reply_status(conn, st::ACCESS_DENIED);
    if (code == LaunchServer) {
        auto log = in.r32();
        if (!valid() || log > 3 || fd < 0 || console_devices.contains(key))
            return reply_status(conn, st::INVALID_PARAMETER);
        int ready = -1;
        auto status = create_console(conn, key, log, fd, proto::ConsoleMode::Hidden, nullptr, ready);
        if (!ok(status)) return reply_status(conn, status);
        out.w32(st::SUCCESS);
        return reply(conn, out, ready);
    }
    auto it = console_devices.find(key);
    if (it == console_devices.end()) return reply_status(conn, st::PIPE_DISCONNECTED);
    auto& device = *it->second;
    if (session != device.session) return reply_status(conn, st::ACCESS_DENIED);
    auto member = device.members.find(conn.pid);
    const bool attached = member != device.members.end();
    if (code == GetServerPid && valid() && (attached || device.owner == conn.pid || device.host == conn.pid)) {
        out.w32(st::SUCCESS);
        out.w64(device.host);
        return reply(conn, out);
    }
    if (code == 4 && valid() && attached && fd >= 0 && member->second.control < 0) {
        member->second.control = fd;
        received.fd = -1;
        return reply_status(conn, st::SUCCESS);
    }
    if (code == 5 && valid() && attached) {
        device.release(conn.pid);
        ps.live_console.clear();
        return reply_status(conn, st::SUCCESS);
    }
    if (code == 6 && valid() && attached && device.input_event) {
        out.w32(st::SUCCESS);
        return reply(conn, out, device.input_event->sync_fd);
    }
    if (code == Submit) {
        auto fn = static_cast<Function>(in.r32());
        auto kind = static_cast<ConKind>(in.r32());
        auto endpoint = in.r64();
        Descriptor d{};
        d.function = fn;
        if (fn == Function::Connect) {
            if (attached || !ps.live_console.empty() || conn.pid == device.host ||
                (device.owner != conn.pid && ps.boot_console != key && ps.parent_pid != device.owner &&
                 !device.members.contains(ps.parent_pid))) return reply_status(conn, st::ACCESS_DENIED);
            d.process = conn.pid;
            d.object = conn.tid;
        } else {
            if (!attached || fn < Function::Disconnect || fn > Function::User)
                return reply_status(conn, st::INVALID_HANDLE);
            const auto& c = member->second.cookies;
            d.process = c.process;
            if (endpoint) {
                auto e = device.endpoints.find(endpoint);
                if (e == device.endpoints.end() || e->second.first != conn.pid)
                    return reply_status(conn, st::INVALID_HANDLE);
                d.object = e->second.second;
            } else if (kind == ConKind::Input || kind == ConKind::CurrentIn) d.object = c.input;
            else if (kind == ConKind::Output || kind == ConKind::CurrentOut) d.object = c.output;
            if (fn == Function::Close && !endpoint) return reply_status(conn, st::INVALID_HANDLE);
        }
        std::vector<u8> input, output;
        if (!load_transfer(in, fd, input, output)) return reply_status(conn, st::INVALID_PARAMETER);
        if (fn == Function::Connect) {
            if (input.size() != 0x53c || !output.empty()) return reply_status(conn, st::INVALID_PARAMETER);
            if (device.hidden && device.members.empty()) input[0x21] = 0;
            output.resize(sizeof(Connection));
        }
        int event = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        if (event < 0) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
        auto id = device.queue.push(d, std::move(input), std::move(output), event);
        if (!id) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
        if (fn == Function::Close) device.endpoints.erase(endpoint);
        device.pending.emplace(id, ConsoleDevice::Pending{conn.pid, fn});
        out.w32(st::SUCCESS);
        out.w64(id);
        return reply(conn, out, event);
    }
    if (code == Take) {
        auto id = in.r64();
        auto p = device.pending.find(id);
        if (!valid() || p == device.pending.end() || p->second.pid != conn.pid)
            return reply_status(conn, st::INVALID_PARAMETER);
        NTSTATUS status;
        u64 info;
        std::vector<u8> data;
        if (!device.queue.take(id, status, info, data)) return reply_status(conn, st::INVALID_PARAMETER);
        auto fn = p->second.fn;
        device.pending.erase(p);
        if (fn == Function::Connect) {
            if (ok(status)) {
                if (info != sizeof(Connection)) return reply_status(conn, st::INVALID_PARAMETER);
                std::memcpy(&device.members[conn.pid].cookies, data.data(), sizeof(Connection));
                ps.live_console = key;
            }
            data.clear();
            info = 0;
        } else if (fn == Function::Create && ok(status)) {
            auto endpoint = device.next_endpoint++;
            device.endpoints.emplace(endpoint, std::pair{conn.pid, info});
            info = endpoint;
        }
        out.w32(status);
        out.w64(info);
        if (data.size() > InlineLimit) {
            int bulk = ::memfd_create("condrv-result", MFD_CLOEXEC);
            if (bulk < 0) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
            if (::write(bulk, data.data(), data.size()) == static_cast<ssize_t>(data.size())) reply(conn, out, bulk);
            else reply_status(conn, st::INSUFFICIENT_RESOURCES);
            ::close(bulk);
            return;
        }
        if (!data.empty()) out.raw(data.data(), data.size());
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
    if (code == CompleteIo) {
        Complete c{};
        c.id = in.r64();
        c.status = in.r32();
        c.information = in.r64();
        c.write.offset = in.r32();
        c.write.size = in.r32();
        if (!in.ok || in.n - in.at != c.write.size) return reply_status(conn, st::INVALID_PARAMETER);
        auto status = device.queue.complete(c, {in.p + in.at, c.write.size});
        if (ok(status) && !device.pending.contains(c.id)) device.queue.cancel(c.id);
        return reply_status(conn, status);
    }
    if (code == ReadInput || code == WriteOutput) {
        auto id = in.r64();
        auto offset = in.r32(), size = in.r32();
        if (!in.ok || size > proto::kMaxPayload - 8 || in.n - in.at != (code == WriteOutput ? size : 0))
            return reply_status(conn, st::INVALID_PARAMETER);
        u64 count = 0;
        std::vector<u8> data(code == ReadInput ? size : 0);
        auto status = code == ReadInput ? device.queue.input(id, offset, data, count)
                                        : device.queue.output(id, offset, {in.p + in.at, size}, count);
        out.w32(status);
        out.w32(count);
        if (code == ReadInput && count) out.raw(data.data(), count);
        return reply(conn, out);
    }
    reply_status(conn, st::INVALID_DEVICE_REQUEST);
}
} // namespace nt::server

bool nt::server::Server::console_client(u64 host, u64 pid) const {
    for (auto& [key, d] : console_devices) {
        if (d->host != host) continue;
        if (d->members.contains(pid)) return true;
        // conhost checks the client's process policy during Connect, before
        // completing that request with the new process and stream cookies.
        for (auto& [id, p] : d->pending)
            if (p.pid == pid && p.fn == Function::Connect) return true;
    }
    return false;
}
