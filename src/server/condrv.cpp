#include "server_internal.hpp"
#include "console.hpp"
#include "wire/condrv.hpp"
#include "condrv_queue.hpp"
#include "native_condrv.hpp"
#include <deque>
#include <optional>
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
        u64 endpoint;
        ConKind kind;
        int notify; // borrowed from queue until completion or cancellation
        bool issued = false;
    };
    struct Endpoint {
        u64 cookie;
        ConKind kind;
        std::set<u64> holders; // aliases share a File and one last-slot Close
    };
    u64 host = 0, owner = 0;
    u32 session = 0;
    bool hidden = true;
    std::shared_ptr<Object> input_event;
    ConDrvQueue queue;
    std::optional<NativeConDrv> native;
    std::map<u64, Member> members;
    std::map<u64, Pending> pending;
    // Issued allocations can still return cookies after the client goes away.
    std::map<u64, std::pair<Function, u64>> abandoned;
    std::set<u64> cancelled_io;
    std::set<u64> delayed_disconnect;
    std::map<u64, Endpoint> endpoints;
    std::set<u64> starting;
    std::optional<u64> last_process;
    bool connected = false;
    std::deque<condrv::Descriptor> cleanup;
    int ready = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    void signal() {
        if (ready < 0) return;
        ::eventfd_write(ready, 1);
        ::close(ready);
        ready = -1;
    }
    ~ConsoleDevice() { signal(); }

    void disconnect() {
        if (native) native->stop();
        queue.disconnect();
        for (auto& [id, p] : pending) p.notify = -1;
        signal();
    }
    void fail_native() {
        std::fprintf(stderr, "[condrv] native driver channel failed for conhost %llu\n",
                     static_cast<unsigned long long>(host));
        disconnect();
    }
    void cancel_io(u64 id) {
        cancelled_io.insert(id);
        if (native) native->cancel(id);
    }
    void issued(u64 id) {
        auto it = pending.find(id);
        if (it != pending.end()) it->second.issued = true;
    }
    void completed(u64 id) {
        auto p = pending.find(id);
        if (p != pending.end()) p->second.notify = -1;
        else if (auto job = abandoned.extract(id)) {
            auto [fn, process] = job.mapped();
            reap(id, fn, process);
            if (fn == Function::Create && delayed_disconnect.erase(process))
                retire(process, 0, Function::Disconnect);
            stop_unconnected();
        } else queue.cancel(id);
        flush();
    }

    // Keep Close before Disconnect even when the request queue is full.
    void flush() {
        while (!cleanup.empty() && queue.push(cleanup.front(), {}, {}, -1)) cleanup.pop_front();
        if (native && native->active() && !native->arm(queue)) fail_native();
    }
    void retire(u64 process, u64 cookie, Function fn) {
        if (fn == Function::Disconnect) {
            for (auto& [id, job] : abandoned) {
                if (job.first == Function::Create && job.second == process) {
                    delayed_disconnect.insert(process);
                    return;
                }
            }
        }
        cleanup.push_back({0, process, cookie, fn, 0, 0, 0});
        flush();
    }
    void reap(u64 id, Function fn, u64 process) {
        NTSTATUS status;
        u64 info;
        driver_io::Payload data;
        if (!queue.take(id, status, info, data) || !ok(status)) return;
        if (fn == Function::Create) retire(process, info, Function::Close);
        if (fn == Function::Connect && info == sizeof(condrv::Connection)) {
            condrv::Connection c;
            std::memcpy(&c, data.bytes.data(), sizeof(c));
            retire(c.process, 0, Function::Disconnect);
        }
    }
    void cancel(u64 pid, u64 endpoint = 0) {
        std::erase_if(pending, [&](auto& item) {
            auto& [id, p] = item;
            if (p.pid != pid || (endpoint && p.endpoint != endpoint)) return false;
            // Closing the queue's eventfd alone doesn't wake SCM_RIGHTS copies.
            if (p.notify >= 0) {
                while (::eventfd_write(p.notify, 1) < 0 && errno == EINTR) {}
            }
            if (p.issued && (p.fn == Function::Create || p.fn == Function::Connect)) {
                u64 process = p.fn == Function::Create ? members.at(pid).cookies.process : 0;
                if (p.notify < 0) reap(id, p.fn, process);
                else abandoned.emplace(id, std::pair{p.fn, process});
            } else {
                // ReadIo may piggyback completion of an already issued read.
                // Free its buffers now, but accept the host's late completion.
                if (p.issued && p.notify >= 0) cancel_io(id);
                queue.cancel(id);
            }
            return true;
        });
        flush();
    }
    void drop(u64 pid, u64 id) {
        auto& e = endpoints.at(id);
        if (!e.holders.erase(pid) || !e.holders.empty()) return;
        auto m = members.find(pid);
        auto process = m != members.end() ? m->second.cookies.process :
                       last_process.value_or(members.empty() ? 0 : members.begin()->second.cookies.process);
        retire(process, e.cookie, Function::Close);
        endpoints.erase(id);
    }
    void finish_start(u64 pid) {
        starting.erase(pid);
        // The real host exits on its last Disconnect. Keep that cookie alive
        // across the gap between launch and the child's KernelBase Connect.
        if (last_process && (!members.empty() || starting.empty())) {
            retire(*last_process, 0, Function::Disconnect);
            last_process.reset();
        }
    }
    void release(u64 pid) {
        cancel(pid);
        if (!members.contains(pid) && !starting.contains(pid)) return;
        for (auto it = endpoints.begin(); it != endpoints.end();) {
            auto id = (it++)->first;
            drop(pid, id);
        }
        auto m = members.find(pid);
        if (m != members.end()) {
            last_process = m->second.cookies.process;
            members.erase(m);
        }
        finish_start(pid);
    }
    void stop_unconnected() {
        if (owner || connected || !starting.empty() || !pending.empty() || !abandoned.empty()) return;
        if (native) disconnect();
        else queue.disconnect();
    }
};

void Server::dispatch_native(ConsoleDevice& device, u32 events) {
    auto& driver = *device.native;
    // One record per direction per turn. Level-triggered epoll drains a burst
    // without starving other consoles or discarding final results on HUP.
    if (events & (EPOLLIN | EPOLLHUP | EPOLLERR)) {
        driver_io::Completion completion;
        auto progress = driver_io::receive_result(driver.channel(), completion);
        if (progress == driver_io::Progress::Failed) return device.fail_native();
        auto result = completion.result;
        if (progress == driver_io::Progress::Done && !result.id) {
            if (result.status == st::PIPE_DISCONNECTED) return device.disconnect();
            if (result.status == st::SUCCESS) {
                LOG_INFO("[condrv] native driver ready: conhost=%llu", (unsigned long long)device.host);
                device.signal();
            } else return device.fail_native();
        } else if (progress == driver_io::Progress::Done && !device.cancelled_io.erase(result.id)) {
            LOG_TRACE("[condrv] native completion id=%llu status=%08x info=%llu",
                      (unsigned long long)result.id, result.status, (unsigned long long)result.information);
            if (!device.queue.complete_native(std::move(completion)))
                return device.fail_native();
            device.completed(result.id);
        }
    }
    if (driver.active() && (events & EPOLLOUT) && !(events & (EPOLLHUP | EPOLLERR))) {
        u64 issued = 0;
        if (!driver.send(device.queue, issued)) return device.fail_native();
        if (issued) device.issued(issued);
    }
}

bool Server::inherit_console(u64 parent, const Process& child, const std::string& key,
                             const std::vector<InheritedHandle>& handles) {
    if (key.empty()) return std::none_of(handles.begin(), handles.end(), [](auto& h) { return h.kind == 1; });
    auto it = console_devices.find(key);
    if (it == console_devices.end()) return false;
    auto& device = *it->second;
    bool attached = device.members.contains(parent);
    if (device.session != child.session_id || (!attached && device.owner != parent)) return false;
    for (const auto& h : handles) {
        if (h.kind != 1) continue;
        auto kind = static_cast<ConKind>(h.con_kind);
        if (!attached || h.console_key != key || kind == ConKind::None || kind == ConKind::Server ||
            kind > ConKind::CurrentOut) return false;
        if (!h.objid) {
            if (kind == ConKind::CurrentIn || kind == ConKind::CurrentOut) return false;
            continue;
        }
        auto e = device.endpoints.find(h.objid);
        if (e == device.endpoints.end() || e->second.kind != kind || !e->second.holders.contains(parent))
            return false;
    }
    device.starting.insert(child.pid);
    if (!attached) device.owner = 0; // hand off a newly allocated child console
    for (const auto& h : handles)
        if (h.kind == 1 && h.objid) device.endpoints.at(h.objid).holders.insert(child.pid);
    return true;
}

u64 Server::console_host_pid(u64 pid) const {
    for (const auto& [key, device] : console_devices)
        if (device->members.contains(pid)) return device->host;
    return 0;
}

void Server::disconnect_console(u64 pid) {
    for (auto it = console_devices.begin(); it != console_devices.end();) {
        auto& device = *it->second;
        if (device.host == pid) {
            device.disconnect();
            for (auto& [id, p] : ss.procs) {
                if (p->live_console == it->first) p->live_console.clear();
                if (p->attach_console_key == it->first) p->attach_console_key.clear();
            }
            it = console_devices.erase(it);
            continue;
        }
        device.release(pid);
        if (device.owner == pid) device.owner = 0;
        device.stop_unconnected();
        ++it;
    }
}

namespace {
bool load_transfer(BufIn& in, int& fd, condrv::Descriptor& d, std::vector<u8>& input,
                   std::vector<u8>& output, driver_io::Fd* snapshot) {
    static_assert(condrv::InlineLimit == driver_io::InlineLimit && condrv::max_transfer == driver_io::MaxTransfer);
    auto ni = in.r32(), no = in.r32();
    if (!in.ok || ni > condrv::max_transfer || no > condrv::max_transfer) return false;
    d.input_size = ni;
    d.output_size = no;
    if (ni + no <= condrv::InlineLimit) {
        if (fd >= 0 || in.n - in.at != ni + no) return false;
        input.assign(in.p + in.at, in.p + in.at + ni);
        output.assign(in.p + in.at + ni, in.p + in.n);
        return true;
    }
    if (fd < 0 || in.n != in.at) return false;
    driver_io::Payload bulk;
    bulk.fd.value = std::exchange(fd, -1);
    if (!bulk.valid(ni + no)) return false;
    if (snapshot) {
        *snapshot = std::move(bulk.fd);
        return true;
    }
    input.resize(ni);
    output.resize(no);
    return ::pread(bulk.fd.value, input.data(), ni, 0) == ni && ::pread(bulk.fd.value, output.data(), no, ni) == no;
}
} // namespace

NTSTATUS Server::create_console(Conn& conn, const std::string& key, int log, int trace,
                                proto::ConsoleMode mode, const int* tty, int& ready) {
    if (console_devices.contains(key)) return st::INVALID_PARAMETER;
    auto image = std::getenv("NTEMU_NATIVE_CONDRV");
    if (image && !*image) image = nullptr;
    if (image && *image != '/') {
        std::fprintf(stderr, "[condrv] NTEMU_NATIVE_CONDRV requires an absolute path\n");
        return st::INVALID_PARAMETER;
    }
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
    if (image && !device->native.emplace(*this).start(*device, image, device->host)) {
        std::perror("[condrv] cannot launch ntemu-driver");
        guests.at(device->host).terminate();
        return st::UNSUCCESSFUL;
    }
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
    if (code == EndTask) {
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
    if (device.native && !device.native->active() && code != Take && code != Cancel &&
        code != Detach && code != ReleaseLaunch) return reply_status(conn, st::PIPE_DISCONNECTED);
    auto member = device.members.find(conn.pid);
    const bool attached = member != device.members.end();
    if (code == GetServerPid && valid() && (attached || device.owner == conn.pid || device.host == conn.pid)) {
        out.w32(st::SUCCESS);
        out.w64(device.host);
        return reply(conn, out);
    }
    if (code == ReleaseLaunch && valid() && device.owner == conn.pid) {
        device.owner = 0;
        device.stop_unconnected();
        return reply_status(conn, st::SUCCESS);
    }
    if (code == RegisterControl && valid() && attached && fd >= 0 && member->second.control < 0) {
        member->second.control = fd;
        received.fd = -1;
        return reply_status(conn, st::SUCCESS);
    }
    if (code == Detach && valid() && (attached || device.starting.contains(conn.pid))) {
        device.release(conn.pid);
        device.stop_unconnected();
        if (ps.live_console == key) ps.live_console.clear();
        ps.attach_console_key.clear();
        return reply_status(conn, st::SUCCESS);
    }
    if (code == InputEvent && valid() && attached && device.input_event) {
        out.w32(st::SUCCESS);
        return reply(conn, out, device.input_event->sync_fd);
    }
    if (code == Submit) {
        auto fn = static_cast<Function>(in.r32());
        auto raw_kind = in.r32();
        if (raw_kind > static_cast<u32>(ConKind::CurrentOut)) return reply_status(conn, st::INVALID_HANDLE);
        auto kind = static_cast<ConKind>(raw_kind);
        auto endpoint = in.r64();
        Descriptor d{};
        d.function = fn;
        if (fn == Function::Connect) {
            if (endpoint || kind != ConKind::Connect || attached || !ps.live_console.empty() || conn.pid == device.host ||
                (device.owner != conn.pid && !device.starting.contains(conn.pid) && ps.attach_console_key != key))
                return reply_status(conn, st::ACCESS_DENIED);
            if (!ps.boot_console.empty() && ps.boot_console != key &&
                console_devices.contains(ps.boot_console) && console_devices.at(ps.boot_console)->starting.contains(conn.pid))
                return reply_status(conn, st::ACCESS_DENIED);
            for (auto& [name, other] : console_devices)
                for (auto& [id, p] : other->pending)
                    if (p.pid == conn.pid && p.fn == Function::Connect) return reply_status(conn, st::ACCESS_DENIED);
            d.process = conn.pid;
            d.object = conn.tid;
        } else {
            if ((!attached && !(fn == Function::Close && device.starting.contains(conn.pid))) ||
                fn < Function::Create || fn > Function::User || (fn == Function::Create && endpoint))
                return reply_status(conn, st::INVALID_HANDLE);
            Connection c = attached ? member->second.cookies : Connection{};
            d.process = c.process;
            if (endpoint) {
                auto e = device.endpoints.find(endpoint);
                if (e == device.endpoints.end() || !e->second.holders.contains(conn.pid) || e->second.kind != kind)
                    return reply_status(conn, st::INVALID_HANDLE);
                d.object = e->second.cookie;
            } else if (fn != Function::Create && (kind == ConKind::Input || kind == ConKind::CurrentIn)) d.object = c.input;
            else if (fn != Function::Create && (kind == ConKind::Output || kind == ConKind::CurrentOut)) d.object = c.output;
            if (fn == Function::Close && !endpoint) return reply_status(conn, st::INVALID_HANDLE);
        }
        std::vector<u8> input, output;
        driver_io::Fd snapshot;
        if (!load_transfer(in, received.fd, d, input, output, device.native ? &snapshot : nullptr))
            return reply_status(conn, st::INVALID_PARAMETER);
        if (fn == Function::Close) {
            if (d.input_size || d.output_size) return reply_status(conn, st::INVALID_PARAMETER);
            device.cancel(conn.pid, endpoint);
            device.drop(conn.pid, endpoint);
            // Local reference release is synchronous; host teardown is not.
            return reply_status(conn, st::SUCCESS);
        }
        if (fn == Function::Connect) {
            if (d.input_size != 0x53c || d.output_size) return reply_status(conn, st::INVALID_PARAMETER);
            if (device.hidden && device.members.empty()) input[0x21] = 0;
            output.resize(sizeof(Connection));
        }
        int event = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        if (event < 0) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
        auto id = device.queue.push(d, std::move(input), std::move(output), event, std::move(snapshot));
        if (!id) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
        if (fn == Function::Connect) ps.attach_console_key.clear();
        device.pending.emplace(id, ConsoleDevice::Pending{conn.pid, fn, endpoint, kind, event});
        if (device.native && !device.native->arm(device.queue)) {
            device.fail_native();
            device.queue.cancel(id);
            device.pending.erase(id);
            return reply_status(conn, st::PIPE_DISCONNECTED);
        }
        out.w32(st::SUCCESS);
        out.w64(id);
        return reply(conn, out, event);
    }
    if (code == Cancel) {
        auto id = in.r64();
        auto p = device.pending.find(id);
        if (!valid() || p == device.pending.end() || p->second.pid != conn.pid ||
            (p->second.fn != Function::Read && p->second.fn != Function::Write))
            return reply_status(conn, st::NOT_FOUND);
        // The file completion consumer owns the final cancellation notification.
        if (p->second.issued && p->second.notify >= 0) device.cancel_io(id);
        device.queue.cancel(id);
        device.pending.erase(p);
        device.flush();
        return reply_status(conn, st::SUCCESS);
    }
    if (code == Take) {
        auto id = in.r64();
        auto p = device.pending.find(id);
        if (!valid() || p == device.pending.end() || p->second.pid != conn.pid)
            return reply_status(conn, st::INVALID_PARAMETER);
        NTSTATUS status;
        u64 info;
        driver_io::Payload result;
        if (!device.queue.take(id, status, info, result)) return reply_status(conn, st::INVALID_PARAMETER);
        auto& data = result.bytes;
        auto fn = p->second.fn;
        auto kind = p->second.kind;
        device.flush();
        device.pending.erase(p);
        if (fn == Function::Connect) {
            if (ok(status)) {
                if (info != sizeof(Connection)) return reply_status(conn, st::INVALID_PARAMETER);
                std::memcpy(&device.members[conn.pid].cookies, data.data(), sizeof(Connection));
                ps.live_console = key;
                device.connected = true;
                if (device.owner == conn.pid) device.owner = 0;
                device.finish_start(conn.pid);
            }
            data.clear();
            info = 0;
        } else if (fn == Function::Create && ok(status)) {
            auto endpoint = next_console_endpoint++;
            device.endpoints.emplace(endpoint, ConsoleDevice::Endpoint{info, kind, {conn.pid}});
            info = endpoint;
        }
        if (!ok(status)) return reply_status(conn, status);
        out.w32(status);
        out.w64(info);
        if (result.fd.value >= 0) return reply(conn, out, result.fd.value);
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
        if (device.native) {
            int peer = device.native->take_peer();
            out.w32(st::SUCCESS);
            reply(conn, out, peer);
            ::close(peer);
            return;
        }
        return reply_status(conn, st::SUCCESS);
    }
    if (device.native) return reply_status(conn, st::INVALID_DEVICE_REQUEST);
    if (code == ReadIo) {
        auto size = in.r32();
        if (!valid() || size < sizeof(Descriptor) || size > proto::kMaxPayload - 4 || !device.input_event)
            return reply_status(conn, st::INVALID_PARAMETER);
        device.signal();
        out.b.resize(sizeof(u32) + size);
        u64 count = 0;
        auto s = device.queue.read(std::span(out.b).subspan(sizeof(u32)), count);
        if (count >= sizeof(Descriptor)) {
            Descriptor d;
            std::memcpy(&d, out.b.data() + sizeof(u32), sizeof(d));
            device.issued(d.id);
        }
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
        if (device.cancelled_io.erase(c.id)) return reply_status(conn, st::SUCCESS);
        auto status = device.queue.complete(c, {in.p + in.at, c.write.size});
        if (ok(status)) device.completed(c.id);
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
