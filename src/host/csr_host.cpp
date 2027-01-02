#include "csr.hpp"
#include "fs.hpp"
#include "sxs.hpp"
#include <future>
#include "csr_capture.hpp"
#include <chrono>
#include <algorithm>
#include "host.hpp"
#include "ipc.hpp"
#include "kernel_client.hpp"
#include "wire/condrv.hpp"
#include "log.hpp"

#include <cerrno>
#include <cstring>
#include <map>
#include <poll.h>
#include <signal.h>
#include <sys/mman.h>
#include <unistd.h>

namespace nt {
namespace {
using namespace csr_layout;
volatile sig_atomic_t stopping;
void stop(int) { stopping = 1; }

// Native hosts have no guest handle table. Consume the broker's staged
// reference, leaving the mapping (not an NT handle) alive on success.
DescribeInfo consume(u64 handle) {
    InheritedHandle entry;
    DescribeInfo info;
    info.status = client().lookup_handle(handle, entry);
    if (ok(info.status)) {
        info = client().describe_object(entry.objid);
        client().publish_handle(handle, 0, 0, 0);
        client().release_object(entry.objid);
    }
    return info;
}

struct Peer {
    int wait = -1;
    u64 pid = 0;
    void* base = MAP_FAILED;
    u64 size = 0;
    ~Peer() {
        if (wait >= 0) ::close(wait);
        if (base != MAP_FAILED) ::munmap(base, size);
    }
};

struct Registration {
    u32 modules = 0;
    u64 initial_tid = 0;
    u32 shutdown_level = 0x280, shutdown_flags = 0;
};

struct SxsResult {
    NTSTATUS status;
    std::vector<u8> data;
};

SxsResult activate(int fd, u64 size, std::u16string source, std::u16string directory) {
    std::string xml(size, '\0');
    size_t pos = 0;
    while (pos < size) {
        auto n = ::pread(fd, xml.data() + pos, size - pos, pos);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        pos += n;
    }
    ::close(fd);
    if (pos != size) return {st::UNSUCCESSFUL, {}};
    u32 unused;
    SxsResult result;
    result.status = static_cast<NTSTATUS>(build_activation_data(xml, source, directory, fs_root(), result.data, unused));
    return result;
}

struct Activation {
    Ipc request;
    std::future<SxsResult> result;
};
struct Runtime {
    u64 pid;
    u64 listener;
    u32 session;
    std::map<u64, Peer> peers;
    std::map<u64, Registration> processes;
    std::vector<Activation> jobs;

    void accept(Ipc& io);
    void dispatch(Peer& peer, Ipc& io);
};

void Runtime::accept(Ipc& io) {
    PortMessage header{};
    std::memcpy(&header, io.data.data(), sizeof(header));
    const auto length = io.data.size() - sizeof(header);
    bool valid = (!length || length >= 0x30) && peers.size() < 256 && !io.handle && !io.view;
    for (auto handle : {io.handle, io.view}) if (handle) {
        auto extra = consume(handle);
        if (extra.fd >= 0) ::close(extra.fd);
    }
    Peer peer;
    if (io.client_view) {
        auto section = consume(io.client_view);
        if (valid && ok(section.status) && section.fd >= 0 && !section.v[0] && io.client_view_size &&
            io.client_view_size <= section.v[3] && io.client_view_size <= 16 * 1024 * 1024) {
            peer.size = io.client_view_size;
            peer.base = ::mmap(nullptr, peer.size, PROT_READ, MAP_SHARED, section.fd, 0);
        }
        if (section.fd >= 0) ::close(section.fd);
        valid &= peer.base != MAP_FAILED;
    }
    if (valid && length) {
        u64 info[6] = {kServerBase, kServerBase, 0, 0, 0, pid};
        auto data = io.data.data() + sizeof(header);
        std::memset(data, 0, length);
        std::memcpy(data, info, sizeof(info));
    }
    io.action = IpcAction::Accept;
    io.port = listener;
    io.flags = valid;
    io.handle = io.view = 0;
    io.client_view = io.client_view_size = 0;
    io.client_view_base = peer.base == MAP_FAILED ? 0 : reinterpret_cast<u64>(peer.base);
    int fd;
    if (!ok(client().ipc(io, fd)) || !valid) return;
    const auto port = io.port;
    Ipc complete;
    complete.action = IpcAction::Complete;
    complete.port = port;
    if (!ok(client().ipc(complete, fd))) {
        client().release_object(port);
        return;
    }
    auto& conn = peers[port];
    conn.pid = header.pid;
    conn.size = peer.size;
    conn.base = peer.base;
    peer.base = MAP_FAILED;
}

void Runtime::dispatch(Peer& peer, Ipc& io) {
    if (io.data.size() < msg::Data || io.handle) {
        for (auto handle : {io.handle, io.view}) if (handle) {
            auto extra = consume(handle);
            if (extra.fd >= 0) ::close(extra.fd);
        }
        Ipc disconnect;
        disconnect.action = IpcAction::Disconnect;
        disconnect.port = io.port;
        int fd;
        client().ipc(disconnect, fd);
        return;
    }
    auto p = io.data.data();
    u32 api;
    std::memcpy(&api, p + msg::ApiNumber, sizeof(api));
    PortMessage header;
    std::memcpy(&header, p, sizeof(header));
    DescribeInfo section;
    if (io.view) {
        section = consume(io.view);
        io.view = 0;
    }
    csr::Capture capture;
    auto view = peer.size ? std::span(static_cast<const u8*>(peer.base), peer.size) : std::span<const u8>{};
    NTSTATUS status = header.pid != peer.pid ? st::ACCESS_DENIED : capture.decode(io.data, view);
    if (ok(status) && (header.total != io.data.size() || header.length != header.total - sizeof(header)))
        status = st::INVALID_PARAMETER;
    if (ok(status) && !api && io.data.size() >= msg::Data + 20) {
        u32 index, size;
        std::memcpy(&index, p + msg::Data, sizeof(index));
        std::memcpy(&size, p + msg::Data + 16, sizeof(size));
        LOG_TRACE("[csr] connect index=%u size=%x", index, size);
        auto address = csr::Capture::load<u64>(p + msg::Data + 8);
        if (index < 1 || index > 3) status = st::NOT_SUPPORTED;
        else if (index == 3 && size != user_connect::Size) status = st::INFO_LENGTH_MISMATCH;
        else if (capture.base && size && (!capture.slot(msg::Data + 8) || !capture.contains(address, size)))
            status = st::ACCESS_VIOLATION;
        else processes[peer.pid].modules |= 1u << index;
    } else if (ok(status) && api == 0x30401) {
        // USER32!ConsoleControl(7) and conhost's direct CSR path both send
        // this inline body. Only USER32 supplies the optional window.
        struct EndTask {
            u64 reserved, hwnd, target_pid;
            u32 event, flags;
            u64 reserved2;
        };
        static_assert(sizeof(EndTask) == 0x28 && offsetof(EndTask, event) == 0x18);
        if (io.data.size() != msg::Data + sizeof(EndTask)) status = st::INFO_LENGTH_MISMATCH;
        else if (capture.base || section.fd >= 0) status = st::INVALID_PARAMETER;
        else {
            auto task = csr::Capture::load<EndTask>(p + msg::Data);
            proto::BufOut q;
            q.w32(condrv::EndTask);
            q.wbytes("");
            q.w64(task.target_pid);
            q.w32(task.event);
            q.w32(task.flags);
            // Runtime authenticates this CSR connection and checks console
            // ownership against the broker-stamped sender, not the payload.
            q.w64(peer.pid);
            auto reply = client().console_request(q);
            status = reply.r32();
            if (!reply.ok) status = st::UNSUCCESSFUL;
        }
    } else if (ok(status) && (api == 0x1000c || api == 0x1000d)) {
        // BaseSrv Set/GetProcessShutdownParameters: two inline ULONGs.
        if (io.data.size() != msg::Data + 8) status = st::INFO_LENGTH_MISMATCH;
        else if (api == 0x1000c) {
            auto level = csr::Capture::load<u32>(p + msg::Data);
            auto flags = csr::Capture::load<u32>(p + msg::Data + 4);
            if (flags & ~1u) status = st::INVALID_PARAMETER;
            else {
                auto& proc = processes[peer.pid];
                proc.shutdown_level = level;
                proc.shutdown_flags = flags;
            }
        } else {
            const auto& proc = processes[peer.pid];
            std::memcpy(p + msg::Data, &proc.shutdown_level, 4);
            std::memcpy(p + msg::Data + 4, &proc.shutdown_flags, 4);
        }
    } else if (ok(status) && api == 0x1001d && io.data.size() == msg::Data + 0x218) {
        // KernelBase!CreateProcessInternalW supplies CLIENT_ID after the two handles.
        u64 child, thread;
        std::memcpy(&child, p + msg::Data + 16, sizeof(child));
        std::memcpy(&thread, p + msg::Data + 24, sizeof(thread));
        auto proc = client().open_process(child);
        status = proc.status;
        if (ok(status)) {
            status = st::ACCESS_DENIED;
            // A Session 0 launcher notifies its own BaseSrv. Validate the
            // broker's parent/thread relationship, but leave the desktop
            // child's registration to the CSR host in its target session.
            if (proc.parent_pid == peer.pid && (proc.session_id == session || !session)) {
                auto t = client().open_thread(child, thread);
                status = t.status;
                if (ok(status)) {
                    client().release_object(t.objid);
                    if (t.exited) status = st::INVALID_PARAMETER;
                    else if (proc.session_id == session) {
                        auto& record = processes[child];
                        if (record.initial_tid && record.initial_tid != thread) status = st::INVALID_PARAMETER;
                        else record.initial_tid = thread;
                    }
                }
            }
            client().release_object(proc.objid);
        }
    } else if (ok(status) && api == 0x1001e && io.data.size() >= msg::Data + sizeof(SxsRequest)) {
        SxsRequest request;
        std::memcpy(&request, p + msg::Data, sizeof(request));
        const auto& input = request.manifest;
        auto path = [&](const UnicodeString& s, std::u16string& out) {
            if (!s.Length) return true;
            if ((s.Buffer & 1) || (s.Length & 1) || s.Length > s.MaximumLength ||
                !capture.contains(s.Buffer, s.Length)) return false;
            out.resize(s.Length / 2);
            std::memcpy(out.data(), capture.bytes.data() + (s.Buffer - capture.base), s.Length);
            return out.find(u'\0') == out.npos;
        };
        std::u16string source, directory;
        if (!input.kind) status = 0xc000008b;
        else if (input.size > 0x800000) status = 0xc0150022;
        else if (section.fd < 0 || input.size > section.v[3] || section.v[0] ||
                 !path(input.path, source) || !path(request.directory, directory)) status = st::INVALID_PARAMETER;
        else if (jobs.size() >= 8) status = st::INSUFFICIENT_RESOURCES;
        else {
            jobs.push_back({std::move(io), std::async(std::launch::async, activate, section.fd, input.size,
                                                     std::move(source), std::move(directory))});
            return;
        }
    } else if (ok(status)) {
        status = !api || api == 0x1001d || api == 0x1001e ? st::INFO_LENGTH_MISMATCH : st::NOT_SUPPORTED;
    }
    LOG_TRACE("[csr] session=%u pid=%llu id=%u api=%x total=%zx status=%x", session,
              (unsigned long long)header.pid, io.id, api, io.data.size(), status);
    std::memcpy(io.data.data() + msg::ReturnValue, &status, sizeof(status));
    if (section.fd >= 0) ::close(section.fd);
    io.action = IpcAction::Reply;
    int fd;
    client().ipc(io, fd);
}

struct Station {
    Ipc link;
    int wait = -1;
    bool connected = false, terminal = false;
    u32 pending = 0;

    struct Command {
        PortMessage header;
        u32 sequence, api, reply, status;
        u8 data[0x4070 - 56];
    };
    static_assert(sizeof(Command) == 0x4070);

    void dispatch(u32 session) {
        if (wait >= 0) return;
        if (!link.port) {
            link = {};
            link.action = IpcAction::Connect;
            link.name = u"\\SmSsWinStationApiPort";
            link.flags = OBJ_CASE_INSENSITIVE;
            struct Request { PortMessage header; u32 version, flags, status, reserved; } request{};
            request.header.length = 16;
            request.header.total = sizeof(request);
            request.version = 1;
            link.data.resize(sizeof(request));
            std::memcpy(link.data.data(), &request, sizeof(request));
        } else link.action = connected ? IpcAction::Receive : IpcAction::Collect;
        link.capacity = sizeof(Command);
        auto status = client().ipc(link, wait);
        if (status == st::PENDING) return;
        if (ok(status) && !connected && link.data.size() == sizeof(PortMessage) + 16) {
            std::memcpy(&status, link.data.data() + sizeof(PortMessage) + 8, sizeof(status));
            connected = ok(status);
            LOG_TRACE("[csr] session=%u station status=%x", session, status);
            link.data.clear();
        }
        while (connected && status == st::SUCCESS) {
            if (pending) {
                Ipc release;
                release.port = link.port;
                release.action = IpcAction::Cancel;
                release.id = pending;
                client().ipc(release, wait);
                pending = 0;
            }
            Command command{};
            if (link.data.size() >= offsetof(Command, data) && link.data.size() <= sizeof(command)) {
                std::memcpy(&command, link.data.data(), link.data.size());
                LOG_TRACE("[csr] station session=%u api=%u sequence=%u size=%zu", session, command.api,
                          command.sequence, link.data.size());
                command.status = st::NOT_SUPPORTED;
                if (command.api == 4 && !terminal && link.data.size() >= offsetof(Command, data) + 0x468) {
                    // WinStationDoConnect: attach this CSR to the local terminal.
                    terminal = true;
                    command.status = st::SUCCESS;
                } else if (command.api == 26 && terminal && link.data.size() >= offsetof(Command, data) + 0x1b0) {
                    // WinStationSetDynamicTimeZone. Only the existing local
                    // zero-bias zone is supported, not client redirection.
                    auto zero = [&](unsigned offset) {
                        u32 value;
                        std::memcpy(&value, command.data + offset, sizeof(value));
                        return !value;
                    };
                    if (zero(0) && zero(84) && zero(168)) command.status = st::SUCCESS;
                }
                command.reply = 1;
            }
            command.header = {};
            command.header.length = sizeof(command) - sizeof(PortMessage);
            command.header.total = sizeof(command);
            command.api = 0; // GetSMCommand includes the previous result.
            link.action = IpcAction::Request;
            link.flags = 1; // Asynchronous request; commands arrive as separate messages.
            link.data.resize(sizeof(command));
            std::memcpy(link.data.data(), &command, sizeof(command));
            status = client().ipc(link, wait);
            if (status == st::SUCCESS) {
                pending = link.id;
                link.action = IpcAction::Receive;
                link.capacity = sizeof(Command);
                link.data.clear();
                status = client().ipc(link, wait);
            } else break;
            if (status == st::PENDING) return;
        }
        if (link.port) client().release_object(link.port);
        link.port = 0;
        pending = 0;
        connected = terminal = false;
    }
};

} // namespace

int run_csr_host(u64 pid, u64 auth) {
    ::signal(SIGTERM, stop);
    auto ap = client().attach_process(pid, auth, "csr");
    if (!ok(ap.status) || !ok(client().set_process_ready(ap.proc_obj, 0, 0, 0, 0, 0))) return 70;
    Ipc create;
    create.action = IpcAction::Create;
    create.name = session_prefix(ap.session_id) + u"\\Windows\\ApiPort";
    create.flags = OBJ_CASE_INSENSITIVE;
    create.size = kMaxMessage;
    int fd;
    if (!ok(client().ipc(create, fd)) || !ok(client().publish_host(0))) return 70;
    Runtime runtime{pid, create.port, ap.session_id, {}, {}, {}};
    auto prune = std::chrono::steady_clock::now();
    int listener_wait = -1;
    std::vector<pollfd> waits;
    Station station;
    while (!stopping) {
        std::erase_if(runtime.jobs, [&](Activation& job) {
            if (job.result.wait_for(std::chrono::seconds(0)) != std::future_status::ready) return false;
            auto result = job.result.get();
            auto& reply = job.request;
            if (!runtime.peers.contains(reply.port)) return true;
            if (ok(result.status)) {
                reply.view = csr_blob(result.data);
                reply.size = result.data.size();
                if (!reply.view) result.status = st::INSUFFICIENT_RESOURCES;
            }
            auto id = reply.view;
            std::memcpy(reply.data.data() + msg::ReturnValue, &result.status, sizeof(result.status));
            reply.action = IpcAction::Reply;
            client().ipc(reply, fd);
            if (id) client().release_object(id);
            return true;
        });
        auto now = std::chrono::steady_clock::now();
        if (!runtime.processes.empty() && now >= prune) {
            auto live = client().list_processes();
            std::erase_if(runtime.processes, [&](const auto& item) {
                return std::ranges::none_of(live, [&](auto& proc) { return proc.pid == item.first; });
            });
            prune = now + std::chrono::seconds(1);
        }
        waits.clear();
        station.dispatch(ap.session_id);
        waits.push_back({station.wait, POLLIN, 0});
        if (listener_wait < 0) {
            Ipc io;
            io.action = IpcAction::Listen;
            io.port = runtime.listener;
            io.capacity = kMaxMessage;
            auto s = client().ipc(io, listener_wait);
            if (s == st::SUCCESS) runtime.accept(io);
            else if (s != st::PENDING) return 70;
        }
        waits.push_back({listener_wait, POLLIN, 0});
        bool busy = listener_wait < 0;
        for (auto it = runtime.peers.begin(); it != runtime.peers.end();) {
            auto& peer = it->second;
            if (peer.wait < 0) {
                Ipc io;
                io.action = IpcAction::Receive;
                io.port = it->first;
                io.capacity = kMaxMessage;
                auto s = client().ipc(io, peer.wait);
                if (s == st::SUCCESS) {
                    runtime.dispatch(peer, io);
                    busy = true;
                } else if (s != st::PENDING) {
                    client().release_object(it->first);
                    it = runtime.peers.erase(it);
                    continue;
                }
            }
            waits.push_back({peer.wait, POLLIN, 0});
            ++it;
        }
        if (::poll(waits.data(), waits.size(), busy ? 0 : runtime.jobs.empty() ? 100 : 2) < 0) {
            if (errno == EINTR) continue;
            return 70;
        }
        size_t i = 0;
        auto wake = [&](int& wait) {
            if (waits[i++].revents) {
                ::close(wait);
                wait = -1;
            }
        };
        wake(station.wait);
        wake(listener_wait);
        for (auto& [port, peer] : runtime.peers) wake(peer.wait);
    }
    if (station.wait >= 0) ::close(station.wait);
    if (station.link.port) client().release_object(station.link.port);
    if (listener_wait >= 0) ::close(listener_wait);
    return 0;
}
} // namespace nt
