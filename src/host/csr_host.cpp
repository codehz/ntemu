#include "csr.hpp"
#include "host.hpp"
#include "ipc.hpp"
#include "kernel_client.hpp"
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

struct Runtime {
    u64 pid;
    u64 listener;
    u32 session;
    std::map<u64, Peer> peers;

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
    if (io.data.size() < msg::Data || io.handle || io.view) {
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
    NTSTATUS status = st::NOT_SUPPORTED;
    if (header.pid != peer.pid) status = st::ACCESS_DENIED;
    else if (!api && io.data.size() >= msg::Data + 20) {
        u32 index, size;
        std::memcpy(&index, p + msg::Data, sizeof(index));
        std::memcpy(&size, p + msg::Data + 16, sizeof(size));
        LOG_TRACE("[csr] connect index=%u size=%x", index, size);
        if (index == 3) status = size == user_connect::Size ? st::SUCCESS : st::INFO_LENGTH_MISMATCH;
        else if (index == 1 || index == 2) status = st::SUCCESS;
    } else if (api == 0x1001d && io.data.size() == msg::Data + 0x218) {
        // KernelBase!CreateProcessInternalW supplies CLIENT_ID after the two handles.
        u64 child, thread;
        std::memcpy(&child, p + msg::Data + 16, sizeof(child));
        std::memcpy(&thread, p + msg::Data + 24, sizeof(thread));
        auto proc = client().open_process(child);
        status = proc.status;
        if (ok(status)) {
            status = st::ACCESS_DENIED;
            if (proc.parent_pid == peer.pid && proc.session_id == session) {
                auto t = client().open_thread(child, thread);
                status = t.status;
                if (ok(status)) client().release_object(t.objid);
            }
            client().release_object(proc.objid);
        }
    } else if (api == 0x1001e && io.data.size() >= msg::Data + 0xc0) {
        status = st::SUCCESS;
    }
    LOG_TRACE("[csr] session=%u pid=%llu id=%u api=%x total=%zx status=%x", session,
              (unsigned long long)header.pid, io.id, api, io.data.size(), status);
    std::memcpy(io.data.data() + msg::ReturnValue, &status, sizeof(status));
    io.action = IpcAction::Reply;
    int fd;
    client().ipc(io, fd);
}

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
    Runtime runtime{pid, create.port, ap.session_id, {}};
    int listener_wait = -1;
    std::vector<pollfd> waits;
    while (!stopping) {
        waits.clear();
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
        if (::poll(waits.data(), waits.size(), busy ? 0 : 100) < 0) {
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
        wake(listener_wait);
        for (auto& [port, peer] : runtime.peers) wake(peer.wait);
    }
    if (listener_wait >= 0) ::close(listener_wait);
    return 0;
}
} // namespace nt
