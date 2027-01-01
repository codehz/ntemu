#include "association.hpp"
#include <future>
#include <algorithm>
#include <map>
#include <utility>
#include "host.hpp"
#include "ipc.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "service_runtime.hpp"
#include "service_demand.hpp"
#include <sys/socket.h>
#include <poll.h>
#include <signal.h>
#include <sys/mman.h>
#include <unistd.h>

namespace nt {
namespace {
volatile sig_atomic_t stopping;
void stop(int) { stopping = 1; }

struct Connection {
    lrpc::Association association;
    explicit Connection(lrpc::Association a) : association(std::move(a)) {}
    int fd = -1;
    std::optional<Ipc> control;
    struct Lookup { int fd; std::chrono::steady_clock::time_point deadline; Ipc request; };
    std::vector<Lookup> lookups;
    struct StartReply { ScmState::Deferred request; Ipc reply; };
    std::vector<StartReply> starts;
    std::future<Ipc> pending;
    ~Connection() {
        if (fd >= 0) ::close(fd);
        for (auto& lookup : lookups) ::close(lookup.fd);
    }
};

// Large LRPC responses carry the stub in an ALPC data view. Only this thread
// is attached to the broker, including for replies prepared by proxy workers.
u64 large_reply(Ipc& io) {
    const u32 bytes = io.data.size() - 64;
    u64 size = align_up(bytes, kPage);
    int fd = ::memfd_create("lrpc", MFD_CLOEXEC);
    if (fd < 0) return 0;
    if (::ftruncate(fd, size) || ::pwrite(fd, io.data.data() + 64, bytes, 0) != bytes) {
        ::close(fd);
        return 0;
    }
    auto section = client().create_section({}, false, 0, true, SEC_COMMIT, PAGE_READWRITE, size, {}, {}, fd);
    ::close(fd);
    if (!ok(section.status)) return 0;
    io.size = size;
    return section.objid;
}

void respond(Ipc& io) {
    u64 section = 0;
    if (io.data.size() > lrpc::inline_limit) {
        section = large_reply(io);
        io.view = section;
        lrpc::finish_view(io.data, section != 0);
    }
    int fd;
    io.action = IpcAction::Reply;
    client().ipc(io, fd);
    if (section) client().release_object(section);
}
} // namespace

int run_host(Identity identity, u64 pid, u64 auth) {
    signal(SIGTERM, stop);
    auto ap = client().attach_process(pid, auth, kind(identity));
    if (!ok(ap.status)) return 70;
    if (!ok(client().set_process_ready(ap.proc_obj, 0, 0, 0, 0, 0))) return 70;
    constexpr size_t count = std::size(endpoints);
    Registration registrations[count];
    u64 ports[count];
    pollfd waits[count];
    for (size_t i = 0; i < count; ++i) {
        registrations[i] = lrpc::registration(i, endpoints[i].listener_name);
        waits[i] = {-1, POLLIN, 0};
        if (endpoints[i].identity != identity) continue;
        Ipc io;
        io.action = IpcAction::Create;
        io.flags = OBJ_CASE_INSENSITIVE;
        io.name = endpoints[i].listener_name;
        io.size = 56 * 1024;
        int fd;
        if (!ok(client().ipc(io, fd))) return 70;
        ports[i] = io.port;
        waits[i].fd = -1;
    }
    ServiceDemands demands;
    if (identity == Identity::System && !demands.listen()) return 70;
    if (!ok(client().publish_host(endpoint_mask(identity)))) return 70;
    auto* runtime = identity == Identity::System ? &service_runtime() : nullptr;
    std::map<u64, Connection> peers;
    size_t active = 0;
    while (!stopping) {
        std::vector<pollfd> pollset;
        for (size_t i = 0; i < count; ++i) {
            auto& w = waits[i];
            if (endpoints[i].identity == identity && (w.fd < 0 || w.revents)) {
                if (w.fd >= 0) ::close(w.fd);
                w = {-1, POLLIN, 0};
                Ipc io;
                io.port = ports[i];
                io.action = IpcAction::Listen;
                io.capacity = 56 * 1024;
                auto s = client().ipc(io, w.fd);
                if (s == st::SUCCESS) {
                    PortMessage header;
                    if (io.data.size() < sizeof(header)) return 70;
                    std::memcpy(&header, io.data.data(), sizeof(header));
                    io.action = IpcAction::Accept;
                    io.flags = peers.size() < 256 ? 3 : 0;
                    io.handle = io.view = 0;
                    int fd;
                    if (ok(client().ipc(io, fd)) && io.flags)
                        peers.try_emplace(io.port, lrpc::Association(i, header.pid, registrations));
                } else if (s != st::PENDING) return 70;
            }
            pollset.push_back(w);
        }
        bool busy = false;
        for (auto it = peers.begin(); it != peers.end();) {
            auto& peer = it->second;
            std::erase_if(peer.starts, [&](auto& start) {
                if (!start.request.activation->error) return false;
                peer.association.scm.complete(start.request, std::span(start.reply.data).subspan(64));
                respond(start.reply);
                return true;
            });
            if (peer.control && peer.association.complete_control(peer.control->data)) {
                respond(*peer.control);
                peer.control.reset();
            }
            std::erase_if(peer.lookups, [&](auto& lookup) {
                u32 pid = 0;
                auto n = ::recv(lookup.fd, &pid, sizeof(pid), MSG_DONTWAIT);
                if (n < 0 && (errno == EAGAIN || errno == EINTR) &&
                    std::chrono::steady_clock::now() < lookup.deadline) return false;
                ::close(lookup.fd);
                // A failed start must yield EPT_S_NOT_REGISTERED, not a new
                // activation. An engaged zero denotes a failed lookup.
                peer.association.dispatch(lookup.request, n == sizeof(pid) ? pid : 0);
                respond(lookup.request);
                return true;
            });
            if (peer.pending.valid()) {
                if (peer.pending.wait_for(std::chrono::seconds(0)) == std::future_status::ready) {
                    auto reply = peer.pending.get();
                    --active;
                    respond(reply);
                } else {
                    ++it;
                    continue;
                }
            }
            if (peer.fd < 0) {
                Ipc io;
                io.action = IpcAction::Receive;
                io.port = it->first;
                io.capacity = 56 * 1024;
                auto s = client().ipc(io, peer.fd);
                if (s == st::SUCCESS) {
                    io.handle = io.view = 0;
                    bool proxy = endpoints[peer.association.endpoint].execution == Execution::ProxyWorker;
                    if (proxy && active < 4) {
                        ProxyConfig cfg;
                        bool registered = client().read_proxy(peer.association.caller, cfg);
                        // Only the attached thread has a broker connection for registry reads.
                        bool registry = guest_proxy_configured();
                        peer.pending = std::async(std::launch::async, [&peer, io = std::move(io), registered, registry,
                                                                      cfg = std::move(cfg)]() mutable {
                            ScopedProxyConfig scope(registered ? &cfg : &proxy_config(), registry);
                            peer.association.dispatch(io);
                            return std::move(io);
                        });
                        ++active;
                    } else {
                        if (proxy || peer.starts.size() >= 64 || peer.lookups.size() >= 64) lrpc::fault(io.data, 1723);
                        else peer.association.dispatch(io);
                        auto& deferred = peer.association.scm.deferred;
                        if (deferred.activation) peer.starts.push_back({std::exchange(deferred, {}), std::move(io)});
                        else if (!peer.control && peer.association.waiting) peer.control = std::move(io);
                        else if (peer.association.demand_fd >= 0) {
                            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(11);
                            peer.lookups.push_back({std::exchange(peer.association.demand_fd, -1), deadline, std::move(io)});
                        }
                        else respond(io);
                    }
                    busy = true;
                } else if (s != st::PENDING) {
                    client().release_object(it->first);
                    it = peers.erase(it);
                    continue;
                }
            }
            if (peer.fd >= 0) pollset.push_back({peer.fd, POLLIN, 0});
            ++it;
        }
        for (size_t i = 0; i < count; ++i) busy |= endpoints[i].identity == identity && waits[i].fd < 0;
        for (auto& [port, peer] : peers)
            for (auto& lookup : peer.lookups) pollset.push_back({lookup.fd, POLLIN, 0});
        if (runtime) {
            if (!runtime->refresh() || !runtime->monitor(pollset, busy)) return 70;
            if (!demands.monitor(*runtime, pollset)) return 70;
            pollset.push_back({runtime->watch_fd(), POLLIN, 0});
        }
        if (::poll(pollset.data(), pollset.size(), busy ? 0 : active ? 5 : 100) < 0) {
            if (errno != EINTR) return 70;
            continue;
        }
        std::copy_n(pollset.begin(), count, waits);
        size_t index = count;
        for (auto& [port, peer] : peers) {
            if (peer.fd >= 0 && pollset[index++].revents) {
                ::close(peer.fd);
                peer.fd = -1;
            }
        }
    }
    if (runtime) {
        // The broker reaps PE children before signalling the host. Consume
        // final exits so a pending DeleteService survives instance shutdown.
        peers.clear();
        std::vector<pollfd> unused;
        bool busy = false;
        if (!runtime->monitor(unused, busy)) return 70;
    }
    return 0;
}
} // namespace nt
