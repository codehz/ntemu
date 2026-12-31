#include "server_internal.hpp"
#include "csr.hpp"
#include "ipc.hpp"

namespace nt::server {
namespace {
constexpr NTSTATUS disconnected = 0xc0000037, mismatch = 0xc000021f;
struct Signal {
    int fd = -1;
    ~Signal() { if (fd >= 0) ::close(fd); }
    NTSTATUS pending(int& out) {
        if (fd < 0) fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        out = fd;
        return fd < 0 ? st::INSUFFICIENT_RESOURCES : st::PENDING;
    }
    void wake() {
        if (fd < 0) return;
        while (::eventfd_write(fd, 1) < 0 && errno == EINTR) {}
        ::close(fd);
        fd = -1;
    }
};

// Queue pins are independent of the sender's handle table. Materialize only
// after checking receiver capacity, including for synchronous replies.
struct Packet {
    KernelState& ss;
    Ipc msg;
    bool notify = false;
    u64 from = 0;
    explicit Packet(KernelState& s) : ss(s) {}
    ~Packet() {
        if (msg.handle) ss.unpin(msg.handle);
        if (msg.view) ss.unpin(msg.view);
        if (msg.client_view) ss.unpin(msg.client_view);
        if (msg.server_view) ss.unpin(msg.server_view);
    }
    NTSTATUS capture(Conn& c, Ipc& io, u16 type) {
        if (io.data.size() < 40) return st::INVALID_PARAMETER;
        if (io.handle) {
            auto& table = ss.procs.at(c.pid)->transfers.all();
            auto it = table.find(io.handle);
            if (it == table.end()) return st::INVALID_HANDLE;
            auto& e = it->second;
            if (io.access & ~e.access) return st::ACCESS_DENIED;
            msg.access = io.access ? io.access : e.access;
            ss.pin(e.objid);
            msg.handle = e.objid;
        }
        if (io.view) {
            auto obj = ss.find_object(io.view);
            if (!obj || obj->type != ObjType::Section || !ss.holds_ref(c.pid, io.view)) return st::INVALID_HANDLE;
            ss.pin(io.view);
            msg.view = io.view;
            msg.size = io.size;
        }
        auto pin_view = [&](u64 obj, u64& dest, u64 size) -> NTSTATUS {
            auto found = ss.find_object(obj);
            if (!found || found->type != ObjType::Section || !ss.holds_ref(c.pid, obj)) return st::INVALID_HANDLE;
            auto section = static_cast<ServerSection*>(found.get());
            if (!size || size > section->size || section->image) return st::INVALID_VIEW_SIZE;
            ss.pin(obj);
            dest = obj;
            return st::SUCCESS;
        };
        if (io.client_view) {
            auto s = pin_view(io.client_view, msg.client_view, io.client_view_size);
            if (!ok(s)) return s;
            msg.client_view_size = io.client_view_size;
        }
        if (io.server_view) {
            auto s = pin_view(io.server_view, msg.server_view, io.server_view_size);
            if (!ok(s)) return s;
            msg.server_view_size = io.server_view_size;
        }
        from = io.port;
        msg.data = std::move(io.data);
        msg.allocation = std::move(io.allocation);
        msg.id = io.id;
        msg.client_view_base = io.client_view_base;
        auto p = msg.data.data();
        std::memcpy(p + 4, &type, 2);
        std::memcpy(p + 8, &c.pid, 8);
        std::memcpy(p + 16, &c.tid, 8);
        std::memcpy(p + 24, &io.id, 4);
        return st::SUCCESS;
    }
    NTSTATUS deliver(Conn& c, Ipc& io) {
        if (msg.data.size() > io.capacity) {
            io.capacity = msg.data.size();
            return st::BUFFER_TOO_SMALL;
        }
        auto& ps = *ss.procs.at(c.pid);
        if (!ps.transfers.can_stage(!!msg.handle + !!msg.view + !!msg.client_view + !!msg.server_view)) return st::NO_MEMORY;
        auto stage = [&](u64 id, u32 access) -> u64 {
            return id ? ps.transfers.stage(ss, c.pid, {id, access}) : 0;
        };
        io.handle = stage(msg.handle, msg.access);
        io.access = msg.access;
        io.view = stage(msg.view, 6);
        io.size = msg.size;
        io.client_view = stage(msg.client_view, 6);
        io.client_view_size = msg.client_view_size;
        io.client_view_base = msg.client_view_base;
        io.server_view = stage(msg.server_view, 6);
        io.server_view_size = msg.server_view_size;
        io.msg_context = msg.msg_context;
        io.sid = std::move(msg.sid);
        io.id = msg.id;
        io.data = std::move(msg.data);
        io.allocation = std::move(msg.allocation);
        return st::SUCCESS;
    }
};
struct Transaction {
    Signal signal;
    NTSTATUS status = st::PENDING;
    bool async = false;
    u32 security_level = ~0u;
    u64 message_context = 0;
    bool server_view_wanted = false;
    u64 server_view_limit = 0;
    std::unique_ptr<Packet> reply;
    void finish(NTSTATUS s) { status = s; signal.wake(); }
};
} // namespace

struct KernelState::Endpoint {
    u64 owner = 0;
    bool listener = false, closed = false;
    bool local_exporter = false;
    u32 security_level = ~0u;
    u64 peer = 0, parent = 0, context = 0, limit = 0;
    u32 handshake = 0, sequence = 0;
    u64 completion = 0, key = 0;
    std::unique_ptr<Packet> connection_notice;
    Signal ready;
    void post(Packet& packet) {
        if (!completion || !packet.notify) return;
        auto port = std::static_pointer_cast<ServerCompletion>(packet.ss.find_object(completion));
        port->post({key, packet.msg.id, {st::SUCCESS, 0}});
        packet.notify = false;
    }
    std::deque<std::unique_ptr<Packet>> queue;
    std::map<u32, Transaction> requests;
    std::deque<u32> retries;
    void enqueue(std::unique_ptr<Packet> msg) {
        post(*msg);
        queue.push_back(std::move(msg));
        ready.wake();
    }
    void stop(KernelState& ss) {
        closed = true;
        ready.wake();
        if (completion) ss.unpin(completion);
        completion = 0;
        connection_notice.reset();
        std::erase_if(queue, [](auto& p) { return p->msg.data[4] != 2; });
        for (auto& [id, t] : requests) if (t.status == st::PENDING) t.finish(disconnected);
    }
};

void KernelState::disconnect_port(Port& port) {
    auto node = ipc_ports.extract(port.server_obj);
    if (!node) return;
    auto& ep = *node.mapped();
    ep.stop(*this);
    for (auto& [id, other] : ipc_ports) {
        if (other->peer == port.server_obj) other->stop(*this);
        if (ep.peer == id && other->listener)
            std::erase_if(other->queue, [&](auto& p) { return p->from == port.server_obj; });
    }
}

bool Server::owns_listener(u64 port, u64 pid) const {
    auto it = ss.ipc_ports.find(port);
    return it != ss.ipc_ports.end() && it->second->listener && !it->second->closed && it->second->owner == pid;
}

NTSTATUS Server::ipc(Conn& c, Ipc& io, int& fd) {
    using A = IpcAction;
    auto& ports = ss.ipc_ports;
    auto create = [&](bool listener) -> KernelState::Endpoint& {
        auto obj = std::make_shared<Port>();
        io.port = ss.add_object(obj);
        ss.acquire(c.pid, io.port);
        if (listener && !io.name.empty()) {
            std::shared_ptr<Object> old;
            k.ns().insert(io.name, obj, old);
        }
        auto ep = std::make_shared<KernelState::Endpoint>();
        ep->owner = c.pid;
        ep->listener = listener;
        ports.emplace(io.port, ep);
        return *ep;
    };
    auto id = [&] { if (!ss.next_ipc_transaction) ++ss.next_ipc_transaction; return ss.next_ipc_transaction++; };
    if (io.action == A::Create || io.action == A::Connect || io.action == A::RegisterExporter ||
        io.action == A::CheckListener) {
        if (io.server_view || (io.client_view && io.action != A::Connect)) return st::INVALID_PARAMETER;
        std::shared_ptr<Object> obj;
        auto s = k.ns().resolve(io.name, io.flags & OBJ_CASE_INSENSITIVE, true, obj);
        if (!ok(s)) return s;
        if (csr_endpoint(upcase(io.name))) {
            auto session = ss.procs.at(c.pid)->proc->session_id;
            auto it = csr_hosts.find(session);
            if (it == csr_hosts.end() || it->second.draining ||
                upcase(io.name) != upcase(session_prefix(session) + u"\\Windows\\ApiPort")) return st::ACCESS_DENIED;
            if (io.action == A::Create) {
                if (it->second.pid != c.pid || !c.host_socket) return st::ACCESS_DENIED;
            } else if (io.action != A::Connect || !it->second.ready || !obj ||
                       !owns_listener(obj->server_obj, it->second.pid)) return st::ACCESS_DENIED;
        }
        if (obj && obj->type != ObjType::Port) return st::OBJECT_TYPE_MISMATCH;
        if (io.action == A::Create) {
            if (obj) return st::OBJECT_NAME_COLLISION;
            create(true).limit = io.size;
            return st::SUCCESS;
        }
        if (!obj) return st::OBJECT_NAME_NOT_FOUND;
        auto it = ports.find(obj->server_obj);
        if (it == ports.end() || it->second->closed) return disconnected;
        auto& listener = *it->second;
        // A namespace alias cannot grant access to another session's host.
        if (auto csr = csr_reservation(listener.owner); csr &&
            (csr->session_id != ss.procs.at(c.pid)->proc->session_id || !csr->ready || csr->draining))
            return st::ACCESS_DENIED;
        // Only the NetworkService resolver can attest a dynamic endpoint,
        // and only for its authenticated allocating process. The attestation
        // dies with the listener, even if another process reuses the name.
        if (io.action == A::RegisterExporter || io.action == A::CheckListener) {
            auto host = hosts.find(Identity::NetworkService);
            if (!c.host_socket || host == hosts.end() || host->second.pid != c.pid || !host->second.ready ||
                !listener.listener || listener.owner != io.context) return st::ACCESS_DENIED;
            if (io.action == A::RegisterExporter) listener.local_exporter = true;
            else {
                auto owner = ss.procs.find(listener.owner);
                if (owner == ss.procs.end() || owner->second->exited) return disconnected;
                if (io.port == obj->server_obj) listener.local_exporter = true;
                io.port = obj->server_obj;
                io.sid = owner->second->identity;
            }
            return st::SUCCESS;
        }
        if (!io.sid.empty()) {
            LOG_TRACE("[alpc] endpoint=%s owner=%llu required=%s", narrow(io.name).c_str(),
                      (unsigned long long)listener.owner, io.sid_text().c_str());
            auto owner = ss.procs.find(listener.owner);
            if (owner == ss.procs.end() || owner->second->exited || owner->second->identity.empty())
                return st::NOT_SUPPORTED;
            // RPCRT4 requests an anonymous local binding for COM and local RPC. Require
            // both the attested endpoint and matching user identities.
            bool local = listener.local_exporter && io.server_descriptor &&
                         owner->second->identity == ss.procs.at(c.pid)->identity &&
                         io.sid.size() == sizeof(anonymous_logon) &&
                         !std::memcmp(io.sid.data(), anonymous_logon, sizeof(anonymous_logon));
            if (!local && owner->second->identity != io.sid) {
                auto* host = reservation(listener.owner);
                if (!io.server_descriptor || !host || !host->ready) return st::ACCESS_DENIED;
                bool matched = false;
                auto name = upcase(io.name);
                for (size_t i = 0; i < std::size(endpoints); ++i) {
                    const auto& ep = endpoints[i];
                    if (!(host->published & (1u << i)) || name != ep.name) continue;
                    matched = ep.descriptor_sid.size_bytes() == io.sid.size() &&
                              !std::memcmp(ep.descriptor_sid.data(), io.sid.data(), io.sid.size());
                    break;
                }
                if (!matched) return st::ACCESS_DENIED;
            }
        }
        io.id = id();
        auto msg = std::make_unique<Packet>(ss);
        s = msg->capture(c, io, 10);
        if (!ok(s)) return s;
        auto& ep = create(false);
        auto connection = static_cast<Port*>(ss.find_object(io.port).get());
        connection->csr = csr_reservation(listener.owner) != nullptr;
        io.flags = connection->csr ? 1u : 0u;
        ep.peer = obj->server_obj;
        ep.security_level = io.security_level;
        ep.handshake = io.id;
        ep.requests[io.id].async = io.async_connect;
        ep.requests[io.id].server_view_wanted = io.server_view_wanted;
        ep.requests[io.id].server_view_limit = io.server_view_size;
        msg->notify = true;
        msg->from = io.port;
        ep.limit = io.size = listener.limit;
        s = ep.requests[io.id].signal.pending(fd);
        if (s == st::PENDING) listener.enqueue(std::move(msg));
        else ss.release(c.pid, io.port);
        return s;
    }
    if (!ss.holds_ref(c.pid, io.port)) return st::INVALID_HANDLE;
    auto it = ports.find(io.port);
    if (it == ports.end()) return disconnected;
    auto& ep = *it->second;
    if (io.action == A::IdentifySender) {
        auto peer = ports.find(ep.peer);
        if (ep.closed || !ep.parent || ep.owner != c.pid || peer == ports.end() || peer->second->closed)
            return disconnected;
        const auto& sender = *peer->second;
        auto request = sender.requests.find(io.id);
        if (request == sender.requests.end() || request->second.status != st::PENDING ||
            sender.owner != io.context || !ss.procs.contains(sender.owner)) return st::ACCESS_DENIED;
        const auto& source = *ss.procs.at(sender.owner);
        const auto& target = *ss.procs.at(c.pid);
        const u32 level = request->second.security_level;
        bool local = level == 1 && source.identity == target.identity &&
                     source.proc->session_id == target.proc->session_id;
        // A managed PE service can act for the connecting user only when
        // the client explicitly requested SecurityImpersonation. Never
        // infer a level from the server's flags or a guest PORT_MESSAGE.
        bool service = services.contains(c.pid) && sender.security_level == 2 && level == 2;
        if (source.exited || (!local && !service)) return st::ACCESS_DENIED;
        io.sid = source.identity;
        io.security_level = level;
        io.id = source.proc->session_id;
        return st::SUCCESS;
    }
    if (io.action == A::Query) {
        io.flags = ep.listener ? 1 : ep.parent ? 3 : 2;
        if (ep.closed) io.flags |= 0x10;
        io.context = ep.context;
        io.id = ep.sequence;
        return st::SUCCESS;
    }
    if (io.security_level != ~0u) LOG_TRACE("[alpc] requested level=%u", io.security_level);
    if (io.action == A::Disconnect) {
        ss.disconnect_port(static_cast<Port&>(*ss.find_object(io.port)));
        return st::SUCCESS;
    }
    if (io.action == A::Receive && !ep.retries.empty()) {
        io.id = ep.retries.front();
        io.action = A::Collect;
    }
    if (io.action == A::Collect) {
        auto t = ep.requests.find(io.id);
        if (t == ep.requests.end()) return mismatch;
        auto s = t->second.status;
        if (s == st::PENDING) return t->second.signal.pending(fd);
        if (ok(s)) s = t->second.reply->deliver(c, io);
        // A later receive-only syscall retries a short synchronous Collect.
        if (s == st::BUFFER_TOO_SMALL) {
            if (std::find(ep.retries.begin(), ep.retries.end(), io.id) == ep.retries.end()) {
                ep.retries.push_back(io.id);
                ep.ready.wake();
            }
            return s;
        }
        std::erase(ep.retries, io.id);
        ep.requests.erase(t);
        return s;
    }
    if (ep.closed && (io.action != A::Receive || ep.queue.empty())) return disconnected;
    if (io.action == A::Associate) {
        NTSTATUS s;
        if (!lookup_held(c, io.completion, ObjType::IoCompletion, s)) return s;
        ss.pin(io.completion);
        if (ep.completion) ss.unpin(ep.completion);
        ep.completion = io.completion;
        ep.key = io.key;
        // Only IOCP consumers receive a connection notification. Ordinary
        // receive must not deliver the already collected handshake twice.
        if (ep.connection_notice) {
            ep.queue.push_front(std::move(ep.connection_notice));
            ep.ready.wake();
        }
        for (auto& packet : ep.queue) ep.post(*packet);
        return st::SUCCESS;
    }
    if (io.action == A::Receive || io.action == A::Listen) {
        auto receive = [&](KernelState::Endpoint& source) {
            auto s = source.queue.front()->deliver(c, io);
            io.context = source.context;
            if (ok(s)) source.queue.pop_front();
            return s;
        };
        if (!ep.queue.empty()) return receive(ep);
        if (ep.listener && io.action == A::Receive)
            for (auto& [n, child] : ports)
                if (child->parent == io.port && !child->queue.empty()) return receive(*child);
        return ep.ready.pending(fd);
    }
    if (io.action == A::Accept) {
        for (auto& [n, client] : ports) {
            if (client->peer != io.port || client->handshake != io.id || !client->requests.count(io.id)) continue;
            auto& t = client->requests.at(io.id);
            if (t.status != st::PENDING) return mismatch;
            if (!(io.flags & 1)) {
                t.finish(0xc0000041);
                return st::SUCCESS;
            }
            if (io.server_view && !t.server_view_wanted) return st::INVALID_PARAMETER;
            if (io.server_view && t.server_view_limit && io.server_view_size > t.server_view_limit) return st::INVALID_PARAMETER;
            auto msg = std::make_unique<Packet>(ss);
            auto s = msg->capture(c, io, 2);
            if (!ok(s)) return s;
            if (t.async) {
                auto accepted = std::make_unique<Packet>(ss);
                PortMessage header{};
                header.total = sizeof(header);
                header.type = 11; // LPC_CONNECTION_REPLY
                accepted->msg.data.resize(sizeof(header));
                std::memcpy(accepted->msg.data.data(), &header, sizeof(header));
                accepted->notify = true;
                client->connection_notice = std::move(accepted);
            }
            t.reply = std::move(msg);
            auto& server = create(false);
            server.peer = n;
            server.limit = ep.limit;
            server.parent = client->peer;
            server.context = io.context;
            client->peer = io.port;
            if (io.flags & 2) t.finish(st::SUCCESS);
            else server.handshake = io.id;
            return st::SUCCESS;
        }
        return mismatch;
    }
    if (io.action == A::Cancel) {
        if (!io.id) return st::SUCCESS;
        auto t = ep.requests.find(io.id);
        if (t == ep.requests.end() || t->second.status != st::PENDING) return mismatch;
        t->second.finish(st::CANCELLED);
        if (t->second.async || io.flags) ep.requests.erase(t);
        if (ports.count(ep.peer)) std::erase_if(ports.at(ep.peer)->queue, [&](auto& m) { return m->msg.id == io.id; });
        return st::SUCCESS;
    }
    auto dest = ports.find(ep.peer);
    if (ep.listener && io.action == A::Reply)
        dest = std::find_if(ports.begin(), ports.end(), [&](auto& p) {
            return p.second->requests.count(io.id) && ports.count(p.second->peer) && ports.at(p.second->peer)->parent == io.port;
        });
    if (dest == ports.end() || dest->second->closed) return disconnected;
    auto& peer = *dest->second;
    if (io.client_view || io.server_view) return st::INVALID_PARAMETER;
    if (io.action == A::Complete) {
        if (!ep.handshake || !peer.requests.count(ep.handshake) ||
            peer.requests.at(ep.handshake).status != st::PENDING) return mismatch;
        peer.requests.at(ep.handshake).finish(st::SUCCESS);
        ep.handshake = 0;
        return st::SUCCESS;
    }
    if (io.data.size() > ep.limit) return 0xc000002f;
    auto msg = std::make_unique<Packet>(ss);
    if (io.action == A::Reply) {
        auto t = peer.requests.find(io.id);
        if (t == peer.requests.end() || t->second.status != st::PENDING) return mismatch;
        auto s = msg->capture(c, io, 2);
        if (!ok(s)) return s;
        if (!t->second.async) {
            t->second.reply = std::move(msg);
            t->second.finish(st::SUCCESS);
            return st::SUCCESS;
        }
        msg->msg.msg_context = t->second.message_context;
        msg->notify = true;
        peer.requests.erase(t);
    } else {
        io.id = id();
        // The broker, not the request stub or receiver, supplies the sender SID.
        if (io.action == A::Request && reservation(peer.owner)) msg->msg.sid = ss.procs.at(c.pid)->identity;
        auto s = msg->capture(c, io, io.action == A::Send ? 3 : 1);
        if (!ok(s)) return s;
        if (io.action == A::Request) {
            auto& t = ep.requests[io.id];
            t.async = io.flags & 1;
            if (ep.owner == c.pid)
                t.security_level = io.security_level == ~0u ? ep.security_level : io.security_level;
            t.message_context = io.msg_context;
            if (!t.async && t.signal.pending(fd) != st::PENDING) {
                ep.requests.erase(io.id);
                return st::INSUFFICIENT_RESOURCES;
            }
        }
    }
    ++ep.sequence;
    // An ALPC listener can receive requests for all accepted clients.
    // Notify its IOCP unless the communication port has its own association.
    auto parent = ports.find(peer.parent);
    if (parent != ports.end()) {
        msg->notify = true;
        if (!peer.completion) parent->second->post(*msg);
        parent->second->ready.wake();
    }
    peer.enqueue(std::move(msg));
    return fd >= 0 ? st::PENDING : st::SUCCESS;
}
} // namespace nt::server
