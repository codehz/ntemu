#include "server_internal.hpp"
#include "csr.hpp"
#include "ipc.hpp"
#include <set>
#include <sys/socket.h>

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
        return st::SUCCESS;
    }
};
struct Transaction {
    Signal signal;
    NTSTATUS status = st::PENDING;
    bool async = false;
    u32 security_level = ~0u;
    u64 sender_tid = 0;
    u64 message_context = 0;
    u64 exporter = 0;
    bool service = false;
    bool server_view_wanted = false;
    u64 server_view_limit = 0;
    std::unique_ptr<Packet> reply;
    void finish(NTSTATUS s) { status = s; signal.wake(); }
    void ready(std::unique_ptr<Packet> packet) {
        // An immediate response must keep the latch alive through SCM_RIGHTS.
        reply = std::move(packet);
        status = st::SUCCESS;
        while (::eventfd_write(signal.fd, 1) < 0 && errno == EINTR) {}
    }
};

// One command channel per LSA lifetime. No pointers or handles cross this ABI.
struct ReferenceMonitor {
    std::array<u8, 122> audit_policy{};
    std::set<std::u16string> audit_targets;
    bool provider_registered = false;
    bool ksec_connected = false;
    bool audit_command_line = false;
    struct Session { std::u16string account, domain; };
    // The kernel's System logon predates LSASS. Only the authority may
    // create and delete subsequent logon sessions on this channel.
    std::map<u64, Session> sessions{{0x3e7, {}}};

    NTSTATUS apply(u32 command, std::span<const u8> data) {
        switch (command) {
            case 1: // LsapAdtApplySystemPolicyUpdates
                if (data.size() != audit_policy.size()) return st::INVALID_PARAMETER;
                std::copy(data.begin(), data.end(), audit_policy.begin());
                return st::SUCCESS;
            case 2: // create logon session
            case 3: { // delete logon session
                if (data.size() != sizeof(u64)) return st::INVALID_PARAMETER;
                u64 luid;
                std::memcpy(&luid, data.data(), sizeof(luid));
                if (command == 2) return sessions.try_emplace(luid).second ? st::SUCCESS : 0xc0000105;
                if (luid == 0x3e7) return st::ACCESS_DENIED;
                return sessions.erase(luid) ? st::SUCCESS : 0xc000005f;
            }
            case 4: { // Publish names for an existing logon session.
                struct Names { u64 luid; UnicodeString account, domain; } names;
                static_assert(sizeof(names) == 40);
                if (data.size() < sizeof(names)) return st::INVALID_PARAMETER;
                std::memcpy(&names, data.data(), sizeof(names));
                auto it = sessions.find(names.luid);
                if (it == sessions.end()) return 0xc000005f;
                data = data.subspan(sizeof(names));
                // Both strings are inline, rounded up separately to eight bytes.
                // The copied Buffer fields are addresses in LSASS, not offsets.
                auto take = [&](const UnicodeString& field, std::u16string& out) {
                    size_t size = (field.Length + 7u) & ~7u;
                    if ((field.Length & 1) || field.Length > field.MaximumLength || size > data.size()) return false;
                    out.resize(field.Length / 2);
                    if (field.Length) std::memcpy(out.data(), data.data(), field.Length);
                    data = data.subspan(size);
                    return true;
                };
                Session next;
                if (!take(names.account, next.account) || !take(names.domain, next.domain) || !data.empty())
                    return st::INVALID_PARAMETER;
                it->second = std::move(next);
                return st::SUCCESS;
            }
            case 5: { // LsapAdtApplyGlobalSaclUpdate sends the counted object type, not an ACL.
                u16 size;
                if (data.size() < sizeof(size)) return st::INVALID_PARAMETER;
                std::memcpy(&size, data.data(), sizeof(size));
                data = data.subspan(sizeof(size));
                if (data.size() != size || !size || size % 2) return st::INVALID_PARAMETER;
                std::u16string target(size / 2, 0);
                std::memcpy(target.data(), data.data(), size);
                if (target != u"File" && target != u"Key") return st::OBJECT_NAME_NOT_FOUND;
                audit_targets.insert(std::move(target));
                return st::SUCCESS;
            }
            case 7: // LsapAdtLoadProcessCreationParameters
                if (data.size() != 1 || data[0] > 1) return st::INVALID_PARAMETER;
                audit_command_line = data[0] != 0;
                return st::SUCCESS;
            default: return st::NOT_SUPPORTED;
        }
    }
};
} // namespace

struct KernelState::Endpoint {
    u64 owner = 0;
    bool listener = false, closed = false;
    bool local_exporter = false;
    bool service_exporter = false;
    bool host_proxy = false;
    const ServiceInterface* fixed_service = nullptr;
    std::optional<u16> map_context, registration_context;
    // The kernel client lives only as long as its registered listener.
    u64 kernel_client = 0;
    struct KernelCalls {
        enum { connecting, binding, bound } state = connecting;
        std::deque<std::vector<u8>> pending;
        u16 presentation = 0;
    };
    std::unique_ptr<KernelCalls> calls;
    std::unique_ptr<ReferenceMonitor> monitor;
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
        if (other->peer == port.server_obj) {
            // A server IOCP needs LPC_PORT_CLOSED with the accepted port's
            // context for RPCRT4 to run down its association and context handles.
            auto parent = ipc_ports.find(other->parent);
            bool notify = !other->closed && !other->handshake && parent != ipc_ports.end() &&
                          parent->second->completion && !parent->second->closed;
            other->stop(*this);
            if (notify) {
                PortMessage message{};
                message.type = 5;
                message.pid = ep.owner;
                message.length = sizeof(u64);
                message.total = sizeof(message) + message.length;
                message.id = next_ipc_transaction++;
                auto notice = std::make_unique<Packet>(*this);
                notice->msg.id = message.id;
                notice->msg.data.resize(message.total);
                std::memcpy(notice->msg.data.data(), &message, sizeof(message));
                notice->notify = true;
                parent->second->post(*notice);
                other->enqueue(std::move(notice));
                parent->second->ready.wake();
            }
        }
        if (ep.peer == id && other->listener)
            std::erase_if(other->queue, [&](auto& p) { return p->from == port.server_obj; });
    }
    if (ep.kernel_client) unpin(ep.kernel_client);
}

bool Server::owns_listener(u64 port, u64 pid) const {
    auto it = ss.ipc_ports.find(port);
    return it != ss.ipc_ports.end() && it->second->listener && !it->second->closed && it->second->owner == pid;
}

namespace {
// Only kernel peers can supply the kernel-mode flag and System PID;
// user requests always get fresh type and caller fields in Packet::capture.
std::unique_ptr<Packet> kernel_packet(KernelState& ss, u16 type, u32 id, u16 payload = 0) {
    auto packet = std::make_unique<Packet>(ss);
    PortMessage header{};
    header.length = payload;
    header.total = sizeof(header) + payload;
    header.type = type;
    header.id = id;
    header.pid = 4; // System
    packet->msg.id = id;
    packet->msg.data.resize(header.total);
    std::memcpy(packet->msg.data.data(), &header, sizeof(header));
    return packet;
}

// A driver call uses the same listener, IOCP and RPCRT4 dispatch path as
// other clients. Serialize calls on the kernel connection, not the broker.
void pump_notifications(KernelState& ss, KernelState::Endpoint& client) {
    auto& calls = *client.calls;
    if (!client.requests.empty() || calls.state == KernelState::Endpoint::KernelCalls::connecting) return;
    auto target = ss.ipc_ports.find(client.peer);
    if (target == ss.ipc_ports.end() || target->second->closed) return;
    auto& server = *target->second;
    auto listener = ss.ipc_ports.find(server.parent);
    if (listener == ss.ipc_ports.end() || listener->second->closed) return;
    const bool bind = calls.state == KernelState::Endpoint::KernelCalls::binding;
    if (!bind && calls.pending.empty()) return;
    if (!ss.next_ipc_transaction) ++ss.next_ipc_transaction;
    const u32 id = ss.next_ipc_transaction++;
    auto packet = kernel_packet(ss, 0x8001, id, bind ? 72 : 64 + calls.pending.front().size());
    auto data = packet->msg.data.data();
    auto word = [&](size_t offset, u32 value) { std::memcpy(data + offset, &value, 4); };
    if (bind) {
        word(40, 1);
        std::memcpy(data + 52, &nsi_interface.interface, sizeof(lrpc::Interface));
        word(72, 1); // NDR32
    } else {
        word(52, id);
        word(56, calls.presentation);
        word(60, 8); // NSI proxy: publish a change, not a client subscription
        auto& body = calls.pending.front();
        std::memcpy(data + 104, body.data(), body.size());
        calls.pending.pop_front();
    }
    packet->notify = true;
    client.requests.try_emplace(id);
    if (!server.completion) listener->second->post(*packet);
    listener->second->ready.wake();
    server.enqueue(std::move(packet));
}
// TowerConstruct packs floors without NDR alignment. The final RHS is the
// NUL-terminated local port name, not the full object manager path.
constexpr u8 tower_prefix[] = {
    4, 0,
    19, 0, 0x0d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0,
    // NDR32 v2.0
    19, 0, 0x0d, 0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11,
    0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60, 2, 0, 2, 0, 0, 0,
    1, 0, 0x0c, 2, 0, 0, 0, // ncalrpc
    1, 0, 0x10,             // local endpoint
};

u32 word(const u8* data) {
    u32 value;
    std::memcpy(&value, data, sizeof(value));
    return value;
}

bool local_interface(std::span<const u8> tower, lrpc::Interface& iface) {
    if (tower.size() < sizeof(tower_prefix) + 2 || std::memcmp(tower.data(), tower_prefix, 5) ||
        word(tower.data() + 21) >> 16 != 2 ||
        std::memcmp(tower.data() + 27, tower_prefix + 27, sizeof(tower_prefix) - 27)) return false;
    auto rhs = tower.subspan(sizeof(tower_prefix));
    if (rhs.size() != 2u + rhs[0] + 256u * rhs[1]) return false;
    std::memcpy(iface.data, tower.data() + 5, 16);
    iface.version = (word(tower.data() + 21) & 0xffff) | (word(tower.data() + 25) << 16);
    return true;
}

// Local-EPM v1.1 insert. Only single-entry, nil-object registrations
// can attest a dynamic service listener. Other calls pass through unchanged.
std::u16string registered_port(std::span<const u8> in, lrpc::Interface& iface) {
    if (in.size() < 84 || word(in.data() + 20) != 1 || word(in.data() + 24) != 1 ||
        std::memcmp(in.data() + 32, &iface, 16)) return {};
    auto length = word(in.data() + 64);
    if (!length || length > 64) return {};
    size_t offset = 72 + ((length + 7) & ~size_t(7));
    if (in.size() < offset + 12) return {};
    u32 size = word(in.data() + offset);
    if (size != word(in.data() + offset + 8) || size > in.size() - offset - 12) return {};
    auto tower = in.subspan(offset + 12, size);
    if (!local_interface(tower, iface) || size <= 65 || tower.back()) return {};
    std::u16string path = u"\\RPC Control\\";
    for (auto ch : tower.subspan(64, size - 65)) {
        if (ch < 32 || ch > 126 || ch == '\\' || ch == '/') return {};
        path += ch;
    }
    return path;
}
} // namespace

void Server::nsi_watch(Conn& conn, const NsiTable& table) {
    auto worker = services.find(conn.pid);
    if (worker == services.end() || worker->second.name != nsi_interface.name) return reply_status(conn, st::ACCESS_DENIED);
    for (auto& [id, port] : ss.ipc_ports) {
        if (port->owner != conn.pid || !port->listener || !port->service_exporter || port->closed) continue;
        int fd = -1;
        auto status = nsi_changes.subscribe(*this, id, table, fd);
        BufOut out;
        out.w32(status);
        reply(conn, out, fd);
        if (fd >= 0) ::close(fd);
        return;
    }
    reply_status(conn, st::NOT_FOUND);
}

void Server::nsi_change(u64 listener, const NsiTable& table, std::span<const u8> key, u32 type) {
    auto it = ss.ipc_ports.find(listener);
    if (it == ss.ipc_ports.end() || it->second->closed) return;
    auto& port = *it->second;
    if (!port.kernel_client) {
        auto endpoint = std::make_shared<KernelState::Endpoint>();
        endpoint->calls = std::make_unique<KernelState::Endpoint::KernelCalls>();
        endpoint->peer = listener;
        endpoint->limit = port.limit;
        if (!ss.next_ipc_transaction) ++ss.next_ipc_transaction;
        endpoint->handshake = ss.next_ipc_transaction++;
        endpoint->requests.try_emplace(endpoint->handshake);
        port.kernel_client = ss.add_object(std::make_shared<Port>());
        ss.pin(port.kernel_client);
        ss.ipc_ports.emplace(port.kernel_client, endpoint);
        auto connect = kernel_packet(ss, 0x800a, endpoint->handshake);
        connect->notify = true;
        connect->from = port.kernel_client;
        port.enqueue(std::move(connect));
    }
    auto& peer = *ss.ipc_ports.at(port.kernel_client);
    if (peer.closed || peer.calls->pending.size() >= 1024) return;
    BufOut change;
    change.w32(0); // reserved
    change.w32(0x20000);
    change.w32(table.table);
    // The NPI_MODULEID type is FC_ENUM16 followed by a non-encapsulated
    // union. Its discriminant is present on the wire, unlike native padding.
    change.w32((table.module[0] & 0xffff) | (table.module[1] << 16));
    change.raw(table.module.data() + 1, sizeof(table.module) - sizeof(u32));
    change.w32(0x20004);
    change.w32(key.size()); // key structure: length
    change.w32(key.size()); // deferred conformant array: count, then octets
    change.raw(key.data(), key.size());
    // No parameter value for a row addition/deletion. Compartment zero
    // notifies all interested registrations; nsisvc performs fan-out.
    for (int i = 0; i < 5; ++i) change.w32(0);
    const u16 action = type; // FC_ENUM16
    change.raw(&action, sizeof(action));
    peer.calls->pending.push_back(std::move(change.b));
    pump_notifications(ss, peer);
}

NTSTATUS Server::issue_logon(u64 pid, const LogonToken& data, u64& id) {
    if (!is_authority(pid)) return st::ACCESS_DENIED;
    if (data.authentication_id == 0x3e7 && !data.system_account()) return st::ACCESS_DENIED;
    for (auto& [port, ep] : ss.ipc_ports) {
        if (!ep->monitor || ep->closed || !ep->peer || ep->owner != pid) continue;
        if (!ep->monitor->sessions.contains(data.authentication_id)) return 0xc000005f;
        auto obj = std::make_shared<IssuedToken>(data);
        id = ss.add_object(obj);
        ss.acquire(pid, id);
        return st::SUCCESS;
    }
    return st::ACCESS_DENIED;
}

NTSTATUS Server::register_security_provider(u64 pid, bool ksec) {
    if (!is_authority(pid)) return st::ACCESS_DENIED;
    for (auto& [id, ep] : ss.ipc_ports) {
        if (!ep->monitor || ep->closed || !ep->peer || ep->owner != pid) continue;
        auto& registered = ksec ? ep->monitor->ksec_connected : ep->monitor->provider_registered;
        if (registered) return st::OBJECT_NAME_COLLISION;
        registered = true;
        return st::SUCCESS;
    }
    return st::ACCESS_DENIED;
}

// Compare against the broker's token, never a SID asserted by an exporter.
static bool endpoint_sid(const ProcState& ps, std::span<const u8> sid) {
    if (std::ranges::equal(ps.identity, sid)) return true;
    if (!ps.logon) return false;
    const auto& token = *ps.logon;
    if (token.restrictions.package.active() && std::ranges::equal(token.restrictions.package.sid(), sid)) return true;
    return (token.groups & ~token.restrictions.deny_only &
            cm::service_sid_bit(token.service_sid, token.extra_sids, sid)) != 0;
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
    if (io.action == A::Create || io.action == A::Connect) {
        if (io.server_view || (io.client_view && io.action != A::Connect)) return st::INVALID_PARAMETER;
        std::shared_ptr<Object> obj;
        auto s = resolve_name(c.pid, io.name, io.flags & OBJ_CASE_INSENSITIVE, true, obj);
        if (!ok(s)) return s;
        // Sandbox directories have a private namespace for listeners, but
        // allow lookup of system RPC endpoints through their shadow. Never
        // let a package bind or replace a listener in the shadow directory.
        if (!obj && io.action == A::Connect && !io.name.empty()) {
            auto pos = io.name.rfind(u'\\');
            auto parent = io.name.substr(0, pos);
            std::shared_ptr<Object> dir;
            if (pos != io.name.npos && ok(k.ns().resolve(parent, false, true, dir)) && dir &&
                dir->type == ObjType::Directory) {
                auto& shadow = static_cast<ObjectDirectory&>(*dir).shadow;
                if (shadow && shadow->name == u"\\RPC Control") {
                    auto path = shadow->name + io.name.substr(pos);
                    s = k.ns().resolve(path, true, true, obj);
                    if (!ok(s)) return s;
                    if (upcase(path) != u"\\RPC CONTROL\\EPMAPPER") {
                        auto ep = obj ? ports.find(obj->server_obj) : ports.end();
                        auto& sender = *ss.procs.at(c.pid);
                        if (ep == ports.end() || !ep->second->local_exporter ||
                            sender.package_objects[1] != dir->server_obj ||
                            ep->second->owner != sender.proc->parent_pid) return st::ACCESS_DENIED;
                    }
                    io.name = std::move(path);
                }
            }
        }
        auto worker_matches = [&](u64 pid, const ServiceInterface& service) {
            auto worker = services.find(pid);
            auto proc = ss.procs.find(pid);
            return worker != services.end() && worker->second.ready &&
                   worker->second.name == service.name && proc != ss.procs.end() && !proc->second->exited &&
                   proc->second->account == service.account && proc->second->proc->session_id == SessionManager::services;
        };
        const ServiceInterface* fixed = nullptr;
        auto name = upcase(io.name);
        for (auto& service : service_interfaces)
            if (service.port && name == service.port) fixed = &service;
        if (csr_endpoint(name)) {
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
        constexpr std::u16string_view commands = u"\\SeLsaCommandPort";
        if (io.name.size() == commands.size() && upcase(io.name) == u"\\SELSACOMMANDPORT") {
            if (io.action != A::Create || !is_authority(c.pid))
                return st::ACCESS_DENIED;
        }
        if (io.action == A::Create && !is_authority(c.pid)) {
            for (auto& ep : endpoints)
                if (ep.identity == Identity::Authority && upcase(io.name) == ep.name) return st::ACCESS_DENIED;
        }
        if (io.action == A::Create) {
            if (name == u"\\RPC CONTROL\\NTSVCS" && !is_scm(c)) return st::ACCESS_DENIED;
            if (obj) return st::OBJECT_NAME_COLLISION;
            if (fixed && !worker_matches(c.pid, *fixed)) return st::ACCESS_DENIED;
            auto& listener = create(true);
            listener.fixed_service = fixed;
            listener.limit = io.size;
            return st::SUCCESS;
        }
        if (!obj) return st::OBJECT_NAME_NOT_FOUND;
        if (obj->server_obj == rm_port) {
            if (io.action != A::Connect || !is_authority(c.pid))
                return st::ACCESS_DENIED;
            if (!io.sid.empty() || io.handle || io.view || io.client_view || io.async_connect ||
                io.data.size() != sizeof(PortMessage)) return st::NOT_SUPPORTED;
            std::u16string name(commands);
            std::shared_ptr<Object> listener;
            s = k.ns().resolve(name, true, true, listener);
            if (!ok(s)) return s;
            if (!listener || !owns_listener(listener->server_obj, c.pid)) return st::OBJECT_NAME_NOT_FOUND;
            auto& target = *ports.at(listener->server_obj);
            if (target.handshake || target.peer) return st::OBJECT_NAME_COLLISION;
            auto& endpoint = create(false);
            endpoint.monitor = std::make_unique<ReferenceMonitor>();
            endpoint.limit = io.size = target.limit;
            io.flags = 0;
            io.id = id();
            auto& connect = endpoint.requests[io.id];
            s = connect.signal.pending(fd);
            if (s != st::PENDING) {
                ss.release(c.pid, io.port);
                return s;
            }
            // LSASS connects synchronously, then accepts the reverse channel
            // on its own listener. Do not block the broker for that accept.
            target.peer = io.port;
            target.handshake = id();
            auto reverse = kernel_packet(ss, 10, target.handshake);
            reverse->notify = true;
            target.enqueue(std::move(reverse));
            connect.ready(kernel_packet(ss, 2, io.id));
            return st::PENDING;
        }
        auto it = ports.find(obj->server_obj);
        if (it == ports.end() || it->second->closed) return disconnected;
        auto& listener = *it->second;
        if (fixed != listener.fixed_service || (fixed && !worker_matches(listener.owner, *fixed)))
            return st::ACCESS_DENIED;
        // A namespace alias cannot grant access to another session's host.
        if (auto csr = csr_reservation(listener.owner); csr &&
            (csr->session_id != ss.procs.at(c.pid)->proc->session_id || !csr->ready || csr->draining))
            return st::ACCESS_DENIED;
        if (!io.server_security.empty()) {
            // NtAlpcConnectPortEx applies the caller's descriptor to the
            // listener token. A package grant alone cannot satisfy both passes.
            auto owner = ss.procs.find(listener.owner);
            if (owner == ss.procs.end() || owner->second->exited || !owner->second->logon)
                return st::ACCESS_DENIED;
            const auto& t = *owner->second->logon;
            cm::Subject subject{t.groups, t.privileges, std::ranges::equal(owner->second->identity, kLocalSystemSid), t.authentication_id,
                                static_cast<u8>(t.service_account()), t.service_sid, t.restrictions, {}, t.integrity, t.extra_sids};
            // PORT_CONNECT is an execute right, not a write to the port.
            constexpr cm::Mapping port_mapping{0x20001, 0x20000, 0x20001, 0x1f0001};
            u32 granted;
            // RPCRT4's anonymous exporter ACE can be accompanied by inherited
            // service ACEs. Apply the same attestation as for a single ACE,
            // without bypassing denies or the restricted/package passes.
            std::span<const u8> exporter;
            if ((listener.local_exporter && owner->second->identity == ss.procs.at(c.pid)->identity) ||
                (listener.service_exporter && services.contains(listener.owner)))
                exporter = {reinterpret_cast<const u8*>(anonymous_logon), sizeof(anonymous_logon)};
            s = cm::access_check(io.server_security, 0x20001, granted, subject, port_mapping,
                                 owner->second->identity, exporter);
            if (!ok(s)) return s;
        }
        if (!io.sid.empty()) {
            LOG_TRACE("[alpc] endpoint=%s owner=%llu required=%s", narrow(io.name).c_str(),
                      (unsigned long long)listener.owner, io.sid_text().c_str());
            auto owner = ss.procs.find(listener.owner);
            if (owner == ss.procs.end() || owner->second->exited || owner->second->identity.empty())
                return st::NOT_SUPPORTED;
            // A service binding crosses accounts only on an EPM-attested
            // listener of that specific SCM worker. Ordinary exporters stay local.
            bool local = io.server_descriptor &&
                         ((listener.local_exporter && owner->second->identity == ss.procs.at(c.pid)->identity) ||
                          (listener.service_exporter && services.contains(listener.owner))) &&
                         io.sid.size() == sizeof(anonymous_logon) &&
                         !std::memcmp(io.sid.data(), anonymous_logon, sizeof(anonymous_logon));
            if (fixed && io.server_descriptor) {
                if (fixed->sid.size_bytes() != io.sid.size() ||
                    std::memcmp(fixed->sid.data(), io.sid.data(), io.sid.size())) return st::ACCESS_DENIED;
                local = true;
            }
            if (!local && !endpoint_sid(*owner->second, io.sid)) {
                auto* host = reservation(listener.owner);
                const bool self = c.pid == listener.owner && is_authority(c.pid);
                if (!io.server_descriptor || !host || (!host->ready && !self)) return st::ACCESS_DENIED;
                bool matched = false;
                auto name = upcase(io.name);
                for (size_t i = 0; i < std::size(endpoints); ++i) {
                    const auto& ep = endpoints[i];
                    if (name != ep.name) continue;
                    if (self ? ep.identity != Identity::Authority : !(host->published & (1u << i))) continue;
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
        if (fixed && std::u16string_view(fixed->name) == u"RPCEPTMAPPER") io.flags |= 4;
        if (listener.service_exporter && worker_matches(listener.owner, winhttp_interface) &&
            ss.procs.at(c.pid)->proc->session_id != SessionManager::services) {
            ep.host_proxy = true;
            io.flags |= 2;
        }
        ep.peer = obj->server_obj;
        ep.security_level = io.security_level;
        ep.fixed_service = fixed;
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
        if (ep.closed || ep.owner != c.pid) return disconnected;
        auto peer = ports.find(ep.peer);
        if (ep.listener) {
            peer = std::find_if(ports.begin(), ports.end(), [&](const auto& item) {
                const auto& client = *item.second;
                auto child = ports.find(client.peer);
                return client.requests.contains(io.id) && child != ports.end() &&
                       child->second->parent == io.port && !child->second->closed;
            });
        }
        if ((!ep.listener && !ep.parent) || peer == ports.end() || peer->second->closed)
            return disconnected;
        const auto& sender = *peer->second;
        auto request = sender.requests.find(io.id);
        if (request == sender.requests.end() || request->second.status != st::PENDING) return st::ACCESS_DENIED;
        if (sender.calls) {
            // RPCRT4 identifies a kernel caller before entering the stub.
            // Only identify the actual pending driver message. No process
            // handle or impersonation-level System token is transferable.
            if (io.flags || io.context != 4 || sender.calls->state != KernelState::Endpoint::KernelCalls::bound)
                return st::ACCESS_DENIED;
            io.sid.assign(std::begin(kLocalSystemSid), std::end(kLocalSystemSid));
            io.security_level = 1;
            io.id = SessionManager::services;
            io.context = 0x3e7;
            io.data.clear();
            return st::SUCCESS;
        }
        if (sender.owner != io.context || !ss.procs.contains(sender.owner)) return st::ACCESS_DENIED;
        const auto& source = *ss.procs.at(sender.owner);
        const auto& target = *ss.procs.at(c.pid);
        u32 level = request->second.security_level;
        // A sandboxed child can identify a pending call from its creator.
        // Never confer the creator's impersonation authority or a process
        // handle, even if the connection offered SecurityImpersonation.
        if (!io.flags && target.package_objects[0] && target.proc->parent_pid == sender.owner &&
            source.logon && target.logon && source.authentication_id == target.authentication_id &&
            sender.security_level == 2 && level == 2) level = 1;
        bool local = level == 1 && source.identity == target.identity &&
                     source.proc->session_id == target.proc->session_id;
        // Identification is limited to a live request on the verified
        // service listener. It never conveys a handle or impersonation rights.
        if (!io.flags && level == 1 && (sender.security_level == 1 || sender.security_level == 2) &&
            sender.fixed_service && services.contains(c.pid) &&
            (source.logon || is_authority(sender.owner) || hosts[Identity::System].pid == sender.owner ||
             (services.contains(sender.owner) && services.at(sender.owner).ready &&
              std::ranges::equal(source.identity, kLocalSystemSid)))) local = true;
        // Impersonation requires explicit consent on both stages.
        bool scm = false;
        if (native_scm && is_scm(c)) {
            std::u16string path = u"\\RPC Control\\ntsvcs";
            std::shared_ptr<Object> obj;
            scm = ok(k.ns().resolve(path, true, true, obj)) && obj &&
                  obj->server_obj == (ep.listener ? io.port : ep.parent) && owns_listener(obj->server_obj, c.pid);
        }
        bool service = (services.contains(c.pid) || is_authority(c.pid) || scm) &&
                       sender.security_level == 2 && level == 2;
        if (source.exited || (!local && !service)) return st::ACCESS_DENIED;
        if (io.flags) {
            // Do not let the message header choose a process or grant a
            // general process handle from an unrelated RPC listener.
            LOG_TRACE("[alpc] open sender access=%x", io.access);
            if (!service) return st::ACCESS_DENIED;
            if (scm) {
                auto worker = services.find(sender.owner);
                // LSASS hosts the security service dispatcher, but is reserved
                // independently of SCM and must survive its exit.
                bool authority = is_authority(sender.owner) && source.ready;
                if (source.draining || (!authority && (worker == services.end() || worker->second.owner != c.pid || !worker->second.ready)))
                    return st::ACCESS_DENIED;
                if (io.flags == 2 && io.access == 0x800) { // THREAD_QUERY_LIMITED_INFORMATION
                    auto thread = source.threads.find(request->second.sender_tid);
                    if (thread == source.threads.end() || thread->second->exited) return st::ACCESS_DENIED;
                    io.context = thread->first;
                    return st::SUCCESS;
                }
                if (io.flags != 1 || io.access != 0x1000) return st::ACCESS_DENIED;
            } else if (io.flags != 1 || !is_authority(c.pid) || (io.access & ~0x101478u)) return st::ACCESS_DENIED;
            io.context = sender.owner;
            return st::SUCCESS;
        }
        io.sid = source.identity;
        io.security_level = level;
        io.id = source.proc->session_id;
        io.context = source.authentication_id;
        io.data.clear();
        if (source.logon) {
            io.data.resize(sizeof(LogonToken));
            std::memcpy(io.data.data(), source.logon.get(), sizeof(LogonToken));
        }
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
        if (ep.listener && ep.handshake && ep.handshake == io.id && ep.owner == c.pid) {
            auto peer = ports.find(ep.peer);
            if (peer == ports.end() || peer->second->closed) return disconnected;
            if (!(io.flags & 2) || io.handle || io.view || io.server_view) return st::NOT_SUPPORTED;
            ep.handshake = 0;
            if (!(io.flags & 1)) {
                peer->second->stop(ss);
                return st::SUCCESS;
            }
            u64 parent = io.port;
            auto& incoming = create(false);
            incoming.parent = parent;
            incoming.context = io.context;
            incoming.peer = ep.peer;
            incoming.limit = ep.limit;
            peer->second->peer = io.port;
            return st::SUCCESS;
        }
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
            if (client->calls) {
                client->requests.erase(io.id);
                client->handshake = 0;
                client->calls->state = KernelState::Endpoint::KernelCalls::binding;
                pump_notifications(ss, *client);
            } else if (io.flags & 2) t.finish(st::SUCCESS);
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
    if (ep.monitor) {
        if (ep.owner != c.pid) return st::ACCESS_DENIED;
        if (!ep.peer || io.action != A::Request || io.flags || io.handle || io.view || io.client_view || io.server_view)
            return st::NOT_SUPPORTED;
        constexpr size_t prefix = sizeof(PortMessage) + 8;
        if (io.data.size() < prefix || io.data.size() > 512) return st::INVALID_PARAMETER;
        u32 command;
        std::memcpy(&command, io.data.data() + sizeof(PortMessage), sizeof(command));
        // LsapCallRm includes four trailing alignment bytes, not command data.
        auto args = std::span(io.data).subspan(sizeof(PortMessage) + 4, io.data.size() - prefix);
        io.id = id();
        auto& request = ep.requests[io.id];
        auto s = request.signal.pending(fd);
        if (s != st::PENDING) {
            ep.requests.erase(io.id);
            return s;
        }
        auto response = kernel_packet(ss, 2, io.id, sizeof(NTSTATUS));
        s = ep.monitor->apply(command, args);
        LOG_TRACE("[se] RM command=%u size=%zu status=%08x", command, args.size(), s);
        std::memcpy(response->msg.data.data() + sizeof(PortMessage), &s, sizeof(s));
        request.ready(std::move(response));
        return st::PENDING;
    }
    auto dest = ports.find(ep.peer);
    if (ep.listener && io.action == A::Reply)
        dest = std::find_if(ports.begin(), ports.end(), [&](auto& p) {
            return p.second->requests.count(io.id) && ports.count(p.second->peer) && ports.at(p.second->peer)->parent == io.port;
        });
    if (dest == ports.end() || dest->second->closed) return disconnected;
    auto& peer = *dest->second;
    if (io.action == A::MapDemand) {
        // Native EPM owns the original request, including trigger discovery
        // and its asynchronous wait for the service to publish a tower.
        if (native_scm) return st::NOT_SUPPORTED;
        auto req = lrpc::parse_request(io.data);
        if (!req || (req->opnum != 3 && req->opnum != 8) || !ep.map_context || ep.owner != c.pid ||
            !ep.fixed_service || std::u16string_view(ep.fixed_service->name) != u"RPCEPTMAPPER" ||
            !services.contains(peer.owner) || stopping_services()) return st::ACCESS_DENIED;
        u16 context;
        std::memcpy(&context, io.data.data() + 56, sizeof(context));
        if (context != *ep.map_context) return st::INVALID_PARAMETER;
        // ept_map has unique object/tower pointers, ept_map_auth has
        // inline arguments. Only a nil object can trigger a service.
        auto in = req->input;
        const bool auth = req->opnum == 8;
        const bool wide = in.size() == (auth ? 128u : 136u);
        if (!wide && in.size() != (auth ? 120u : 124u)) return st::INVALID_PARAMETER;
        size_t offset = auth ? (wide ? 28 : 24) : (wide ? 44 : 32);
        lrpc::Interface iface{};
        if (std::memcmp(in.data() + (auth ? 0 : wide ? 8 : 4), &iface, 16) ||
            word(in.data() + offset - 4) != 66 || !local_interface(in.subspan(offset, 66), iface))
            return st::INVALID_PARAMETER;
        BufOut demand;
        u32 slot = UINT32_MAX;
        for (u32 i = 0; i < std::size(service_interfaces); ++i)
            if (service_interfaces[i].interface == iface && iface.version) slot = i + 1;
        demand.w32(slot);
        if (slot == UINT32_MAX) demand.raw(iface.data, sizeof(iface.data));
        int pair[2];
        if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair))
            return st::INSUFFICIENT_RESOURCES;
        bool sent = proto::send_message(service_control, proto::Op::ServiceDemand, demand.b, pair[1]);
        ::close(pair[1]);
        if (!sent) { ::close(pair[0]); return st::UNSUCCESSFUL; }
        fd = pair[0];
        io.data.clear();
        return st::PENDING;
    }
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
    if (io.action == A::LocalProxyCompletion) {
        // A caller-local result can only be queued on that same caller's
        // connection. No credential, handle or sender context is transferred.
        if (!ep.host_proxy || ep.owner != c.pid || io.handle || io.view || io.flags != 1)
            return st::ACCESS_DENIED;
        io.id = id();
        auto s = msg->capture(c, io, 2);
        if (!ok(s)) return s;
        msg->msg.msg_context = io.msg_context;
        msg->notify = true;
        ++ep.sequence;
        ep.enqueue(std::move(msg));
        return st::SUCCESS;
    }
    if (io.action == A::Reply) {
        auto t = peer.requests.find(io.id);
        if (t == peer.requests.end() || t->second.status != st::PENDING) return mismatch;
        if (peer.calls) {
            auto& calls = *peer.calls;
            peer.requests.erase(t);
            if (calls.state == KernelState::Endpoint::KernelCalls::binding) {
                auto bind = lrpc::parse_bind(io.data);
                if (!bind || !lrpc::accepts(*bind, nsi_interface.interface)) return st::INVALID_PARAMETER;
                std::memcpy(&calls.presentation, io.data.data() + 76, 2);
                calls.state = KernelState::Endpoint::KernelCalls::bound;
            } else {
                // An RPC fault is not a successful notification. Do not
                // retry an ambiguous call: the service might have fanned it out.
                u32 result = ~0u;
                if (io.data.size() >= 68 && io.data[40] == 3)
                    std::memcpy(&result, io.data.data() + 64, sizeof(result));
                else if (io.data.size() >= 52 && io.data[40] == 2)
                    std::memcpy(&result, io.data.data() + 48, sizeof(result));
                if (result) LOG_TRACE("[nsi] notification failed: %x", result);
            }
            pump_notifications(ss, peer);
            return st::SUCCESS;
        }
        if (peer.fixed_service && std::u16string_view(peer.fixed_service->name) == u"RPCEPTMAPPER" &&
            ep.owner == c.pid && services.contains(c.pid)) {
            if (auto bind = lrpc::parse_bind(io.data); bind && bind->syntax_mask) {
                u16 context;
                // Bind carries separate NDR32 and NDR64 presentation IDs.
                auto offset = (bind->syntax_mask & 2) ? 78 : 76;
                std::memcpy(&context, io.data.data() + offset, sizeof(context));
                constexpr lrpc::Interface registration{0x0b0a6584, 0x11cf9e0f, 0x8000cfa3, 0x1bcb685f, 0x10001};
                if (bind->interface == peer.fixed_service->interface) peer.map_context = context;
                if (bind->interface == registration) peer.registration_context = context;
            }
            // Pin authorization to the live object, never the port name.
            if (t->second.exporter && io.data.size() >= 88 && io.data[40] == 3 &&
                !std::memcmp(io.data.data() + 84, "\0\0\0", 4)) {
                auto found = ports.find(t->second.exporter);
                if (found != ports.end() && found->second->owner == peer.owner) {
                    found->second->local_exporter = true;
                    if (t->second.service) found->second->service_exporter = true;
                }
            }
        }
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
            t.sender_tid = c.tid;
            if (ep.registration_context && ep.owner == c.pid && ep.fixed_service &&
                std::u16string_view(ep.fixed_service->name) == u"RPCEPTMAPPER") {
                auto req = lrpc::parse_request(msg->msg.data);
                if (req && req->opnum == 2) {
                    u16 context;
                    std::memcpy(&context, msg->msg.data.data() + 56, sizeof(context));
                    if (context == ep.registration_context) {
                        lrpc::Interface iface{};
                        auto path = registered_port(req->input, iface);
                        std::shared_ptr<Object> obj;
                        if (!path.empty() && ok(resolve_name(c.pid, path, true, true, obj)) && obj) {
                            auto it = ports.find(obj->server_obj);
                            if (it != ports.end() && it->second->listener && it->second->owner == c.pid) {
                                t.exporter = obj->server_obj;
                                auto worker = services.find(c.pid);
                                for (auto& svc : service_interfaces)
                                    if (!svc.port && svc.interface == iface && worker != services.end() &&
                                        worker->second.ready && worker->second.name == svc.name &&
                                        ss.procs.at(c.pid)->account == svc.account) t.service = true;
                            }
                        }
                    }
                }
            }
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
