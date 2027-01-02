#include "server_internal.hpp"
#include "csr.hpp"
#include "ipc.hpp"
#include "lrpc.hpp"
#include <set>

namespace nt::server {
namespace {
constexpr u32 anonymous_logon[] = {0x101, 0x05000000, 7};

// Directory ACLs cannot reserve an individual name before its first create.
// These names also convey protocol-specific rights; ordinary service ports
// require no declaration here. Never use a reservation to start a service.
enum class PortRole { Ordinary, Authority, Manager, Cache, Resolver, Activation, Mapper, Session, Station, EventLog, Themes, Profile };
PortRole port_role(std::u16string_view name) {
    if (name == u"\\RPC CONTROL\\NTSVCS") return PortRole::Manager;
    if (name == u"\\RPC CONTROL\\EVENTLOG") return PortRole::EventLog;
    if (name == u"\\RPC CONTROL\\LSASSPIRPC" || name == u"\\RPC CONTROL\\LSAPOLICYLOOKUP" ||
        name == u"\\RPC CONTROL\\LSARPC_ENDPOINT" || name == u"\\RPC CONTROL\\SAMSS LPC") return PortRole::Authority;
    if (name == u"\\BASENAMEDOBJECTS\\FONTCACHEPORT") return PortRole::Cache;
    if (name == u"\\RPC CONTROL\\DNSRESOLVER") return PortRole::Resolver;
    if (name == u"\\RPC CONTROL\\ACTKERNEL") return PortRole::Activation;
    if (name == u"\\RPC CONTROL\\EPMAPPER") return PortRole::Mapper;
    if (name == u"\\RPC CONTROL\\LSMAPI") return PortRole::Session;
    if (name == u"\\SMSSWINSTATIONAPIPORT") return PortRole::Station;
    if (name == u"\\THEMEAPIPORT") return PortRole::Themes;
    if (name == u"\\RPC CONTROL\\IUSERPROFILE2") return PortRole::Profile;
    return PortRole::Ordinary;
}

// Only protocol consumers need to recognize a particular registered interface.
constexpr lrpc::Interface nsi_interface{0x7ea70bcf, 0x4f6a48af, 0x446a6889, 0xfad55407, 1};
constexpr lrpc::Interface proxy_interface{0x3473dd4d, 0x40062e88, 0x5722ba9c, 0x10dd0909, 0x10005};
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
    NTSTATUS capture(Conn& c, Ipc& io, u16 type, bool session_reply = false) {
        if (io.data.size() < 40) return st::INVALID_PARAMETER;
        if (io.handle) {
            auto& table = ss.procs.at(c.pid)->transfers.all();
            auto it = table.find(io.handle);
            if (it == table.end()) return st::INVALID_HANDLE;
            auto& e = it->second;
            auto object = ss.find_object(e.objid);
            if (!object) return st::INVALID_HANDLE;
            if (object->type == ObjType::Token && static_cast<IssuedToken&>(*object).session_owner && !session_reply)
                return st::ACCESS_DENIED;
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
        io.id = msg.id;
        io.data = std::move(msg.data);
        return st::SUCCESS;
    }
};
// A service can duplicate a caller token and use it after replying. Keep
// provenance only: this object is neither transferable nor a primary token.
struct CallerContext final : Object {
    u64 service, client;
    u32 message;
    std::weak_ptr<Process> process;
    CallerContext(u64 owner, u64 pid, u32 id, const std::shared_ptr<Process>& sender)
        : service(owner), client(pid), message(id), process(sender) {}
};

struct Transaction {
    Signal signal;
    NTSTATUS status = st::PENDING;
    bool async = false;
    u32 security_level = ~0u;
    u64 sender_tid = 0;
    u32 origin = 0;
    u64 interactive_logon = 0;
    u64 service_token = 0;
    u64 impersonation = 0;
    bool system_context = false;
    bool impersonating = false;
    u64 message_context = 0;
    u64 exporter = 0;
    lrpc::Interface registration{};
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
    bool nsi_exporter = false, proxy_exporter = false;
    bool host_proxy = false;
    PortRole role = PortRole::Ordinary;
    std::vector<u8> security;
    std::optional<u16> registration_context;
    u32 service_origin = 0, service_groups = 0;
    std::vector<std::weak_ptr<Process>> activation_callers;
    // The kernel client lives only as long as its registered listener.
    u64 kernel_client = 0;
    struct KernelCalls {
        enum { connecting, binding, bound } state = connecting;
        std::deque<std::vector<u8>> pending;
        u16 presentation = 0;
    };
    std::unique_ptr<KernelCalls> calls;
    bool session_manager = false;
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
        std::memcpy(data + 52, &nsi_interface, sizeof(nsi_interface));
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
    if (!hosts_service(conn.pid, u"NSI", 19)) return reply_status(conn, st::ACCESS_DENIED);
    for (auto& [id, port] : ss.ipc_ports) {
        if (port->owner != conn.pid || !port->listener || !port->nsi_exporter || port->closed) continue;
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

static bool enabled_service_sid(const ProcState& ps, std::span<const u8> sid) {
    if (!ps.logon) return false;
    const auto& token = *ps.logon;
    return (token.groups & ~token.restrictions.deny_only &
            cm::service_sid_bit(token.service_sid, token.extra_sids, sid)) != 0;
}

// Compare against the broker's token, never a SID asserted by an exporter.
static bool endpoint_sid(const ProcState& ps, std::span<const u8> sid) {
    if (std::ranges::equal(ps.identity, sid)) return true;
    if (!ps.logon) return false;
    const auto& token = *ps.logon;
    if (token.restrictions.package.active() && std::ranges::equal(token.restrictions.package.sid(), sid)) return true;
    return enabled_service_sid(ps, sid);
}

static cm::Subject port_subject(const ProcState& ps) {
    const auto& t = *ps.logon;
    return {t.groups, t.privileges, std::ranges::equal(ps.identity, kLocalSystemSid), t.authentication_id,
            static_cast<u8>(t.service_account()), t.service_sid, t.restrictions, ps.default_dacl,
            t.integrity, t.extra_sids};
}

// Follow only pending impersonation-capable transactions. A message ID
// alone does not identify the recipient, and a completed call grants nothing.
static const KernelState::Endpoint* pending_sender(const KernelState& state, u64 recipient,
                                                   u32 message, PortRole role, u32 binding_level = 2) {
    for (const auto& [id, client] : state.ipc_ports) {
        if (client->closed || client->role != role || client->security_level != binding_level) continue;
        auto call = client->requests.find(message);
        if (call == client->requests.end() || call->second.status != st::PENDING ||
            call->second.security_level != 2) continue;
        auto receiver = state.ipc_ports.find(client->peer);
        if (receiver != state.ipc_ports.end() && !receiver->second->closed && receiver->second->owner == recipient)
            return client.get();
    }
    return nullptr;
}

// A direct ALPC service may open the sending thread and then its process
// while the synchronous caller is blocked. Never infer authority from a PID
// or the service account alone, or from an already answered request.
bool Server::theme_request(u64 service, u64 sender, u64 tid, bool* impersonating) const {
    if (!hosts_service(service, u"THEMES", 18)) return false;
    for (const auto& [id, port] : ss.ipc_ports) {
        if (port->owner != sender || port->role != PortRole::Themes || port->closed) continue;
        for (const auto& [message, call] : port->requests) {
            if (call.async || !call.sender_tid || (tid && call.sender_tid != tid)) continue;
            if (pending_sender(ss, service, message, PortRole::Themes) != port.get()) continue;
            if (impersonating) *impersonating = call.impersonating;
            return true;
        }
    }
    return false;
}

NTSTATUS Server::duplicate_session_token(u64 pid, u32 request, u64 handle, u64& id, u64& luid) {
    const auto& console = ss.sessions.entries.at(ss.sessions.active_console_id);
    if (!desktop_logon || console.notifier != pid || !hosts_service(pid, u"LSM", 18) || stopping_services())
        return st::ACCESS_DENIED;
    std::shared_ptr<IssuedToken> source;
    if (request) {
        auto sender = pending_sender(ss, pid, request, PortRole::Ordinary);
        if (!sender || !is_logon(sender->owner) ||
            sender->requests.at(request).interactive_logon != desktop_logon->authentication_id)
            return st::ACCESS_DENIED;
        source = login_token.lock();
        if (!source || !ss.holds_ref(sender->owner, source->server_obj)) return st::INVALID_HANDLE;
    } else {
        auto& table = ss.procs.at(pid)->transfers.all();
        auto it = table.find(handle);
        if (it == table.end() || !ss.holds_ref(pid, it->second.objid)) return st::INVALID_HANDLE;
        auto obj = ss.find_object(it->second.objid);
        if (!obj || obj->type != ObjType::Token || !(it->second.access & 2)) return st::ACCESS_DENIED;
        source = std::static_pointer_cast<IssuedToken>(obj);
        if (source->session_owner != pid || console.state != 6) return st::ACCESS_DENIED;
    }
    if (source->data.kind != 1 || source->data.authentication_id != desktop_logon->authentication_id ||
        std::memcmp(source->data.sid, desktop_logon->sid, sizeof(source->data.sid))) return st::ACCESS_DENIED;
    if (next_luid == UINT64_MAX) return st::INSUFFICIENT_RESOURCES;
    auto copy = std::make_shared<IssuedToken>(source->data);
    copy->session_owner = pid;
    copy->data.session = console.id;
    copy->data.token_id = luid = next_luid++;
    copy->security = source->security;
    copy->default_dacl = source->default_dacl;
    id = ss.add_object(copy);
    ss.acquire(pid, id);
    return st::SUCCESS;
}

const ProcState* Server::resolver_client(u64 resolver, u32 message) const {
    if (!hosts_service(resolver, u"RPCSS", 20)) return nullptr;
    auto sender = pending_sender(ss, resolver, message, PortRole::Mapper);
    if (!sender) return nullptr;
    auto caller = ss.procs.find(sender->owner);
    if (caller == ss.procs.end() || caller->second->exited || !caller->second->logon) return nullptr;
    return caller->second.get();
}

// A RunAs server has a real account token but no SCM service SID. Only
// the directly launched process qualifies, never descendants or peers
// that happen to share the same built-in account.
static const ProcState* com_exporter(const Server& server, u64 pid) {
    auto worker = server.service_worker(pid);
    if (!worker) {
        auto it = server.ss.procs.find(pid);
        if (it == server.ss.procs.end()) return nullptr;
        const auto& p = *it->second;
        if (p.exited || !p.service_owner || p.service_owner != p.proc->parent_pid || !p.logon ||
            !server.hosts_service(p.service_owner, u"DCOMLAUNCH", 18)) return nullptr;
        if (!p.logon->service_account()) {
            if (!server.desktop_logon || p.proc->session_id != server.ss.sessions.active_console_id ||
                p.authentication_id != server.desktop_logon->authentication_id || p.logon->restrictions.filtered ||
                !std::ranges::equal(p.identity, server.desktop_logon->sid)) return nullptr;
        } else if (p.proc->session_id != SessionManager::services) return nullptr;
        return &p;
    }
    const auto& token = *worker->logon;
    if (!(token.system_account() || token.service_account())) return nullptr;
    return (token.groups & ~token.restrictions.deny_only & cm::service_groups) ? worker : nullptr;
}

const ProcState* Server::registration_client(u64 receiver, u32 message, u32* cached_groups) const {
    if (!message) return nullptr;
    if (hosts_service(receiver, u"DCOMLAUNCH", 18)) {
        auto sender = pending_sender(ss, receiver, message, PortRole::Activation);
        if (!sender) return nullptr;
        message = sender->requests.at(message).origin;
        receiver = sender->owner;
    }
    if (!hosts_service(receiver, u"RPCSS", 20)) return nullptr;
    auto sender = pending_sender(ss, receiver, message, PortRole::Mapper);
    if (!sender || sender->requests.at(message).service_token) return nullptr;
    auto worker = com_exporter(*this, sender->owner);
    if (!worker) return nullptr;
    if (cached_groups) *cached_groups = sender->service_groups;
    return worker;
}

// Only RpcSs and the corresponding nested DcomLaunch call can consume the
// service impersonation. A cached message ID or a shared account is not proof.
const IssuedToken* Server::activation_logon(u64 receiver, u32 message) const {
    if (hosts_service(receiver, u"DCOMLAUNCH", 18)) {
        auto sender = pending_sender(ss, receiver, message, PortRole::Activation);
        if (!sender) return nullptr;
        message = sender->requests.at(message).origin;
        receiver = sender->owner;
    }
    if (!hosts_service(receiver, u"RPCSS", 20)) return nullptr;
    auto sender = pending_sender(ss, receiver, message, PortRole::Mapper);
    if (!sender) return nullptr;
    auto id = sender->requests.at(message).service_token;
    if (!id) return nullptr;
    auto obj = ss.find_object(id);
    if (!obj || obj->type != ObjType::Token) return nullptr;
    const auto& issued = static_cast<const IssuedToken&>(*obj);
    return service_logon(sender->owner, issued.data.authentication_id) == &issued ? &issued : nullptr;
}

static const ProcState* activation_origin(const Server& srv, u64 launcher, u32 message) {
    if (!srv.hosts_service(launcher, u"DCOMLAUNCH", 18)) return nullptr;
    auto sender = pending_sender(srv.ss, launcher, message, PortRole::Activation);
    if (!sender) return nullptr;
    auto user = srv.resolver_client(sender->owner, sender->requests.at(message).origin);
    return user && user->proc->session_id == srv.ss.sessions.active_console_id ? user : nullptr;
}

const ProcState* Server::activation_client(u64 launcher, u32 message) const {
    auto user = activation_origin(*this, launcher, message);
    if (!user || user->logon->restrictions.package.active() || user->package_objects[0]) return nullptr;
    return user;
}

// Resolve a dynamic, impersonation-level call on an identification binding.
// Recheck the exported listener, service generation and held caller context
// at the point of use, not just when RPCRT4 first identified the sender.
const ProcState* Server::delegated_client(u64 receiver, u32 message, u64 service) const {
    if (!message || !desktop_logon || stopping_services()) return nullptr;
    auto target = com_exporter(*this, receiver);
    if (!target || target->draining || !target->service_owner || !target->logon->service_account()) return nullptr;
    auto sender = pending_sender(ss, receiver, message, PortRole::Ordinary, 1);
    if (!sender || (service && sender->owner != service)) return nullptr;
    auto source = service_worker(sender->owner);
    if (!source || source->draining || !source->logon->system_account()) return nullptr;
    // A callback can itself require another out-of-process object lookup.
    // Walk only older, still-pending edges between these exact endpoints;
    // a closed port, cycle or transaction counter wrap fails closed.
    for (;;) {
        auto listener = ss.ipc_ports.find(ss.ipc_ports.at(sender->peer)->parent);
        if (listener == ss.ipc_ports.end() || listener->second->closed || !listener->second->listener ||
            listener->second->owner != receiver || std::ranges::none_of(listener->second->activation_callers,
                [&](const auto& caller) { return caller.lock() == source->proc; })) return nullptr;
        const auto& call = sender->requests.at(message);
        if (call.impersonation) break;
        if (!call.origin || call.origin >= message) return nullptr;
        auto reverse = pending_sender(ss, sender->owner, call.origin, PortRole::Ordinary);
        if (!reverse || reverse->owner != receiver) return nullptr;
        message = reverse->requests.at(call.origin).origin;
        if (!message || message >= call.origin) return nullptr;
        auto outer = pending_sender(ss, receiver, message, PortRole::Ordinary, 1);
        if (!outer || outer->owner != sender->owner) return nullptr;
        sender = outer;
    }
    const auto& call = sender->requests.at(message);
    if (!ss.holds_ref(sender->owner, call.impersonation)) return nullptr;
    auto ctx = std::dynamic_pointer_cast<CallerContext>(ss.find_object(call.impersonation));
    if (!ctx || ctx->service != sender->owner || ctx->message != call.origin) return nullptr;
    auto it = ss.procs.find(ctx->client);
    if (it == ss.procs.end()) return nullptr;
    const auto& client = *it->second;
    if (client.exited || client.draining || client.proc != ctx->process.lock() || !client.logon ||
        client.authentication_id != desktop_logon->authentication_id || client.logon->restrictions.filtered ||
        client.logon->restrictions.package.active() || client.proc->session_id != ss.sessions.active_console_id)
        return nullptr;
    return &client;
}

// Registry and file probes under impersonation retain the desktop caller's
// restrictions, not those of the worker doing the lookup. Check the live
// transaction and every access-relevant field before evaluating the ACL.
bool Server::filtered_caller(const Conn& conn, const cm::Subject& subject) const {
    if (!conn.mapper_request || !subject.restrictions.filtered ||
        subject.system || subject.service_account) return false;
    auto caller = resolver_client(conn.pid, conn.mapper_request);
    if (!caller) caller = activation_origin(*this, conn.pid, conn.mapper_request);
    if (!caller || caller->proc->session_id != ss.sessions.active_console_id || caller->account) return false;
    const auto& token = *caller->logon;
    return subject.groups == token.groups && subject.privileges == token.privileges &&
           subject.service_sid == token.service_sid && subject.extra_sids == token.extra_sids &&
           subject.integrity == token.integrity && subject.restrictions == token.restrictions;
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
                    auto endpoint = upcase(path);
                    if (endpoint != u"\\RPC CONTROL\\EPMAPPER" && endpoint != u"\\RPC CONTROL\\LSAPOLICYLOOKUP") {
                        auto ep = obj ? ports.find(obj->server_obj) : ports.end();
                        auto& sender = *ss.procs.at(c.pid);
                        if (ep == ports.end() || sender.package_objects[1] != dir->server_obj)
                            return st::ACCESS_DENIED;
                        const auto& listener = *ep->second;
                        // A service class factory is selected by RpcSs, not
                        // registered as an ordinary EPM exporter by its parent.
                        bool parent = listener.local_exporter && listener.owner == sender.proc->parent_pid;
                        if (!parent && std::ranges::none_of(listener.activation_callers,
                            [&](const auto& caller) { return caller.lock() == sender.proc; }))
                            return st::ACCESS_DENIED;
                    }
                    io.name = std::move(path);
                }
            }
        }
        auto name = upcase(io.name);
        const auto role = port_role(name);
        auto authorized_owner = [&](u64 pid) {
            switch (role) {
                case PortRole::Ordinary: return true;
                case PortRole::Authority: return is_authority(pid);
                case PortRole::Manager: {
                    auto scm = hosts.find(Identity::System);
                    return scm != hosts.end() && scm->second.pid == pid && !scm->second.draining;
                }
                case PortRole::Cache: return hosts_service(pid, u"FONTCACHE", 19);
                case PortRole::EventLog: return hosts_service(pid, u"EVENTLOG", 19);
                case PortRole::Themes: return hosts_service(pid, u"THEMES", 18);
                case PortRole::Profile: return hosts_service(pid, u"PROFSVC", 18);
                case PortRole::Resolver: return hosts_service(pid, u"DNSCACHE", 20);
                case PortRole::Activation: return hosts_service(pid, u"DCOMLAUNCH", 18);
                case PortRole::Mapper: return hosts_service(pid, u"RPCEPTMAPPER", 20);
                case PortRole::Station:
                case PortRole::Session: return hosts_service(pid, u"LSM", 18);
            }
            return false;
        };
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
        if (io.action == A::Create) {
            if ((role == PortRole::Manager && !is_scm(c)) || !authorized_owner(c.pid)) return st::ACCESS_DENIED;
            if (obj) return st::OBJECT_NAME_COLLISION;
            std::vector<u8> security;
            if (!io.name.empty() && !csr_endpoint(name)) {
                const auto& caller = *ss.procs.at(c.pid);
                if (!caller.logon) return st::ACCESS_DENIED;
                auto parent = io.name.substr(0, std::max<size_t>(1, io.name.rfind(u'\\')));
                std::shared_ptr<Object> dir;
                s = k.ns().resolve(parent, true, true, dir);
                if (!ok(s)) return s;
                if (!dir || dir->type != ObjType::Directory) return st::OBJECT_PATH_NOT_FOUND;
                s = cm::create_port_security(static_cast<ObjectDirectory&>(*dir).security,
                                             io.server_security, security, port_subject(caller));
                if (!ok(s)) {
                    LOG_TRACE("[alpc] create denied %s status=%x", narrow(name).c_str(), s);
                    return s;
                }
            }
            io.server_security.clear();
            auto& listener = create(true);
            listener.security = std::move(security);
            listener.role = role;
            listener.limit = io.size;
            if (role != PortRole::Ordinary)
                LOG_TRACE("[alpc] listener=%s owner=%llu role=%u", narrow(name).c_str(),
                          (unsigned long long)c.pid, unsigned(role));
            return st::SUCCESS;
        }
        if (!obj) return st::OBJECT_NAME_NOT_FOUND;
        if (name == u"\\SMAPIPORT") {
            if (!hosts_service(c.pid, u"LSM", 18)) return st::ACCESS_DENIED;
            if (io.handle || io.view || io.client_view || io.async_connect || !io.sid.empty() ||
                io.data.size() != 0x11c) return st::NOT_SUPPORTED;
            // SMSS owns the initial sessions. Its management port is separate
            // from the WinStation listener opened by the session service.
            auto& ep = create(false);
            ep.session_manager = true;
            ep.limit = io.size = 0x150;
            ep.peer = obj->server_obj;
            io.flags = 0;
            io.id = id();
            auto& connect = ep.requests[io.id];
            s = connect.signal.pending(fd);
            if (s != st::PENDING) ss.release(c.pid, io.port);
            else connect.ready(kernel_packet(ss, 2, io.id));
            return s;
        }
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
        if (role == PortRole::Station) {
            auto csr = csr_reservation(c.pid);
            if (!csr || !csr->ready || csr->draining || !c.host_socket) return st::ACCESS_DENIED;
        }
        if (!listener.security.empty()) {
            const auto& caller = *ss.procs.at(c.pid);
            if (!caller.logon) return st::ACCESS_DENIED;
            u32 granted;
            s = cm::access_check(listener.security, 1, granted, port_subject(caller), cm::port_mapping, caller.identity);
            if (!ok(s)) {
                LOG_TRACE("[alpc] connect denied %s status=%x groups=%x deny=%x", narrow(name).c_str(), s,
                          caller.logon->groups, caller.logon->restrictions.deny_only);
                return s;
            }
        }
        if (role != listener.role || !listener.listener || !authorized_owner(listener.owner)) return st::ACCESS_DENIED;
        if (services.contains(listener.owner) && role != PortRole::Ordinary &&
            (stopping_services() || !hosts.at(Identity::System).ready)) return st::ACCESS_DENIED;
        // A namespace alias cannot grant access to another session's host.
        if (auto csr = csr_reservation(listener.owner); csr &&
            (csr->session_id != ss.procs.at(c.pid)->proc->session_id || !csr->ready || csr->draining))
            return st::ACCESS_DENIED;
        auto attested_exporter = [&] {
            if (!listener.local_exporter) return false;
            if (ss.procs.at(listener.owner)->identity == ss.procs.at(c.pid)->identity) return true;
            auto worker = service_worker(listener.owner);
            if (!worker || stopping_services()) return false;
            const auto& t = *worker->logon;
            return (t.groups & ~t.restrictions.deny_only & cm::service_groups) != 0;
        };
        if (!io.server_security.empty()) {
            // NtAlpcConnectPortEx applies the caller's descriptor to the
            // listener token. A package grant alone cannot satisfy both passes.
            auto owner = ss.procs.find(listener.owner);
            if (owner == ss.procs.end() || owner->second->exited || !owner->second->logon)
                return st::ACCESS_DENIED;
            u32 granted;
            // RPCRT4's anonymous exporter ACE can be accompanied by inherited
            // service ACEs. Apply the same attestation as for a single ACE,
            // without bypassing denies or the restricted/package passes.
            std::span<const u8> exporter;
            if (attested_exporter())
                exporter = {reinterpret_cast<const u8*>(anonymous_logon), sizeof(anonymous_logon)};
            s = cm::access_check(io.server_security, 0x20001, granted, port_subject(*owner->second), cm::port_mapping,
                                 owner->second->identity, exporter);
            if (!ok(s)) return s;
        }
        if (!io.sid.empty()) {
            LOG_TRACE("[alpc] endpoint=%s owner=%llu required=%s", narrow(io.name).c_str(),
                      (unsigned long long)listener.owner, io.sid_text().c_str());
            auto owner = ss.procs.find(listener.owner);
            if (owner == ss.procs.end() || owner->second->exited || owner->second->identity.empty())
                return st::NOT_SUPPORTED;
            if (!endpoint_sid(*owner->second, io.sid)) {
                // The anonymous exporter ACE is not a process SID. Accept it
                // only for a live attested listener, never for RequiredServerSid.
                if (!io.server_descriptor || io.sid.size() != sizeof(anonymous_logon) ||
                    std::memcmp(io.sid.data(), anonymous_logon, sizeof(anonymous_logon))) return st::ACCESS_DENIED;
                bool authority = role == PortRole::Authority &&
                                 (c.pid == listener.owner || hosts.at(Identity::Authority).ready);
                if (!authority && role != PortRole::Activation && role != PortRole::Mapper && !attested_exporter())
                    return st::ACCESS_DENIED;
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
        if (listener.proxy_exporter && proxy_worker(listener.owner) &&
            ss.procs.at(c.pid)->proc->session_id != SessionManager::services) {
            ep.host_proxy = true;
            io.flags |= 2;
        }
        ep.peer = obj->server_obj;
        ep.security_level = io.security_level;
        ep.role = role;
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
        if (!io.flags) c.mapper_request = 0;
        auto listener = ports.find(ep.listener ? io.port : ep.parent);
        const bool service_port = !io.flags && sender.role == PortRole::Ordinary && sender.security_level == 1 &&
            listener != ports.end() && listener->second->listener && !listener->second->closed &&
            listener->second->owner == c.pid && com_exporter(*this, c.pid);
        const bool introduced = service_port && std::ranges::any_of(listener->second->activation_callers,
            [&](const auto& caller) { return caller.lock() == source.proc; });
        auto identify = [&](const LogonToken& token, u32 session, u32 qos) {
            const auto size = token.service_account() || token.system_account() ? sizeof(kLocalSystemSid) : sizeof(token.sid);
            io.sid.assign(token.sid, token.sid + size);
            io.security_level = qos;
            io.id = session;
            io.context = token.authentication_id;
            io.data.resize(sizeof(token));
            std::memcpy(io.data.data(), &token, sizeof(token));
            return st::SUCCESS;
        };
        if (!io.flags && !source.exited && ((request->second.service_token && (level == 1 || level == 2)) ||
            (sender.role == PortRole::Activation && request->second.origin && level == 2))) {
            const IssuedToken* issued = nullptr;
            // A broker can obtain a fresh logon for a reused exporter.
            // Revalidate the exact grant captured for this message, not
            // the token ID of the earlier launch. Never lend a service SID.
            if (introduced && target.service_owner && target.logon->service_account()) {
                auto grant = service_logon(sender.owner, target.authentication_id);
                const auto& primary = *target.logon;
                if (grant && grant->server_obj == request->second.service_token &&
                    grant->data.service_account() == primary.service_account() &&
                    grant->data.session == primary.session && grant->data.integrity == primary.integrity &&
                    grant->data.groups == primary.groups && grant->data.available_groups == primary.available_groups &&
                    grant->data.privileges == primary.privileges &&
                    grant->data.available_privileges == primary.available_privileges &&
                    grant->data.mandatory_policy == primary.mandatory_policy &&
                    grant->data.restrictions == primary.restrictions && grant->data.service_sid == primary.service_sid &&
                    grant->data.extra_sids == primary.extra_sids) issued = grant;
            } else issued = activation_logon(c.pid, io.id);
            if (issued) {
                if (sender.role != PortRole::Ordinary) c.mapper_request = io.id;
                return identify(issued->data, issued->data.session, level);
            }
            if (request->second.service_token) return st::ACCESS_DENIED;
        }
        bool local = level == 1 && source.identity == target.identity &&
                     source.proc->session_id == target.proc->session_id;
        // LSM resolves the account through LSASS while servicing OnLogon.
        // Only the still-pending login call can authorize the nested lookup.
        u64 login = request->second.interactive_logon;
        if (login && sender.role == PortRole::Profile) {
            if (!hosts_service(c.pid, u"PROFSVC", 18)) return st::ACCESS_DENIED;
        } else if (login && (!is_logon(sender.owner) || !hosts_service(c.pid, u"LSM", 18) ||
                            source.proc->session_id != ss.sessions.active_console_id)) return st::ACCESS_DENIED;
        if (request->second.origin && sender.role == PortRole::Authority && is_authority(c.pid) &&
            hosts_service(sender.owner, u"LSM", 18)) {
            auto origin = pending_sender(ss, sender.owner, request->second.origin, PortRole::Ordinary);
            if (origin && is_logon(origin->owner))
                login = origin->requests.at(request->second.origin).interactive_logon;
        }
        if (login) {
            if (io.flags || level != 2 || sender.security_level != 2 || source.exited ||
                !desktop_logon || desktop_logon->authentication_id != login) return st::ACCESS_DENIED;
            io.sid.assign(std::begin(desktop_logon->sid), std::end(desktop_logon->sid));
            // Only LSM may turn the pending login into a WTS primary.
            io.flags = sender.role != PortRole::Profile && request->second.interactive_logon != 0;
            io.security_level = level;
            io.id = ss.sessions.active_console_id;
            io.context = desktop_logon->authentication_id;
            io.data.resize(sizeof(LogonToken));
            std::memcpy(io.data.data(), desktop_logon.get(), sizeof(LogonToken));
            return st::SUCCESS;
        }
        // Only RpcSs may introduce a caller to a service listener. A service
        // logon must match the exact primary used to launch this exporter.
        // Subsequent calls on the exported interface can identify that same
        // process, never impersonate it or acquire a process handle.
        if (introduced && level == 1) local = true;
        if (introduced && level == 2 && target.service_owner && target.logon->service_account() &&
            service_worker(sender.owner) && !source.draining && source.logon->system_account()) {
            // An introduction cannot lend SYSTEM to the worker. Impersonation
            // requires a retained client token and this new pending call.
            const auto& call = request->second;
            if (call.impersonation || call.origin) {
                auto client = delegated_client(c.pid, io.id);
                if (!client) return st::ACCESS_DENIED;
                return identify(*client->logon, client->proc->session_id, level);
            }
            if (call.impersonating && !call.system_context) return st::ACCESS_DENIED;
            level = 1;
            local = true;
        }
        if (request->second.origin && !io.flags && level == 2 && !source.exited &&
            (sender.role == PortRole::Activation || (sender.security_level == 1 && target.logon &&
             !target.package_objects[0] && (service_port || target.proc->session_id != SessionManager::services)))) {
            bool launch = sender.role == PortRole::Activation;
            auto user = launch ? activation_origin(*this, c.pid, io.id) : resolver_client(sender.owner, request->second.origin);
            auto delegated = service_port ? activation_logon(sender.owner, request->second.origin) : nullptr;
            if (launch && !user) user = registration_client(c.pid, io.id);
            if (!user) return st::ACCESS_DENIED;
            if (service_port) {
                if (user->proc->session_id != ss.sessions.active_console_id &&
                    (!delegated || target.logon->token_id != delegated->data.token_id ||
                     target.authentication_id != delegated->data.authentication_id)) return st::ACCESS_DENIED;
                auto& callers = listener->second->activation_callers;
                std::erase_if(callers, [](const auto& caller) { return caller.expired(); });
                if (std::ranges::none_of(callers, [&](const auto& caller) { return caller.lock() == user->proc; }))
                    callers.push_back(user->proc);
            } else if (!launch && (user->authentication_id != target.authentication_id ||
                user->proc->session_id != target.proc->session_id || user->identity != target.identity))
                return st::ACCESS_DENIED;
            if (launch) c.mapper_request = io.id;
            return delegated ? identify(delegated->data, delegated->data.session, 1)
                             : identify(*user->logon, user->proc->session_id, launch ? 2 : 1);
        }
        // Identification is limited to a live request on the verified
        // service listener. It never conveys a handle or impersonation rights.
        if (!io.flags && level == 1 && (sender.security_level == 1 || sender.security_level == 2) &&
            sender.role != PortRole::Ordinary && service_worker(c.pid) &&
            (source.logon || is_authority(sender.owner) || hosts[Identity::System].pid == sender.owner ||
             (services.contains(sender.owner) && services.at(sender.owner).ready &&
              std::ranges::equal(source.identity, kLocalSystemSid)))) local = true;
        // Impersonation requires explicit consent on both stages.
        bool scm = false;
        if (is_scm(c)) {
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
            } else if (sender.role == PortRole::Cache && service_worker(c.pid)) {
                // The attested cache listener duplicates its shared sections into
                // the requesting process. No query or VM access is needed.
                if (io.flags != 1 || io.access != 0x40 || !source.logon || source.package_objects[0] ||
                    source.proc->session_id == SessionManager::services) return st::ACCESS_DENIED;
            } else if (io.flags != 1 || !is_authority(c.pid) || (io.access & ~0x101478u)) return st::ACCESS_DENIED;
            io.context = sender.owner;
            return st::SUCCESS;
        }
        c.mapper_request = sender.role == PortRole::Mapper && level == 2 ? io.id : 0;
        if (c.mapper_request && !sender.service_origin && com_exporter(*this, sender.owner)) {
            // RpcSs can retain this token while svchost enables another
            // service SID in its primary. Record the exact initial group mask.
            peer->second->service_origin = io.id;
            peer->second->service_groups = source.logon->groups;
        }
        // A delegated exporter may call back into its broker or contact
        // the live SCM. The manager checks its own ACLs against the client,
        // not the exporter's primary. This never grants a sender handle.
        if (service && request->second.origin && source.service_owner &&
            ((scm && sender.role == PortRole::Manager) ||
             (sender.role == PortRole::Ordinary && service_worker(c.pid) && target.logon->system_account()))) {
            auto client = delegated_client(sender.owner, request->second.origin, scm ? 0 : c.pid);
            if (!client) return st::ACCESS_DENIED;
            return identify(*client->logon, client->proc->session_id, level);
        }
        if (service && sender.role == PortRole::Ordinary && !request->second.impersonating &&
            source.logon && !source.account && desktop_logon && source.authentication_id == desktop_logon->authentication_id &&
            source.proc->session_id == ss.sessions.active_console_id && !source.logon->restrictions.filtered &&
            !source.logon->restrictions.package.active() && service_worker(c.pid) && target.logon->system_account()) {
            io.impersonation = ss.add_object(std::make_shared<CallerContext>(c.pid, sender.owner, io.id, source.proc));
            ss.acquire(c.pid, io.impersonation);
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
        // A completed call is no longer cancellable. Its queued reply still
        // belongs to the receiver, even if the sender races its delivery.
        if (t == ep.requests.end() || t->second.status != st::PENDING) return 0xc0000702; // STATUS_INVALID_MESSAGE
        t->second.finish(st::CANCELLED);
        if (t->second.async || io.flags) ep.requests.erase(t);
        if (ports.count(ep.peer)) std::erase_if(ports.at(ep.peer)->queue, [&](auto& m) { return m->msg.id == io.id; });
        return st::SUCCESS;
    }
    if (ep.session_manager) {
        if (ep.owner != c.pid || !hosts_service(c.pid, u"LSM", 18)) return st::ACCESS_DENIED;
        if (io.action != A::Request || io.flags || io.handle || io.view || io.client_view || io.server_view)
            return st::NOT_SUPPORTED;
        struct StartCsr {
            u32 api, status, session, command_size;
            char16_t command[128];
            u64 subsystem, initial, reserved;
        } start;
        static_assert(sizeof(start) == 0x128);
        if (io.data.size() != sizeof(PortMessage) + sizeof(start)) return st::INVALID_PARAMETER;
        std::memcpy(&start, io.data.data() + sizeof(PortMessage), sizeof(start));
        LOG_TRACE("[sm] api=%u session=%u command=%u", start.api, start.session, start.command_size);
        if (start.api != 5) return st::NOT_SUPPORTED;
        if (start.command_size % 2 || start.command_size > sizeof(start.command)) return st::INVALID_PARAMETER;
        // The initial sessions already have a subsystem and a supervised
        // initial process. Never execute a command supplied over the port.
        auto csr = csr_hosts.find(start.session);
        auto role = start.session == SessionManager::services ? Identity::System : Identity::Logon;
        auto initial = hosts.find(role);
        if (csr == csr_hosts.end() || !csr->second.ready || csr->second.draining ||
            initial == hosts.end() || !initial->second.ready || initial->second.draining ||
            !ss.procs.contains(initial->second.pid) || ss.procs.at(initial->second.pid)->proc->session_id != start.session)
            return st::NOT_SUPPORTED;
        io.id = id();
        auto& request = ep.requests[io.id];
        auto status = request.signal.pending(fd);
        if (status != st::PENDING) {
            ep.requests.erase(io.id);
            return status;
        }
        auto response = kernel_packet(ss, 2, io.id, sizeof(start));
        start.status = st::SUCCESS;
        // SmStartCsr returns process IDs; LSM opens its own wait handles.
        start.subsystem = csr->second.pid;
        start.initial = initial->second.pid;
        std::memcpy(response->msg.data.data() + sizeof(PortMessage), &start, sizeof(start));
        request.ready(std::move(response));
        return st::PENDING;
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
                if (!bind || !lrpc::accepts(*bind, nsi_interface)) return st::INVALID_PARAMETER;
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
        if (peer.role == PortRole::Mapper && ep.owner == c.pid && service_worker(c.pid)) {
            if (auto bind = lrpc::parse_bind(io.data); bind && bind->syntax_mask) {
                u16 context;
                // Bind carries separate NDR32 and NDR64 presentation IDs.
                auto offset = (bind->syntax_mask & 2) ? 78 : 76;
                std::memcpy(&context, io.data.data() + offset, sizeof(context));
                constexpr lrpc::Interface registration{0x0b0a6584, 0x11cf9e0f, 0x8000cfa3, 0x1bcb685f, 0x10001};
                if (bind->interface == registration) peer.registration_context = context;
            }
            // Pin authorization to the live object, never the port name.
            if (t->second.exporter && io.data.size() >= 88 && io.data[40] == 3 &&
                !std::memcmp(io.data.data() + 84, "\0\0\0", 4)) {
                auto found = ports.find(t->second.exporter);
                if (found != ports.end() && found->second->owner == peer.owner) {
                    found->second->local_exporter = true;
                    found->second->nsi_exporter |= t->second.registration == nsi_interface;
                    found->second->proxy_exporter |= t->second.registration == proxy_interface;
                }
            }
        }
        if (io.handle && peer.role == PortRole::Session) {
            const auto* caller = service_worker(peer.owner);
            const auto& console = ss.sessions.entries.at(ss.sessions.active_console_id);
            if (!caller || caller->account != 18 || !(caller->logon->privileges & (1u << 7)) ||
                !caller->logon->system_account() || caller->logon->restrictions.filtered ||
                console.notifier != c.pid || console.state != 6 || !hosts_service(c.pid, u"LSM", 18) ||
                !desktop_logon || stopping_services()) return st::ACCESS_DENIED;
            auto& handles = ss.procs.at(c.pid)->transfers.all();
            auto it = handles.find(io.handle);
            if (it == handles.end()) return st::INVALID_HANDLE;
            auto obj = ss.find_object(it->second.objid);
            if (!obj || obj->type != ObjType::Token) return st::OBJECT_TYPE_MISMATCH;
            const auto& token = static_cast<const IssuedToken&>(*obj);
            if (token.session_owner != c.pid || token.data.session != console.id ||
                token.data.authentication_id != desktop_logon->authentication_id) return st::ACCESS_DENIED;
        }
        // RpcSs queries the registered server identity in a separate
        // actkernel call, not a continuation of the activation request.
        bool resolver_reply = io.handle && io.access == 8 && peer.role == PortRole::Activation &&
            hosts_service(peer.owner, u"RPCSS", 20) && hosts_service(c.pid, u"DCOMLAUNCH", 18) &&
            !stopping_services();
        auto s = msg->capture(c, io, 2, peer.role == PortRole::Session || resolver_reply);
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
        auto s = msg->capture(c, io, io.action == A::Send ? 3 : 1);
        if (!ok(s)) return s;
        if (io.action == A::Request) {
            auto& t = ep.requests[io.id];
            if (ep.owner == c.pid && ep.role == PortRole::Ordinary) {
                t.impersonation = io.impersonation;
                t.system_context = io.context == ((1ull << 63) | 0x3e7);
            }
            if (ep.owner == c.pid && (ep.role == PortRole::Mapper ||
                (ep.role == PortRole::Ordinary && ss.procs.contains(peer.owner) && ss.procs.at(peer.owner)->service_owner)) &&
                (io.context == ((1ull << 63) | 0x3e4) || io.context == ((1ull << 63) | 0x3e5))) {
                if (auto token = service_logon(c.pid, io.context & ~(1ull << 63)))
                    t.service_token = token->server_obj;
                else if (auto worker = service_worker(c.pid); worker && worker->logon->system_account()) {
                    ep.requests.erase(io.id);
                    return st::ACCESS_DENIED;
                }
            }
            if (ep.owner == c.pid && desktop_logon && io.context == (desktop_logon->authentication_id | (1ull << 63))) {
                if (ep.role == PortRole::Profile) {
                    // Dynamic impersonation on a reused binding must follow the
                    // issued user token, not the caller's SYSTEM primary.
                    const auto& source = *ss.procs.at(c.pid);
                    const auto& console = ss.sessions.entries.at(ss.sessions.active_console_id);
                    const auto login = login_token.lock();
                    bool held = is_logon(c.pid) && login && ss.holds_ref(c.pid, login->server_obj);
                    if (!held && service_worker(c.pid) && source.logon->system_account() && console.state == 6) {
                        for (const auto& [handle, entry] : source.transfers.all()) {
                            if (!(entry.access & 2)) continue;
                            auto obj = ss.find_object(entry.objid);
                            if (!obj || obj->type != ObjType::Token) continue;
                            const auto& token = static_cast<const IssuedToken&>(*obj);
                            if (token.session_owner == console.notifier && token.session_owner &&
                                token.data.authentication_id == desktop_logon->authentication_id &&
                                token.data.session == console.id && ss.holds_ref(c.pid, entry.objid)) {
                                held = true;
                                break;
                            }
                        }
                    }
                    if (!held || !hosts_service(peer.owner, u"PROFSVC", 18)) {
                        ep.requests.erase(io.id);
                        return st::ACCESS_DENIED;
                    }
                    t.interactive_logon = desktop_logon->authentication_id;
                } else if (is_logon(c.pid) && hosts_service(peer.owner, u"LSM", 18)) {
                    t.interactive_logon = desktop_logon->authentication_id;
                }
            }
            t.sender_tid = c.tid;
            t.impersonating = io.context != 0;
            if (ep.owner == c.pid && io.context <= UINT32_MAX) t.origin = io.context;
            // RpcSs caches the token from its first resolver call. For a
            // nested service lookup, require a new pending call on that very
            // same connection; the cached message alone conveys no rights.
            if (ep.role == PortRole::Activation && t.origin && c.mapper_request && c.mapper_request != t.origin) {
                auto caller = pending_sender(ss, c.pid, c.mapper_request, PortRole::Mapper);
                if (caller && caller->service_origin == t.origin && registration_client(c.pid, c.mapper_request))
                    t.origin = c.mapper_request;
            }
            if (ep.registration_context && ep.owner == c.pid && ep.role == PortRole::Mapper) {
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
                                t.registration = iface;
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
