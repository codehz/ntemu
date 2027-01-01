#include "server_internal.hpp"
#include "key_security.hpp"

namespace nt::server {
namespace {

using proto::WnfOp;
constexpr cm::Mapping mapping{0x20001, 0x20002, 0x20001, 0xf0003};
struct Delivery {
    u64 id, name;
    u32 stamp, length, mask, type[4], offset;
};
static_assert(sizeof(Delivery) == 48);

NTSTATUS read_access(const ProcState& caller, const WnfState::Name& state) {
    if (state.security.empty()) return st::SUCCESS;
    if (!caller.logon) return st::ACCESS_DENIED;
    const auto& t = *caller.logon;
    cm::Subject subject{t.groups, t.privileges, std::ranges::equal(caller.identity, kLocalSystemSid),
                        t.authentication_id, static_cast<u8>(t.service_account()), t.service_sid,
                        t.restrictions, {}, t.integrity, t.extra_sids};
    u32 granted;
    return cm::access_check(state.security, 1, granted, subject, mapping, caller.identity);
}

} // namespace

void WnfState::detach(u64 pid) {
    for (auto it = names.begin(); it != names.end();) {
        if (it->second.owner == pid) it = names.erase(it);
        else {
            it->second.subscribers.erase(pid);
            ++it;
        }
    }
}

void Server::handle_wnf(Conn& conn, BufIn& in) {
    auto op = static_cast<WnfOp>(in.r32());
    u64 name = in.r64();
    if (!in.ok) return reply_status(conn, st::INVALID_PARAMETER);
    auto caller = ss.procs.find(conn.pid);
    if (!conn.pid || caller == ss.procs.end() || caller->second->exited || caller->second->identity.empty())
        return reply_status(conn, st::INVALID_CID);
    auto& process = *caller->second;
    if (op == WnfOp::SetEvent) {
        if (name) return reply_status(conn, st::INVALID_PARAMETER);
        std::shared_ptr<Event> event;
        auto status = notification_event(conn, in, event);
        if (!ok(status)) return reply_status(conn, status);
        if (process.wnf_event && process.wnf_event != event) return reply_status(conn, st::INVALID_PARAMETER);
        process.wnf_event = std::move(event);
        // Late registration must wake pending deliveries without resubscribing
        // or rewinding the acknowledgment of an in-flight callback.
        for (const auto& [key, state] : wnf.names) {
            auto it = state.subscribers.find(conn.pid);
            if (it != state.subscribers.end() && it->second.pending(state.stamp)) {
                ntsync::event_set(process.wnf_event->sync_fd);
                break;
            }
        }
        return reply_status(conn, st::SUCCESS);
    }
    BufOut out;
    if (op == WnfOp::Create) {
        if (!std::ranges::equal(process.identity, kLocalSystemSid)) return reply_status(conn, st::ACCESS_DENIED);
        u32 maximum = in.r32();
        if (!in.ok || name || maximum > 4096 || in.n - in.at > 65536)
            return reply_status(conn, st::INVALID_PARAMETER);
        if (!wnf.next || wnf.names.size() >= 4096) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
        std::vector<u8> security(in.p + in.at, in.p + in.n);
        // SCM projects the service's existing owner, group and DACL onto
        // status names. The publishing process still owns the name itself.
        const bool projected = !security.empty() && is_scm(conn);
        if (projected) {
            if (!cm::valid_security(security)) return reply_status(conn, cm::invalid_sd);
        } else {
            auto s = cm::create_object_security(process.identity, security, mapping, process.default_dacl);
            if (!ok(s)) return reply_status(conn, s);
        }
        name = (u64{proto::kTemporaryWnfTag} << 32) | wnf.next++;
        auto& state = wnf.names[name];
        state.owner = conn.pid;
        state.projected = projected;
        state.maximum = maximum;
        state.security = std::move(security);
        out.w32(st::SUCCESS);
        out.w64(name);
        return reply(conn, out);
    }
    if (op == WnfOp::Receive) {
        u32 capacity = in.r32();
        if (!in.ok || name || in.at != in.n) return reply_status(conn, st::INVALID_PARAMETER);
        for (auto& [key, state] : wnf.names) {
            auto it = state.subscribers.find(conn.pid);
            if (it == state.subscribers.end() || !it->second.pending(state.stamp)) continue;
            auto& sub = it->second;
            if (capacity < sizeof(Delivery) + state.data.size()) return reply_status(conn, st::BUFFER_TOO_SMALL);
            Delivery d{sub.id, key, state.stamp, static_cast<u32>(state.data.size()), 1, {}, sizeof(Delivery)};
            out.w32(st::SUCCESS);
            out.raw(&d, sizeof(d));
            if (d.length) out.raw(state.data.data(), d.length);
            sub.in_flight = true;
            sub.delivered = state.stamp;
            return reply(conn, out);
        }
        return reply_status(conn, st::NO_MORE_ENTRIES);
    }

    auto it = wnf.names.find(name);
    if (it == wnf.names.end()) {
        if (op == WnfOp::Info && in.r32() == 0 && in.ok && in.at == in.n) {
            out.w32(st::SUCCESS);
            out.w32(0);
            return reply(conn, out);
        }
        return reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
    }
    auto& state = it->second;
    if (state.owner != conn.pid) {
        auto owner = ss.procs.find(state.owner);
        // WaitServiceState queries and subscribes from the desktop. Only
        // SCM's projected status descriptors may authorize other accounts.
        auto scm = hosts.find(Identity::System);
        bool projected = state.projected && scm != hosts.end() && scm->second.pid == state.owner && !scm->second.draining;
        if (op == WnfOp::Update || op == WnfOp::Delete || owner == ss.procs.end() || owner->second->exited ||
            (!projected && owner->second->identity != process.identity))
            return reply_status(conn, st::ACCESS_DENIED);
    }
    if (op == WnfOp::Query || op == WnfOp::Subscribe || op == WnfOp::Info) {
        auto s = read_access(process, state);
        if (!ok(s)) return reply_status(conn, s);
    }
    auto& subs = state.subscribers;
    switch (op) {
        case WnfOp::Query:
            if (in.at != in.n) return reply_status(conn, st::INVALID_PARAMETER);
            out.w32(st::SUCCESS);
            out.w32(state.stamp);
            if (!state.data.empty()) out.raw(state.data.data(), state.data.size());
            return reply(conn, out);
        case WnfOp::Info: {
            u32 cls = in.r32();
            if (!in.ok || in.at != in.n) return reply_status(conn, st::INVALID_PARAMETER);
            if (cls > 2) return reply_status(conn, st::INVALID_INFO_CLASS);
            bool value = true;
            if (cls == 1) value = !subs.empty();
            if (cls == 2) value = std::ranges::none_of(subs, [&](const auto& entry) {
                return entry.second.in_flight || entry.second.pending(state.stamp);
            });
            out.w32(st::SUCCESS);
            out.w32(value);
            return reply(conn, out);
        }
        case WnfOp::Delete:
            if (in.at == in.n) {
                wnf.names.erase(it);
                return reply_status(conn, st::SUCCESS);
            }
            if (in.r32() != 1 || !in.ok || in.at != in.n) return reply_status(conn, st::INVALID_PARAMETER);
            state.data.clear();
            break;
        case WnfOp::Update: {
            u32 check = in.r32(), stamp = in.r32();
            if (!in.ok || check > 1 || in.n - in.at > state.maximum) return reply_status(conn, st::INVALID_PARAMETER);
            if (check && state.stamp != stamp) return reply_status(conn, st::UNSUCCESSFUL);
            state.data.assign(in.p + in.at, in.p + in.n);
            break;
        }
        case WnfOp::Subscribe: {
            u32 mask = in.r32(), baseline = in.r32();
            u64 id = in.r64();
            if (!in.ok || in.at != in.n || !id || !mask) return reply_status(conn, st::INVALID_PARAMETER);
            if (subs.size() >= 256 && !subs.contains(conn.pid)) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
            auto& sub = subs[conn.pid];
            if (sub.id != id) {
                sub.id = id;
                sub.acknowledged = baseline;
                sub.in_flight = false;
            }
            sub.mask = mask;
            if (process.wnf_event && sub.pending(state.stamp)) ntsync::event_set(process.wnf_event->sync_fd);
            return reply_status(conn, st::SUCCESS);
        }
        case WnfOp::Unsubscribe:
            if (in.at != in.n) return reply_status(conn, st::INVALID_PARAMETER);
            return reply_status(conn, subs.erase(conn.pid) ? st::SUCCESS : st::NOT_FOUND);
        case WnfOp::Complete: {
            u64 id = in.r64();
            u32 mask = in.r32();
            in.r32(); // Callback status, not the stamp. Completion retires this delivery even on failure.
            if (!in.ok || in.at != in.n || !(mask & 1)) return reply_status(conn, st::INVALID_PARAMETER);
            auto found = subs.find(conn.pid);
            if (found == subs.end() || found->second.id != id || !found->second.in_flight)
                return reply_status(conn, st::NOT_FOUND);
            auto& sub = found->second;
            sub.in_flight = false;
            sub.acknowledged = sub.delivered;
            if (process.wnf_event && sub.pending(state.stamp)) ntsync::event_set(process.wnf_event->sync_fd);
            return reply_status(conn, st::SUCCESS);
        }
        default: return reply_status(conn, st::INVALID_PARAMETER);
    }
    if (!++state.stamp) ++state.stamp;
    for (const auto& [pid, sub] : subs) {
        const auto& event = ss.procs.at(pid)->wnf_event;
        if (event && sub.pending(state.stamp)) ntsync::event_set(event->sync_fd);
    }
    reply_status(conn, st::SUCCESS);
}

} // namespace nt::server
