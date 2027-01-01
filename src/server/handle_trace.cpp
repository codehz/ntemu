#include "server_internal.hpp"
#include "nt_clock.hpp"
#include <sys/socket.h>
#include <poll.h>

namespace nt::server {

TraceState::~TraceState() {
    for (auto& [id, session] : sessions) if (session.consumer >= 0) ::close(session.consumer);
}

// The provider sees the union of active sessions. Per-session filtering is
// repeated at write time; an enable callback must never hide a wanted event.
etw::Enable TraceState::settings(const Provider& p) const {
    etw::Enable result{};
    result.type = 3;
    result.size = sizeof(result);
    result.registration = p.registration;
    result.provider = p.guid;
    for (const auto& [id, session] : sessions) {
        auto it = session.enabled.find(p.guid);
        if (it == session.enabled.end()) continue;
        const auto& e = it->second;
        result.source = e.source;
        result.logger = id;
        // ntdll's aggregate enable mask tests bit 6 for events without a keyword.
        if (!(e.property & 0x10)) result.property |= 0x40;
        result.level = std::max<u8>(result.level, e.level ? e.level : 0xff);
        result.any |= e.any ? e.any : ~u64{};
        result.all = result.control ? result.all & e.all : e.all;
        result.property |= e.property;
        result.control = 1;
    }
    return result;
}

void TraceState::update(const etw::Guid& guid) {
    for (auto& [cookie, provider] : providers) {
        if (provider.guid != guid) continue;
        auto& box = inboxes[provider.owner];
        auto item = std::ranges::find_if(box.pending, [&](const auto& e) {
            return e.registration == provider.registration && e.provider == guid;
        });
        auto notification = settings(provider);
        if (item == box.pending.end()) box.pending.push_back(notification);
        else *item = notification;
        if (box.event) ntsync::event_set(box.event->sync_fd);
    }
}

void TraceState::stop(u32 id) {
    auto session = sessions.extract(id);
    if (session.mapped().consumer >= 0) ::close(session.mapped().consumer);
    for (auto& [guid, enable] : session.mapped().enabled) update(guid);
}

void TraceState::detach(u64 pid) {
    inboxes.erase(pid);
    std::erase_if(providers, [pid](const auto& entry) { return entry.second.owner == pid; });
    for (auto it = sessions.begin(); it != sessions.end();) {
        auto current = it++;
        if (current->second.owner == pid) stop(current->first);
    }
}

void Server::handle_trace(Conn& conn, BufIn& in, int in_fd) {
    using enum proto::TraceOp;
    auto op = static_cast<proto::TraceOp>(in.r32());
    struct Incoming {
        int fd;
        ~Incoming() { if (fd >= 0) ::close(fd); }
    } incoming{in_fd};
    if ((in_fd >= 0) != (op == Open)) return reply_status(conn, st::INVALID_PARAMETER);
    auto proc = ss.procs.find(conn.pid);
    if (!conn.pid || proc == ss.procs.end() || proc->second->exited) return reply_status(conn, st::ACCESS_DENIED);
    auto complete = [&] { return in.ok && in.at == in.n; };
    // Boot sessions belong to the instance, not the first consumer. Only
    // SCM's LocalService worker with the EventLog SID may control them.
    auto controls = [&](const TraceState::Session& session) {
        return session.owner ? session.owner == conn.pid : hosts_service(conn.pid, u"EVENTLOG", 19);
    };
    if (op == Notify) {
        std::shared_ptr<Event> event;
        auto status = notification_event(conn, in, event);
        if (!ok(status)) return reply_status(conn, status);
        auto& box = trace.inboxes[conn.pid];
        box.event = std::move(event);
        if (!box.pending.empty()) ntsync::event_set(box.event->sync_fd);
        return reply_status(conn, st::SUCCESS);
    }
    if (op == Register) {
        TraceState::Provider p{conn.pid, in.r32(), {}};
        for (auto& byte : p.guid) byte = in.r8();
        if (!complete()) return reply_status(conn, st::INVALID_PARAMETER);
        if (trace.providers.size() >= 16384) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
        auto cookie = trace.next_provider++;
        trace.providers.emplace(cookie, p);
        auto enable = trace.settings(p);
        if (!enable.control) enable = {};
        BufOut out;
        out.w32(st::SUCCESS);
        out.w64(cookie);
        out.raw(&enable, sizeof(enable));
        return reply(conn, out);
    }
    if (op == Receive) {
        if (!complete()) return reply_status(conn, st::INVALID_PARAMETER);
        auto& pending = trace.inboxes[conn.pid].pending;
        if (pending.empty()) return reply_status(conn, st::NO_MORE_ENTRIES);
        BufOut out;
        out.w32(pending.size() > 1 ? st::MORE_ENTRIES : st::SUCCESS);
        out.raw(&pending.front(), sizeof(etw::Enable));
        pending.pop_front();
        return reply(conn, out);
    }
    if (op == Enable) {
        etw::Enable e;
        if (!in.ok || in.n - in.at != sizeof(e)) return reply_status(conn, st::INVALID_PARAMETER);
        std::memcpy(&e, in.p + in.at, sizeof(e));
        if (e.type != 3 || e.size != sizeof(e) || e.filters || e.control > 1) return reply_status(conn, st::NOT_SUPPORTED);
        auto it = trace.sessions.find(e.logger);
        if (it == trace.sessions.end()) return reply_status(conn, st::INVALID_HANDLE);
        if (!controls(it->second)) return reply_status(conn, st::ACCESS_DENIED);
        auto& enabled = it->second.enabled;
        if (!e.control) enabled.erase(e.provider);
        else {
            if (enabled.size() >= 1024 && !enabled.contains(e.provider)) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
            enabled[e.provider] = e;
        }
        trace.update(e.provider);
        return reply_status(conn, st::SUCCESS);
    }
    if (op == Open) {
        auto it = trace.sessions.find(in.r32());
        if (!complete()) return reply_status(conn, st::INVALID_PARAMETER);
        if (it == trace.sessions.end()) return reply_status(conn, st::INVALID_HANDLE);
        auto& session = it->second;
        if (!controls(session)) return reply_status(conn, st::ACCESS_DENIED);
        if (session.consumer >= 0) {
            pollfd check{session.consumer, 0, 0};
            if (::poll(&check, 1, 0) != 1 || !(check.revents & POLLHUP)) return reply_status(conn, st::OBJECT_NAME_COLLISION);
        }
        std::swap(session.consumer, incoming.fd);
        for (const auto& record : session.pending) {
            if (::send(session.consumer, record.data(), record.size(), MSG_DONTWAIT | MSG_NOSIGNAL) < 0) break;
        }
        session.pending.clear();
        session.pending_bytes = 0;
        return reply_status(conn, st::SUCCESS);
    }
    if (op == Unregister || op == Write) {
        auto it = trace.providers.find(in.r64());
        if (it == trace.providers.end() || it->second.owner != conn.pid) return reply_status(conn, st::INVALID_HANDLE);
        auto& provider = it->second;
        if (op == Unregister) {
            if (!complete()) return reply_status(conn, st::INVALID_PARAMETER);
            auto box = trace.inboxes.find(conn.pid);
            if (box != trace.inboxes.end()) std::erase_if(box->second.pending, [&](auto& e) {
                return e.registration == provider.registration && e.provider == provider.guid;
            });
            trace.providers.erase(it);
            return reply_status(conn, st::SUCCESS);
        }
        // EVENT_HEADER in the real-time stream. The record marker and the
        // authenticated writer's process ID are generated by the broker.
        struct Header {
            u32 marker;
            u16 flags, property;
            u32 thread, process;
            u64 time;
            etw::Guid provider;
            u8 descriptor[16];
            u64 cpu;
            etw::Guid activity;
        } header{};
        static_assert(sizeof(header) == 0x50);
        header.thread = in.r32();
        header.process = conn.pid;
        header.provider = provider.guid;
        for (auto& byte : header.descriptor) byte = in.r8();
        for (auto& byte : header.activity) byte = in.r8();
        if (!in.ok || in.n - in.at > 32000) return reply_status(conn, st::INVALID_PARAMETER);
        auto size = in.n - in.at;
        header.marker = 0xc0130000u | (sizeof(header) + size);
        header.flags = 0x40; // EVENT_HEADER_FLAG_64_BIT_HEADER
        u64 keyword;
        std::memcpy(&keyword, header.descriptor + 8, 8);
        for (auto& [id, session] : trace.sessions) {
            if (session.consumer < 0 && session.owner) continue;
            auto filter = session.enabled.find(provider.guid);
            if (filter == session.enabled.end()) continue;
            const auto& e = filter->second;
            if (e.level && header.descriptor[4] > e.level) continue;
            if (keyword && ((e.any && !(keyword & e.any)) || (keyword & e.all) != e.all)) continue;
            if (!keyword && (e.property & 0x10)) continue; // IGNORE_KEYWORD_0
            header.time = session.clock == 2 ? system_time_100ns() : perf_counter_100ns();
            if (session.consumer < 0) {
                // Bound both payload and allocation count before Open. As
                // with live delivery a slow reader cannot block a provider.
                if (session.pending_bytes + sizeof(header) + size > 65536 || session.pending.size() >= 128) continue;
                auto& record = session.pending.emplace_back(sizeof(header) + size);
                std::memcpy(record.data(), &header, sizeof(header));
                if (size) std::memcpy(record.data() + sizeof(header), in.p + in.at, size);
                session.pending_bytes += record.size();
                continue;
            }
            iovec iov[]{{&header, sizeof(header)}, {const_cast<u8*>(in.p + in.at), size}};
            msghdr msg{};
            msg.msg_iov = iov;
            msg.msg_iovlen = 2;
            if (::sendmsg(session.consumer, &msg, MSG_DONTWAIT | MSG_NOSIGNAL) < 0 && errno == EPIPE)
                close_fd(session.consumer);
        }
        return reply_status(conn, st::SUCCESS);
    }
    if (op != Start && op != Stop && op != Query) return reply_status(conn, st::NOT_SUPPORTED);
    auto id = in.r32();
    auto name = upcase(in.rstr());
    if (!in.ok || name.size() > 1024 || name.find(u'\0') != name.npos) return reply_status(conn, st::INVALID_PARAMETER);
    LOG_TRACE("[etw] op=%u session=%s id=%u", static_cast<u32>(op), narrow(name).c_str(), id);
    auto& sessions = trace.sessions;
    auto it = id ? sessions.find(id) : std::ranges::find_if(sessions, [&](auto& e) { return e.second.name == name; });
    if (op == Start) {
        TraceState::Session session{};
        session.owner = conn.pid;
        session.name = std::move(name);
        for (auto& byte : session.guid) byte = in.r8();
        session.clock = in.r32();
        session.buffer_kb = in.r32();
        session.minimum = in.r32();
        session.maximum = in.r32();
        session.mode = in.r32();
        session.flush = in.r32();
        if (!complete() || id || session.name.empty() || session.buffer_kb > 1024 || session.clock > 2)
            return reply_status(conn, st::INVALID_PARAMETER);
        if (!(session.mode & 0x100) || (session.mode & 0xf)) return reply_status(conn, st::NOT_SUPPORTED);
        if (!proc->second->logon || !proc->second->logon->system_account()) return reply_status(conn, st::ACCESS_DENIED);
        if (it != sessions.end()) return reply_status(conn, st::OBJECT_NAME_COLLISION);
        if (sessions.size() >= 32) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
        for (id = 1; sessions.contains(id); ++id) {}
        if (!session.buffer_kb) session.buffer_kb = 64;
        it = sessions.emplace(id, std::move(session)).first;
    } else {
        if (!complete()) return reply_status(conn, st::INVALID_PARAMETER);
        if (it == sessions.end()) return reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
        if (!controls(it->second)) return reply_status(conn, st::ACCESS_DENIED);
    }
    const auto& session = it->second;
    BufOut out;
    out.w32(st::SUCCESS);
    out.w32(it->first);
    out.raw(session.guid.data(), session.guid.size());
    out.w32(session.clock);
    out.w32(session.buffer_kb);
    out.w32(session.minimum);
    out.w32(session.maximum);
    out.w32(session.mode);
    out.w32(session.flush);
    if (op == Stop) trace.stop(it->first);
    reply(conn, out);
}

} // namespace nt::server
