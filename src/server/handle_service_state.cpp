#include "server_internal.hpp"

namespace nt::server {

namespace {

bool valid_name(u64 name) { return (name >> 32) == proto::kServiceStateTag && (name & 0xffffffffull) != 0; }

// SERVICE_NOTIFY_* bits 0..9 (state, config change, control accepted, delete pending).
bool valid_mask(u32 mask) { return mask != 0 && (mask & ~0x3ffu) == 0; }

bool attached(const Server& server, const Conn& conn) {
    auto it = server.ss.procs.find(conn.pid);
    return conn.pid && it != server.ss.procs.end() && !it->second->exited;
}

}  // namespace

void Server::service_state_unwatch_pid(u64 pid) {
    if (!pid) return;
    for (auto it = ss.service_state_subs.begin(); it != ss.service_state_subs.end();) {
        auto sub = it->second.find(pid);
        if (sub == it->second.end()) {
            ++it;
            continue;
        }
        if (sub->second >= 0) ::close(sub->second);
        it->second.erase(sub);
        if (it->second.empty()) it = ss.service_state_subs.erase(it);
        else ++it;
    }
}

void Server::handle_service_state(Conn& conn, Op op, BufIn& in, int in_fd) {
    auto close_in_fd = [&] {
        if (in_fd >= 0) {
            ::close(in_fd);
            in_fd = -1;
        }
    };
    switch (op) {
        case Op::PublishServiceState: {
            auto name = in.r64();
            auto mask = in.r32();
            close_in_fd();
            if (!in.ok || in.at != in.n) return reply_status(conn, st::INVALID_PARAMETER);
            if (!is_scm(conn)) return reply_status(conn, st::ACCESS_DENIED);
            if (!valid_name(name) || !valid_mask(mask)) return reply_status(conn, st::INVALID_PARAMETER);
            auto [it, inserted] = ss.service_states.try_emplace(name);
            if (inserted && ss.service_states.size() > proto::kMaxServiceStates) {
                ss.service_states.erase(it);
                return reply_status(conn, st::INSUFFICIENT_RESOURCES);
            }
            if (it->second.mask == mask) return reply_status(conn, st::SUCCESS);
            it->second.mask = mask;
            it->second.stamp = it->second.stamp == UINT32_MAX ? 1u : it->second.stamp + 1;
            auto subs = ss.service_state_subs.find(name);
            if (subs != ss.service_state_subs.end())
                for (auto& [pid, fd] : subs->second)
                    if (fd >= 0) ntsync::event_set(fd, nullptr);
            return reply_status(conn, st::SUCCESS);
        }
        case Op::QueryServiceState: {
            auto name = in.r64();
            if (!in.ok || in.at != in.n) {
                close_in_fd();
                return reply_status(conn, st::INVALID_PARAMETER);
            }
            if (!attached(*this, conn)) {
                close_in_fd();
                return reply_status(conn, st::INVALID_CID);
            }
            if (!valid_name(name)) {
                close_in_fd();
                return reply_status(conn, st::INVALID_PARAMETER);
            }
            auto state = ss.service_states.find(name);
            if (state == ss.service_states.end()) {
                close_in_fd();
                return reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
            }
            if (in_fd >= 0) {
                auto& by_pid = ss.service_state_subs[name];
                auto existing = by_pid.find(conn.pid);
                if (existing == by_pid.end()) {
                    size_t per_process = 0, total = 0;
                    for (auto& [key, subs] : ss.service_state_subs) {
                        total += subs.size();
                        for (auto& [pid, fd] : subs)
                            if (pid == conn.pid) ++per_process;
                    }
                    if (per_process >= proto::kMaxServiceStateSubscriptionsPerProcess ||
                        total >= proto::kMaxServiceStateSubscriptions) {
                        close_in_fd();
                        return reply_status(conn, st::INSUFFICIENT_RESOURCES);
                    }
                } else if (existing->second >= 0) {
                    ::close(existing->second);
                }
                by_pid[conn.pid] = in_fd;
                in_fd = -1;
            }
            BufOut out;
            out.w32(st::SUCCESS);
            out.w32(state->second.stamp);
            out.w32(state->second.mask);
            return reply(conn, out);
        }
        case Op::UnwatchServiceState: {
            auto name = in.r64();
            if (in_fd >= 0 || !in.ok || in.at != in.n) {
                close_in_fd();
                return reply_status(conn, st::INVALID_PARAMETER);
            }
            if (!attached(*this, conn)) return reply_status(conn, st::INVALID_CID);
            if (!valid_name(name)) return reply_status(conn, st::INVALID_PARAMETER);
            auto subs = ss.service_state_subs.find(name);
            if (subs != ss.service_state_subs.end()) {
                auto it = subs->second.find(conn.pid);
                if (it != subs->second.end()) {
                    if (it->second >= 0) ::close(it->second);
                    subs->second.erase(it);
                    if (subs->second.empty()) ss.service_state_subs.erase(subs);
                }
            }
            return reply_status(conn, ss.service_states.count(name) ? st::SUCCESS : st::OBJECT_NAME_NOT_FOUND);
        }
        default:
            close_in_fd();
            return reply_status(conn, st::NOT_IMPLEMENTED);
    }
}

}  // namespace nt::server
