#include "server_internal.hpp"
#include "key_security.hpp"
#include "restrictions_wire.hpp"

namespace nt::server {

namespace {
constexpr std::u16string_view pipe_sessions = u"\\DEVICE\\NAMEDPIPE\\SESSIONS\\";

// Package names are canonical S-1-15-2 SIDs with seven 32-bit subauthorities.
bool package_name(std::u16string_view name) {
    if (!name.starts_with(u"S-1-15-2-")) return false;
    name.remove_prefix(9);
    for (unsigned i = 0; i < 7; ++i) {
        if (name.empty()) return false;
        u64 value = 0;
        size_t digits = 0;
        for (auto c : name) {
            if (c < '0' || c > '9') break;
            value = value * 10 + c - '0';
            if (value > UINT32_MAX || (++digits > 1 && name.front() == '0')) return false;
        }
        if (!digits) return false;
        name.remove_prefix(digits);
        if (i == 6) return name.empty();
        if (name.empty() || name.front() != '-') return false;
        name.remove_prefix(1);
    }
    return false;
}
}  // namespace

void Server::handle_file(Conn& conn, Op op, BufIn& in, int in_fd) {
    NTSTATUS s;
    auto close_in_fd = [&] {
        if (in_fd >= 0) {
            ::close(in_fd);
            in_fd = -1;
        }
    };
    switch (op) {
        case Op::OpenFile:
        case Op::SetFileDelete:
        case Op::QueryFile:
        case Op::RenameFile:
            close_in_fd();
            return ss.files.dispatch(*this, conn, op, in);
        case Op::FileRange: {
            u64 id = in.r64();
            auto op = static_cast<RangeOp>(in.r8());
            u64 start = in.r64(), length = in.r64();
            u32 key = in.r32();
            u64 ticket = in.r64();
            close_in_fd();
            auto obj = lookup_held(conn, id, ObjType::File, s);
            if (!obj || !in.ok) {
                reply_status(conn, obj ? st::INVALID_PARAMETER : s);
                break;
            }
            auto f = std::static_pointer_cast<ServerFile>(obj);
            auto group = ss.file_groups.find(f->key);
            if (group == ss.file_groups.end() || f->directory) s = st::INVALID_PARAMETER;
            else if (op == RangeOp::Cancel && ticket) {
                group->second.discard_ranges(conn.pid, id, ticket);
                s = st::SUCCESS;
            } else {
                auto& g = group->second;
                // Only the reactor publishes hints, and only for a completely unlocked file.
                // Invalidate *all* opens of this inode before the first grant. Queued
                // grants run synchronously on unlock/close, with no intervening publisher.
                if (g.locks.empty() && (op == RangeOp::Exclusive || op == RangeOp::Shared)) {
                    for (const auto& [pid, process] : ss.procs) {
                        if (!process->handle_epoch) continue;
                        for (u64 alias : g.ids) {
                            auto slot = process->handle_epoch + proto::unlocked_slot(alias);
                            if (__atomic_load_n(slot, __ATOMIC_RELAXED) == alias)
                                __atomic_store_n(slot, 0, __ATOMIC_RELEASE);
                        }
                    }
                }
                s = g.range(id, conn.pid, op, start, length, key);
                if (s == st::SUCCESS && g.locks.empty() && (op == RangeOp::Read || op == RangeOp::Write)) {
                    auto page = ss.procs.at(conn.pid)->handle_epoch;
                    if (page) __atomic_store_n(page + proto::unlocked_slot(id), id, __ATOMIC_RELEASE);
                }
                if (op == RangeOp::Unlock && ok(s)) g.wake_ranges();
                if (s == st::LOCK_NOT_GRANTED && ticket) {
                    int fd = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
                    if (fd < 0) {
                        reply_status(conn, st::INSUFFICIENT_RESOURCES);
                        break;
                    }
                    auto wait = std::make_unique<FileGroup::Waiter>();
                    wait->request = {id, conn.pid, start, start + length, key, op == RangeOp::Exclusive, ticket};
                    wait->fd = fd;
                    g.waiting.push_back(std::move(wait));
                    BufOut out;
                    out.w32(st::PENDING);
                    reply(conn, out, fd);
                    break;
                }
            }
            reply_status(conn, s);
            break;
        }
        case Op::SetPipeMode:
        case Op::ListenPipe: {
            u64 id = in.r64();
            close_in_fd();
            auto obj = ss.find_object(id);
            if (!in.ok || !ss.holds_ref(conn.pid, id) || !obj || obj->type != ObjType::Pipe) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            auto pipe = std::static_pointer_cast<ServerPipe>(obj);
            auto& pair = *pipe->pair;
            if (op == Op::SetPipeMode) {
                bool mode = in.r8();
                if (!in.ok || (mode && !pair.message)) reply_status(conn, st::INVALID_PARAMETER);
                else {
                    pipe->read_message = mode;
                    reply_status(conn, st::SUCCESS);
                }
                break;
            }
            if (pipe->side != 0 || pair.connected) {
                reply_status(conn, pipe->side ? st::INVALID_DEVICE_REQUEST : st::PIPE_CONNECTED);
                break;
            }
            // Level-triggered: OpenPipe may run before the caller arms its poll.
            if (pair.listener < 0) pair.listener = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
            if (pair.listener < 0) {
                reply_status(conn, st::INSUFFICIENT_RESOURCES);
                break;
            }
            BufOut o;
            o.w32(st::SUCCESS);
            reply(conn, o, pair.listener);
            break;
        }
        case Op::OpenPipeDirectory: {
            close_in_fd();
            auto key = upcase(in.rstr());
            const u32 disposition = in.r32();
            auto fallback = restrictions_wire::get_dacl(in);
            auto sender = ss.procs.find(conn.pid);
            if (!in.ok || sender == ss.procs.end() || disposition < 1 || disposition > 3) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            const auto& ps = *sender->second;
            auto prefix = std::u16string(pipe_sessions) + widen(std::to_string(ps.proc->session_id)) +
                          u"\\APPCONTAINERNAMEDOBJECTS\\";
            if (!key.starts_with(prefix) || !package_name(std::u16string_view(key).substr(prefix.size()))) {
                reply_status(conn, st::OBJECT_PATH_NOT_FOUND);
                break;
            }
            auto it = ss.pipe_directories.find(key);
            const bool create = it == ss.pipe_directories.end();
            if (create && disposition == 1) return reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
            if (!create && disposition == 2) return reply_status(conn, st::OBJECT_NAME_COLLISION);
            u64 id;
            if (create) {
                if (ps.identity.empty() || (ps.logon && ps.logon->restrictions.filtered))
                    return reply_status(conn, st::ACCESS_DENIED);
                auto dir = std::make_shared<PipeDirectory>(key);
                dir->security.assign(in.p + in.at, in.p + in.n);
                s = cm::create_object_security(ps.identity, dir->security, cm::file_mapping, fallback);
                if (!ok(s)) return reply_status(conn, s);
                id = ss.add_object(dir);
                ss.pipe_directories.emplace(std::move(key), id);
            } else id = it->second;
            ss.acquire(conn.pid, id);
            BufOut o;
            o.w32(st::SUCCESS);
            o.w64(id);
            o.w32(create ? 2 : 1);
            reply(conn, o);
            break;
        }
        case Op::CreatePipe: {
            if (conn.pid && ss.procs.at(conn.pid)->package_objects[0]) return reply_status(conn, st::ACCESS_DENIED);
            std::u16string name = in.rstr();
            u32 options = in.r32();
            bool message = in.r8(), read_message = in.r8();
            bool exclusive = in.r8();
            u32 limit = in.r32();
            i64 timeout = in.r64();
            close_in_fd();
            if (!in.ok || conn.pid == 0) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            if (name.empty()) {
                static u64 seq = 0;
                name = u"\\Device\\NamedPipe\\anon-";
                name += widen(std::to_string(conn.pid) + "-" + std::to_string(++seq));
            }
            auto key = upcase(name);
            // The flat pipe table never owns package paths. Do not let a
            // pipe endpoint shadow a directory or cross a package boundary.
            if (key.starts_with(pipe_sessions)) return reply_status(conn, st::ACCESS_DENIED);
            if (auto it = ss.pipes.find(key); it != ss.pipes.end()) {
                const auto& family = it->second;
                if (exclusive || family.instances.front()->message != message) {
                    reply_status(conn, st::ACCESS_DENIED);
                    break;
                }
                if (family.instances.size() >= family.limit) {
                    reply_status(conn, st::PIPE_BUSY);
                    break;
                }
            }
            int pairfd[2];
            int type = message ? SOCK_SEQPACKET : SOCK_STREAM;
            if (::socketpair(AF_UNIX, type | SOCK_CLOEXEC, 0, pairfd) != 0) {
                reply_status(conn, st::NO_MEMORY);
                break;
            }
            auto pair = std::make_shared<PipePair>();
            pair->name = name;
            pair->message = message;
            pair->fd[0] = pairfd[0];
            pair->fd[1] = pairfd[1];
            auto& family = ss.pipes[key];
            if (family.instances.empty()) {
                family.limit = limit;
                family.timeout = timeout;
            }
            family.instances.push_back(pair);
            auto sp = std::make_shared<ServerPipe>(pair, 0);
            sp->options = options;
            sp->read_message = read_message;
            u64 id = ss.add_object(sp);
            ss.acquire(conn.pid, id);
            int sendfd = ::fcntl(pair->fd[0], F_DUPFD_CLOEXEC, 0);
            if (sendfd < 0) {
                ss.release(conn.pid, id);
                reply_status(conn, st::NO_MEMORY);
                break;
            }
            family.notify();
            BufOut o;
            o.w32(st::SUCCESS);
            o.w64(id);
            o.wstr(name);
            o.w8(message);
            reply(conn, o, sendfd);
            ::close(sendfd);
            break;
        }
        case Op::WaitPipe:
        case Op::OpenPipe: {
            if (conn.pid && ss.procs.at(conn.pid)->package_objects[0]) return reply_status(conn, st::ACCESS_DENIED);
            std::u16string name = in.rstr();
            u32 options = op == Op::OpenPipe ? in.r32() : 0;
            close_in_fd();
            if (!in.ok || conn.pid == 0) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            auto it = ss.pipes.find(upcase(name));
            if (it == ss.pipes.end()) {
                reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                break;
            }
            auto& family = it->second;
            auto& instances = family.instances;
            auto free = std::find_if(instances.begin(), instances.end(), [](const auto& p) {
                return !p->connected && p->fd[1] >= 0;
            });
            if (op == Op::WaitPipe) {
                if (free != instances.end()) {
                    reply_status(conn, st::SUCCESS);
                    break;
                }
                if (family.available < 0) family.available = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
                if (family.available < 0) {
                    reply_status(conn, st::NO_MEMORY);
                    break;
                }
                BufOut o;
                o.w32(st::PENDING);
                o.w64(family.timeout);
                reply(conn, o, family.available);
                break;
            }
            if (free == instances.end()) {
                reply_status(conn, st::PIPE_BUSY);
                break;
            }
            auto pair = *free;
            auto sp = std::make_shared<ServerPipe>(pair, 1);
            sp->options = options;
            u64 id = ss.add_object(sp);
            ss.acquire(conn.pid, id);
            int sendfd = ::fcntl(pair->fd[1], F_DUPFD_CLOEXEC, 0);
            if (sendfd < 0) {
                ss.release(conn.pid, id);
                reply_status(conn, st::NO_MEMORY);
                break;
            }
            pair->connected = true;
            if (pair->listener >= 0) {
                while (::eventfd_write(pair->listener, 1) < 0 && errno == EINTR) {}
                ::close(pair->listener);
                pair->listener = -1;
            }
            BufOut o;
            o.w32(st::SUCCESS);
            o.w64(id);
            o.wstr(pair->name);
            o.w8(pair->message);
            reply(conn, o, sendfd);
            ::close(sendfd);
            break;
        }
        default: {
            close_in_fd();
            reply_status(conn, st::NOT_IMPLEMENTED);
            break;
        }
    }
}

}  // namespace nt::server
