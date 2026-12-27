#include <sys/syscall.h>

#include "server_internal.hpp"
#include "file_security.hpp"

namespace nt::server {

namespace {

static bool requests_read(u32 access) {
    return (access & (0x1u | 0x20u | 0x80000000u | 0x20000000u | 0x10000000u)) != 0;
}
static bool requests_write(u32 access) {
    return (access & (0x2u | 0x4u | 0x40000000u | 0x10000000u)) != 0;
}
static bool requests_delete(u32 access) { return (access & (0x10000u | 0x10000000u)) != 0; }

static bool share_conflict(u32 old_access, u32 old_share, u32 new_access, u32 new_share) {
    constexpr u32 kRead = 1, kWrite = 2, kDelete = 4;
    // Attribute-only opens do not participate in share access accounting.
    if (!requests_read(old_access) && !requests_write(old_access) && !requests_delete(old_access)) return false;
    if (!requests_read(new_access) && !requests_write(new_access) && !requests_delete(new_access)) return false;
    if (requests_read(new_access) && !(old_share & kRead)) return true;
    if (requests_write(new_access) && !(old_share & kWrite)) return true;
    if (requests_delete(new_access) && !(old_share & kDelete)) return true;
    if (requests_read(old_access) && !(new_share & kRead)) return true;
    if (requests_write(old_access) && !(new_share & kWrite)) return true;
    if (requests_delete(old_access) && !(new_share & kDelete)) return true;
    return false;
}

static NTSTATUS fs_errno_status(int e) {
    switch (e) {
        case ENOENT: return st::OBJECT_NAME_NOT_FOUND;
        case ENOTDIR: return st::OBJECT_PATH_NOT_FOUND;
        case EEXIST: return st::OBJECT_NAME_COLLISION;
        case EACCES:
        case EPERM: return st::ACCESS_DENIED;
        case EISDIR: return st::FILE_IS_A_DIRECTORY;
        case ENOTEMPTY: return st::DIRECTORY_NOT_EMPTY;
        case ENOSPC: return 0xC000007F;
        case EPIPE: return st::PIPE_BROKEN;
    }
    return st::UNSUCCESSFUL;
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
        case Op::OpenFile: {
            std::string host = in.rbytes();
            std::u16string nt_path = in.rstr();
            u32 access = in.r32(), disposition = in.r32(), options = in.r32(), share = in.r32();
            u32 file_attributes = in.r32();
            cm::Subject subject{in.r32(), in.r32()};
            close_in_fd();
            if (!in.ok || conn.pid == 0 || host.empty()) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            (void)file_attributes;
            constexpr u32 kFileDir = 1, kFileNonDir = 0x40, kFileDeleteOnClose = 0x1000;
            constexpr u32 kDispOpen = 1, kDispCreate = 2, kDispOverwrite = 4;
            struct stat sb {};
            bool exists = ::stat(host.c_str(), &sb) == 0;
            auto check_group = [&](const FileId& key) -> NTSTATUS {
                auto git = ss.file_groups.find(key);
                if (git == ss.file_groups.end() || git->second.ids.empty()) return st::SUCCESS;
                if (git->second.delete_pending) return st::DELETE_PENDING;
                for (u64 id : git->second.ids) {
                    auto o = ss.find_object(id);
                    if (!o || o->type != ObjType::File) continue;
                    auto f = std::static_pointer_cast<ServerFile>(o);
                    if (share_conflict(f->access, f->share, access, share)) return st::SHARING_VIOLATION;
                }
                return st::SUCCESS;
            };
            std::vector<u8> sd;
            auto authorize = [&]() -> NTSTATUS {
                if (sd.empty()) sd = cm::default_file_security();
                u32 granted = 0;
                auto status = cm::access_check(sd, access, granted, subject, cm::file_mapping);
                if (!ok(status)) return status;
                if ((options & kFileDeleteOnClose) && !requests_delete(granted)) return st::ACCESS_DENIED;
                access = granted;
                return st::SUCCESS;
            };
            if (exists) {
                if (disposition == kDispCreate) {
                    reply_status(conn, st::OBJECT_NAME_COLLISION);
                    break;
                }
                if (S_ISDIR(sb.st_mode) && (options & kFileNonDir)) {
                    reply_status(conn, st::FILE_IS_A_DIRECTORY);
                    break;
                }
                if (!S_ISDIR(sb.st_mode) && (options & kFileDir)) {
                    reply_status(conn, st::NOT_A_DIRECTORY);
                    break;
                }
            } else {
                if (disposition == kDispOpen || disposition == kDispOverwrite) {
                    reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                    break;
                }
                std::vector<u8> parent;
                s = disk::parent_security(host, parent);
                if (ok(s)) {
                    std::vector<u8> supplied(in.p + in.at, in.p + in.n);
                    s = cm::create_file_security(parent, supplied, sd, subject, options & kFileDir);
                }
                if (ok(s)) s = authorize();
                if (!ok(s)) {
                    reply_status(conn, s);
                    break;
                }
                if ((options & kFileDir) && ::mkdir(host.c_str(), 0755) != 0) {
                    reply_status(conn, errno == ENOENT ? st::OBJECT_PATH_NOT_FOUND : fs_errno_status(errno));
                    break;
                }
            }
            bool dir = exists ? S_ISDIR(sb.st_mode) : (options & kFileDir) != 0;
            bool replaces = exists && !dir && (disposition == 0 || disposition == 4 || disposition == 5);
            u32 info = exists ? 1 : 2;  // FILE_OPENED / FILE_CREATED
            int fd = -1;
            if (!exists && !dir) {
                fd = ::open(host.c_str(), O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0644);
                if (fd < 0) {
                    reply_status(conn, fs_errno_status(errno));
                    break;
                }
            } else if (dir) {
                fd = ::open(host.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                if (fd < 0) {
                    int error = errno;
                    if (!exists) ::rmdir(host.c_str());
                    reply_status(conn, fs_errno_status(error));
                    break;
                }
            } else {
                bool want_write =
                    (access & (0x2u | 0x4u | 0x40000000u | 0x10000000u | 0x02000000u | 0x10000u | 0x100u)) != 0 ||
                    replaces;
                fd = ::open(host.c_str(), (want_write ? O_RDWR : O_RDONLY) | O_CLOEXEC);
                if (fd < 0) {
                    reply_status(conn, fs_errno_status(errno));
                    break;
                }
            }
            struct stat fsb {};
            if (::fstat(fd, &fsb) != 0) {
                int e = errno;
                ::close(fd);
                reply_status(conn, fs_errno_status(e));
                break;
            }
            FileId key{static_cast<u64>(fsb.st_dev), static_cast<u64>(fsb.st_ino)};
            NTSTATUS cs = st::SUCCESS;
            if (exists) {
                cs = disk::load(fd, sd);
                if (ok(cs)) cs = authorize();
                // Overwrite and supersede require additional rights, not extra handle grants.
                if (ok(cs) && replaces) {
                    u32 ignored;
                    cs = cm::access_check(sd, disposition == 0 ? 0x10000 : 2, ignored, subject, cm::file_mapping);
                }
            } else cs = disk::store(fd, sd);
            if (ok(cs)) cs = check_group(key);
            if (!nt::ok(cs)) {
                if (!exists) {
                    if (dir) ::rmdir(host.c_str());
                    else ::unlink(host.c_str());
                }
                ::close(fd);
                reply_status(conn, cs);
                break;
            }
            if (replaces) {
                if (::ftruncate(fd, 0) != 0) {
                    int e = errno;
                    ::close(fd);
                    reply_status(conn, fs_errno_status(e));
                    break;
                }
                info = disposition == 0 ? 0 : 3;  // SUPERSEDED / OVERWRITTEN
            }
            int sendfd = ::fcntl(fd, F_DUPFD_CLOEXEC, 0);
            if (sendfd < 0) {
                int e = errno;
                ::close(fd);
                reply_status(conn, fs_errno_status(e));
                break;
            }
            auto sf = std::make_shared<ServerFile>();
            sf->key = key;
            sf->fd = fd;
            sf->host_path = host;
            sf->nt_path = nt_path;
            sf->access = access;
            sf->share = share;
            sf->options = options;
            sf->directory = dir;
            auto& grp = ss.file_groups[key];
            grp.host_path = host;
            if (options & kFileDeleteOnClose) grp.delete_pending = true;
            u64 id = ss.add_object(sf);
            grp.ids.insert(id);
            ss.acquire(conn.pid, id);
            BufOut o;
            o.w32(st::SUCCESS);
            o.w64(id);
            o.w32(info);
            o.w32(access);
            o.w8(dir ? 1 : 0);
            o.w8(grp.delete_pending ? 1 : 0);
            reply(conn, o, sendfd);
            ::close(sendfd);
            break;
        }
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
                s = g.range(id, conn.pid, op, start, length, key);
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
        case Op::SetFileDelete: {
            u64 id = in.r64();
            bool pending = in.r8() != 0;
            close_in_fd();
            auto obj = lookup_held(conn, id, ObjType::File, s);
            if (!obj) {
                reply_status(conn, s);
                break;
            }
            auto f = std::static_pointer_cast<ServerFile>(obj);
            if (!requests_delete(f->access)) {
                reply_status(conn, st::ACCESS_DENIED);
                break;
            }
            auto git = ss.file_groups.find(f->key);
            if (git != ss.file_groups.end()) {
                git->second.delete_pending = pending;
                if (pending) git->second.host_path = f->host_path;
            }
            reply_status(conn, st::SUCCESS);
            break;
        }
        case Op::QueryFile: {
            u64 id = in.r64();
            close_in_fd();
            auto obj = lookup_held(conn, id, ObjType::File, s);
            if (!obj) {
                reply_status(conn, s);
                break;
            }
            auto f = std::static_pointer_cast<ServerFile>(obj);
            bool pending = false;
            auto git = ss.file_groups.find(f->key);
            if (git != ss.file_groups.end()) pending = git->second.delete_pending;
            BufOut o;
            o.w32(st::SUCCESS);
            o.w8(pending ? 1 : 0);
            o.wstr(f->nt_path);
            reply(conn, o);
            break;
        }
        case Op::RenameFile: {
            u64 id = in.r64();
            std::string new_host = in.rbytes();
            std::u16string new_nt = in.rstr();
            bool replace = in.r8() != 0;
            cm::Subject subject{in.r32(), in.r32()};
            close_in_fd();
            if (!in.ok || conn.pid == 0) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            auto obj = lookup_held(conn, id, ObjType::File, s);
            if (!obj) {
                reply_status(conn, s);
                break;
            }
            auto sf = std::static_pointer_cast<ServerFile>(obj);
            std::vector<u8> parent;
            s = requests_delete(sf->access) ? disk::parent_security(new_host, parent) : st::ACCESS_DENIED;
            u32 granted;
            if (ok(s)) s = cm::access_check(parent, sf->directory ? 4 : 2, granted, subject, cm::file_mapping);
            if (!ok(s)) {
                reply_status(conn, s);
                break;
            }
            std::string old_host = sf->host_path;
            // An open descriptor can outlive its directory entry after replacement.
            struct stat sb {};
            if (::stat(old_host.c_str(), &sb) || FileId{sb.st_dev, sb.st_ino} != sf->key) {
                reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                break;
            }
            if (replace && !::stat(new_host.c_str(), &sb)) {
                s = disk::check_path(new_host, 0x10000, subject);
                if (!ok(s)) {
                    reply_status(conn, s);
                    break;
                }
                FileId dest{sb.st_dev, sb.st_ino};
                auto target = ss.file_groups.find(dest);
                if (dest != sf->key && target != ss.file_groups.end()) {
                    if (target->second.delete_pending) {
                        reply_status(conn, st::DELETE_PENDING);
                        break;
                    }
                    bool conflict = false;
                    for (auto fid : target->second.ids) {
                        auto file = std::static_pointer_cast<ServerFile>(ss.find_object(fid));
                        if (share_conflict(file->access, file->share, 0x10000, 7)) {
                            conflict = true;
                            break;
                        }
                    }
                    if (conflict) {
                        reply_status(conn, st::SHARING_VIOLATION);
                        break;
                    }
                }
            }
            if (::syscall(SYS_renameat2, AT_FDCWD, old_host.c_str(), AT_FDCWD, new_host.c_str(),
                          replace ? 0 : RENAME_NOREPLACE)) {
                reply_status(conn, fs_errno_status(errno));
                break;
            }
            sf->host_path = new_host;
            sf->nt_path = new_nt;
            auto git = ss.file_groups.find(sf->key);
            if (git != ss.file_groups.end()) {
                if (git->second.host_path == old_host) git->second.host_path = new_host;
                for (u64 fid : git->second.ids) {
                    auto o = ss.find_object(fid);
                    if (!o || o->type != ObjType::File) continue;
                    auto f = std::static_pointer_cast<ServerFile>(o);
                    if (f->host_path == old_host) {
                        f->host_path = new_host;
                        f->nt_path = new_nt;
                    }
                }
            }
            reply_status(conn, st::SUCCESS);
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
        case Op::CreatePipe: {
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
