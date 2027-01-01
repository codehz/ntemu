#include "csr.hpp"
#include "server_internal.hpp"
#include "wire/handle.hpp"
#include "key_security.hpp"
#include "restrictions_wire.hpp"

#include <sys/mman.h>

namespace nt::server {

// Bound package directories are the only writable named namespace of a
// LowBox. Check the resolved path too, including symbolic-link targets.
NTSTATUS Server::resolve_name(u64 pid, std::u16string& path, bool insensitive, bool follow,
                              std::shared_ptr<Object>& obj) {
    auto sender = ss.procs.find(pid);
    if (sender == ss.procs.end()) return st::INVALID_CID;
    auto& ps = *sender->second;
    if (path.empty() || !ps.package_objects[0]) return k.ns().resolve(path, insensitive, follow, obj);
    auto root = ss.find_object(ps.package_objects[0]);
    if (!root) return st::ACCESS_DENIED;
    auto s = k.ns().resolve(path, insensitive, follow, obj);
    if (!ok(s)) return s;
    if (path == root->name || (path.starts_with(root->name) && path[root->name.size()] == u'\\')) return s;
    // Existing system objects remain subject to their type-specific checks.
    if (obj && (obj->permanent || (obj->type == ObjType::Section && path.starts_with(u"\\KnownDlls\\")))) return s;
    if (obj && obj->type == ObjType::Port && csr_endpoint(upcase(path))) return s;
    return st::ACCESS_DENIED;
}

void Server::handle_object(Conn& conn, Op op, BufIn& in, int in_fd) {
    NTSTATUS s;
    auto close_in_fd = [&] {
        if (in_fd >= 0) {
            ::close(in_fd);
            in_fd = -1;
        }
    };
    switch (op) {
        case Op::DescribeObject: {
            u64 id = in.r64();
            close_in_fd();
            if (!in.ok || conn.pid == 0 || !ss.holds_ref(conn.pid, id)) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            auto obj = ss.find_object(id);
            if (!obj) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            u32 aux = 0;
            u64 v[6] = {};
            std::string s1;
            std::u16string u1, u2;
            int sendfd = -1;
            bool close_fd = false;
            switch (obj->type) {
                case ObjType::File: {
                    auto f = std::static_pointer_cast<ServerFile>(obj);
                    v[0] = f->access;
                    v[1] = f->options;
                    aux = f->directory ? 1u : 0u;
                    auto git = ss.file_groups.find(f->key);
                    if (git != ss.file_groups.end() && git->second.delete_pending) aux |= 2u;
                    s1 = f->host_path;
                    u1 = f->nt_path;
                    if (f->fd >= 0) {
                        sendfd = ::fcntl(f->fd, F_DUPFD_CLOEXEC, 0);
                        if (sendfd >= 0) close_fd = true;
                    }
                    break;
                }
                case ObjType::Section: {
                    auto sec = std::static_pointer_cast<ServerSection>(obj);
                    v[0] = sec->image ? 1 : 0;
                    v[1] = sec->attrs;
                    v[2] = sec->prot;
                    v[3] = sec->size;
                    u1 = sec->nt_path;
                    u2 = sec->host_path;
                    sendfd = sec->fd;
                    break;
                }
                case ObjType::Process: {
                    auto p = std::static_pointer_cast<Process>(obj);
                    v[0] = p->pid;
                    v[1] = p->parent_pid;
                    v[2] = p->create_time;
                    v[3] = p->host_pid;
                    v[4] = p->session_id;
                    u1 = p->image_path;
                    break;
                }
                case ObjType::Thread: {
                    auto t = std::static_pointer_cast<Thread>(obj);
                    v[0] = t->pid;
                    v[1] = t->tid;
                    v[2] = t->teb;
                    v[3] = t->start;
                    v[4] = t->param;
                    v[5] = t->create_time;
                    aux = t->suspended.load() ? 1u : 0u;
                    break;
                }
                case ObjType::SymbolicLink: {
                    u1 = std::static_pointer_cast<SymbolicLink>(obj)->target;
                    break;
                }
                case ObjType::Port: {
                    aux = std::static_pointer_cast<Port>(obj)->csr ? 1u : 0u;
                    break;
                }
                case ObjType::PipeDirectory:
                    u1 = static_cast<PipeDirectory&>(*obj).key;
                    break;
                case ObjType::Pipe: {
                    auto p = std::static_pointer_cast<ServerPipe>(obj);
                    v[0] = static_cast<u64>(p->side);
                    v[1] = p->pair ? 1 : 0;
                    v[2] = p->options;
                    v[3] = p->pair->message;
                    v[4] = p->read_message;
                    u1 = p->pair ? p->pair->name : std::u16string();
                    if (p->pair && p->side >= 0 && p->side < 2 && p->pair->fd[p->side] >= 0) {
                        sendfd = ::fcntl(p->pair->fd[p->side], F_DUPFD_CLOEXEC, 0);
                        if (sendfd >= 0) close_fd = true;
                    }
                    break;
                }
                default:
                    break;
            }
            BufOut o;
            o.w32(st::SUCCESS);
            o.w32(static_cast<u32>(obj->type));
            o.w32(aux);
            for (u64 x : v) o.w64(x);
            o.wbytes(s1);
            o.wstr(u1);
            o.wstr(u2);
            o.wstr(obj->name);
            if (o.b.size() > proto::kMaxPayload) reply_status(conn, st::NAME_TOO_LONG);
            else reply(conn, o, sendfd);
            if (close_fd && sendfd >= 0) ::close(sendfd);
            break;
        }
        case Op::GetNtsyncDevice: {
            close_in_fd();
            int dev = ntsync_device();
            if (dev < 0) {
                reply_status(conn, st::NOT_SUPPORTED);
                break;
            }
            int sendfd = ::fcntl(dev, F_DUPFD_CLOEXEC, 0);
            if (sendfd < 0) {
                reply_status(conn, st::NO_MEMORY);
                break;
            }
            BufOut o;
            o.w32(st::SUCCESS);
            reply(conn, o, sendfd);
            ::close(sendfd);
            break;
        }
        case Op::GetSyncFd: {
            u64 id = in.r64();
            close_in_fd();
            if (!in.ok || conn.pid == 0 || !ss.holds_ref(conn.pid, id)) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            auto obj = ss.find_object(id);
            if (!obj) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            if (obj->sync_fd < 0) {
                reply_status(conn, st::NOT_SUPPORTED);
                break;
            }
            BufOut o;
            o.w32(st::SUCCESS);
            reply(conn, o, obj->sync_fd);
            break;
        }
        case Op::LookupName:
        case Op::CreateDirectory:
        case Op::CreateLink: {
            close_in_fd();
            auto name = in.rstr();
            u32 flags = in.r32();
            bool lookup = op == Op::LookupName;
            u8 options = lookup ? in.r8() : 0;
            bool follow = lookup ? options & 1 : op != Op::CreateLink;
            if (lookup && (options > 3 || in.at != in.n)) return reply_status(conn, st::INVALID_PARAMETER);
            std::u16string target;
            if (op == Op::CreateLink) target = in.rstr();
            if (!in.ok || !conn.pid || (op == Op::CreateLink && target.empty())) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            std::shared_ptr<Object> obj;
            s = resolve_name(conn.pid, name, flags & OBJ_CASE_INSENSITIVE, follow, obj);
            if (!ok(s)) {
                reply_status(conn, s);
                break;
            }
            if (lookup && !obj) {
                reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                break;
            }
            bool create = !obj;
            if (!lookup) {
                ObjType kind = op == Op::CreateDirectory ? ObjType::Directory : ObjType::SymbolicLink;
                if (obj) {
                    if (obj->type != kind || !(flags & OBJ_OPENIF)) {
                        reply_status(conn, obj->type != kind ? st::OBJECT_TYPE_MISMATCH : st::OBJECT_NAME_COLLISION);
                        break;
                    }
                    s = st::OBJECT_NAME_EXISTS;
                } else if (kind == ObjType::Directory) {
                    auto dir = std::make_shared<ObjectDirectory>();
                    if (auto shadow = in.r64()) {
                        dir->shadow = lookup_held(conn, shadow, ObjType::Directory, s);
                        if (!dir->shadow) return reply_status(conn, s);
                        // Only permanent system directories can be projected.
                        if (!dir->shadow->permanent) return reply_status(conn, st::ACCESS_DENIED);
                    }
                    auto acl = restrictions_wire::get_dacl(in);
                    auto it = ss.procs.find(conn.pid);
                    if (!in.ok || it == ss.procs.end() || it->second->identity.empty()) {
                        reply_status(conn, st::INVALID_PARAMETER);
                        break;
                    }
                    dir->security.assign(in.p + in.at, in.p + in.n);
                    s = cm::create_object_security(it->second->identity, dir->security, cm::directory_mapping, acl);
                    if (!ok(s)) {
                        reply_status(conn, s);
                        break;
                    }
                    obj = std::move(dir);
                } else {
                    obj = std::make_shared<SymbolicLink>(std::move(target));
                }
            }
            const auto* link = obj->type == ObjType::SymbolicLink ? static_cast<SymbolicLink*>(obj.get()) : nullptr;
            // Check the full reply before publishing a name or taking a reference.
            if (36 + 2 * (name.size() + (link ? link->target.size() : 0)) > proto::kMaxMessage) {
                reply_status(conn, st::NAME_TOO_LONG);
                break;
            }
            if (create && !name.empty()) {
                std::shared_ptr<Object> old;
                if (!k.ns().insert(name, obj, old)) {
                    reply_status(conn, st::OBJECT_NAME_COLLISION);
                    break;
                }
            }
            u64 id = ss.id_of(obj.get());
            if (!id) id = ss.add_object(obj);
            ss.acquire(conn.pid, id);
            BufOut o;
            o.w32(s);
            o.w64(id);
            o.w32(static_cast<u32>(obj->type));
            if (link) o.wstr(link->target);
            else o.w32(0);
            o.w32(obj->type == ObjType::Port && static_cast<Port*>(obj.get())->csr ? 1u : 0u);
            o.wstr(name);
            const bool with_sync = (options & 2) && (obj->type == ObjType::Mutant || obj->type == ObjType::Semaphore ||
                                   obj->type == ObjType::Timer || obj->type == ObjType::IoCompletion);
            reply(conn, o, with_sync ? obj->sync_fd : -1);
            break;
        }
        case Op::ReleaseObject: {
            u64 id = in.r64();
            close_in_fd();
            if (!in.ok || conn.pid == 0 || !ss.holds_ref(conn.pid, id)) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            auto obj = ss.find_object(id);
            if (obj && obj->type == ObjType::File) {
                ss.files.release(*this, conn, id);
            } else {
                ss.release(conn.pid, id);
                reply_status(conn, st::SUCCESS);
            }
            break;
        }
        case Op::JobControl:
            close_in_fd();
            handle_job(conn, in);
            break;
        case Op::FileCompletion: {
            close_in_fd();
            u64 id = in.r64();
            u32 cls = in.r32();
            auto file = ss.find_object(id);
            if (!file || !ss.holds_ref(conn.pid, id) ||
                (file->type != ObjType::File && file->type != ObjType::Pipe)) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            auto it = ss.file_completions.find(id);
            if (!cls && in.ok) {
                // Snapshot and pin together: replacement must not retarget an outstanding request.
                BufOut out;
                out.w32(st::SUCCESS);
                if (it != ss.file_completions.end()) {
                    ss.acquire(conn.pid, it->second.port);
                    out.w64(it->second.port);
                    out.w64(it->second.key);
                } else {
                    out.w64(0);
                    out.w64(0);
                }
                reply(conn, out);
                break;
            }
            u64 port = in.r64(), key = in.r64();
            if (!in.ok || (cls != 30 && cls != 61) || (cls == 30 && (!port || it != ss.file_completions.end()))) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            if (port) {
                auto obj = ss.find_object(port);
                if (!obj || obj->type != ObjType::IoCompletion || !ss.holds_ref(conn.pid, port)) {
                    reply_status(conn, st::INVALID_HANDLE);
                    break;
                }
                ss.pin(port); // Owned by the open file, not the associating process.
            }
            if (it != ss.file_completions.end()) {
                ss.unpin(it->second.port);
                ss.file_completions.erase(it);
            }
            if (port) ss.file_completions[id] = {port, key};
            reply_status(conn, st::SUCCESS);
            break;
        }
        case Op::ObjectCounts: {
            u64 id = in.r64();
            close_in_fd();
            if (!in.ok || !ss.holds_ref(conn.pid, id)) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            u32 handles = 0;
            for (const auto& [pid, ps] : ss.procs) handles += ps->transfers.count_visible(id);
            BufOut o;
            o.w32(st::SUCCESS);
            o.w32(handles);
            // Logical references, including the query itself, not the x64
            // handle-table reference cache consumed by Windows lookups.
            o.w32(ss.references(id) + 1);
            reply(conn, o);
            break;
        }
        case Op::ListTransfers: {
            u64 cursor = in.r64();
            close_in_fd();
            BufOut o;
            auto pit = ss.procs.find(conn.pid);
            if (!in.ok || pit == ss.procs.end()) {
                o.w64(0);
            } else {
                const auto& table = pit->second->transfers.all();
                auto first = table.upper_bound(cursor), last = first;
                for (unsigned n = 0; last != table.end() && n < 512; ++n) ++last;
                o.w64(last == table.end() ? 0 : std::prev(last)->first);
                for (; first != last; ++first) o.w64(first->first);
            }
            reply(conn, o);
            break;
        }
        case Op::PublishHandle: {
            auto req = wire::request<wire::PublishHandle>(in, in_fd);
            u64 handle = req.handle.value, id = req.object.value;
            u32 access = req.access, attributes = req.attributes;
            bool update = req.update;
            close_in_fd();
            auto pit = ss.procs.find(conn.pid);
            auto obj = ss.find_object(id);
            if (!in.ok || pit == ss.procs.end() || (id && (!obj ||
                !transferable_type(obj->type) ||
                !ss.holds_ref(conn.pid, id) || (!update && handle >= kRemoteHandleBase)))) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            auto& table = pit->second->transfers;
            bool accepted = id ? table.publish(handle, {id, access, attributes}, update)
                               : !update && table.close(handle);
            reply_status(conn, accepted ? st::SUCCESS : st::INVALID_HANDLE);
            break;
        }
        case Op::DuplicateHandle: {
            auto req = wire::request<wire::DuplicateHandle>(in, in_fd);
            u64 src = req.source.value, handle = req.handle.value, dst = req.target.value;
            u32 attributes = req.attributes, access = req.access, options = req.options;
            close_in_fd();
            auto source = ss.procs.find(src), target = ss.procs.find(dst);
            if (!in.ok || source == ss.procs.end() || target == ss.procs.end() ||
                source->second->exited || target->second->exited || !conn.pid) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            auto& table = source->second->transfers.all();
            auto it = table.find(handle);
            auto& dest = *target->second;
            if (it == table.end() || !ss.holds_ref(src, it->second.objid)) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            auto type = ss.find_object(it->second.objid)->type;
            if (type == ObjType::Token && (conn.pid != src || (dst != src && !is_authority(src)))) {
                // UXInit passes the logged-in user's handle during its
                // synchronous notification, not the login process primary.
                if (dst != conn.pid || options != 2 || !is_logon(src) ||
                    !theme_request(dst, src) || login_token.lock() != ss.find_object(it->second.objid)) {
                    reply_status(conn, st::ACCESS_DENIED);
                    break;
                }
            }
            if ((type == ObjType::Desktop || type == ObjType::WindowStation) &&
                source->second->proc->session_id != dest.proc->session_id) {
                reply_status(conn, st::ACCESS_DENIED);
                break;
            }
            // Win11 callers can require a strict subset of the source grant,
            // even for object types that otherwise permit a fresh access check.
            if (!(options & 2) && (((options & 8) && (access & ~it->second.access)) ||
                                   !duplicate_access(type, it->second.access, access))) {
                reply_status(conn, st::ACCESS_DENIED);
                break;
            }
            // Validate before allocating the destination; the source may already be cached.
            if ((options & 1) && (it->second.attributes & 1)) {
                reply_status(conn, 0xc0000235); // STATUS_HANDLE_NOT_CLOSABLE
                break;
            }
            auto entry = it->second;
            if (!(options & 2)) entry.access = access;
            if (!(options & 4)) entry.attributes = attributes;
            entry.staged = true;
            u64 h = dest.transfers.stage(ss, dst, entry);
            if (!h) {
                reply_status(conn, st::NO_MEMORY);
                break;
            }
            if (type == ObjType::Token && is_authority(src) && is_logon(dst)) {
                auto token = std::static_pointer_cast<IssuedToken>(ss.find_object(entry.objid));
                if (!token->data.service_account()) {
                    login_token = token;
                    candidate = std::make_shared<const LogonToken>(token->data);
                }
            }
            if (options & 1) source->second->transfers.revoke(ss, src, handle, source->second->handle_epoch);
            auto o = wire::success(wire::DuplicateReply{wire::Handle{h}});
            reply(conn, o);
            break;
        }
        case Op::HandleEpoch: {
            close_in_fd();
            auto pit = ss.procs.find(conn.pid);
            if (pit == ss.procs.end()) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            auto& ps = *pit->second;
            if (!ps.handle_epoch) {
                int fd = ::memfd_create("handle-epoch", MFD_CLOEXEC | MFD_ALLOW_SEALING);
                if (fd >= 0 && ::ftruncate(fd, 4096) == 0) {
                    void* p = ::mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
                    if (p != MAP_FAILED) {
                        ::fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_FUTURE_WRITE);
                        ps.epoch_fd = fd;
                        ps.handle_epoch = static_cast<u64*>(p);
                        *ps.handle_epoch = 1;
                    }
                }
                if (!ps.handle_epoch) {
                    if (fd >= 0) ::close(fd);
                    reply_status(conn, st::NO_MEMORY);
                    break;
                }
            }
            BufOut o;
            o.w32(st::SUCCESS);
            reply(conn, o, ps.epoch_fd);
            break;
        }
        case Op::LookupHandle: {
            u64 handle = wire::request<wire::LookupHandle>(in, in_fd).handle.value;
            close_in_fd();
            auto pit = ss.procs.find(conn.pid);
            if (!in.ok || pit == ss.procs.end() || !pit->second->transfers.all().count(handle)) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            auto& entry = pit->second->transfers.all().at(handle);
            auto o = wire::success(wire::LookupReply{wire::ObjectId{entry.objid}, entry.access, entry.attributes});
            reply(conn, o);
            break;
        }
        case Op::AcquireObject: {
            u64 id = in.r64();
            close_in_fd();
            if (!in.ok || conn.pid == 0 || !ss.holds_ref(conn.pid, id) || !ss.find_object(id)) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            ss.acquire(conn.pid, id);
            reply_status(conn, st::SUCCESS);
            break;
        }
        case Op::ListDirectory: {
            u64 id = in.r64();
            u32 cursor = in.r32();
            close_in_fd();
            if (!in.ok) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            auto obj = lookup_held(conn, id, ObjType::Directory, s);
            if (!obj) {
                reply_status(conn, s);
                break;
            }
            std::vector<std::pair<std::u16string, std::shared_ptr<Object>>> entries;
            if (!obj->name.empty()) entries = k.ns().list(obj->name);
            size_t end = cursor;
            size_t bytes = 16;  // header, status, continuation flag
            while (end < entries.size()) {
                size_t next = 8 + 2 * entries[end].first.size();
                if (bytes + next > proto::kMaxMessage) break;
                bytes += next;
                ++end;
            }
            if (cursor == end && end < entries.size()) {
                reply_status(conn, st::NAME_TOO_LONG);
                break;
            }
            BufOut o;
            o.w32(st::SUCCESS);
            o.w32(end < entries.size());
            for (size_t i = cursor; i < end; ++i) {
                o.wstr(entries[i].first);
                o.w32(static_cast<u32>(entries[i].second->type));
            }
            reply(conn, o);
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
