#include "server_internal.hpp"

namespace nt::server {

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
            reply(conn, o, sendfd);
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
            int sendfd = ::fcntl(obj->sync_fd, F_DUPFD_CLOEXEC, 0);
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
        case Op::LookupName: {
            std::u16string name = in.rstr();
            close_in_fd();
            auto obj = k.ns().lookup(name);
            if (!in.ok || !obj) {
                reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                break;
            }
            if (conn.pid == 0) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            u64 id = ss.id_of(obj.get());
            if (!id) id = ss.add_object(obj);
            ss.acquire(conn.pid, id);
            BufOut o;
            o.w32(st::SUCCESS);
            o.w64(id);
            o.w32(static_cast<u32>(obj->type));
            if (obj->type == ObjType::SymbolicLink) o.wstr(static_cast<SymbolicLink*>(obj.get())->target);
            else o.wstr(std::u16string());
            o.w32(obj->type == ObjType::Port && static_cast<Port*>(obj.get())->csr ? 1u : 0u);
            reply(conn, o);
            break;
        }
        case Op::ReleaseObject: {
            u64 id = in.r64();
            close_in_fd();
            if (!in.ok || conn.pid == 0 || !ss.holds_ref(conn.pid, id)) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            ss.release(conn.pid, id);
            reply_status(conn, st::SUCCESS);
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
                ss.acquire(0, port); // Owned by the open file, not the associating process.
            }
            if (it != ss.file_completions.end()) {
                ss.release(0, it->second.port);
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
            for (const auto& [pid, ps] : ss.procs)
                for (const auto& [h, e] : ps->transfers)
                    if (e.objid == id) ++handles;
            BufOut o;
            o.w32(st::SUCCESS);
            o.w32(handles);
            o.w32(ss.total_refs.at(id));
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
                const auto& table = pit->second->transfers;
                auto first = table.upper_bound(cursor), last = first;
                for (unsigned n = 0; last != table.end() && n < 512; ++n) ++last;
                o.w64(last == table.end() ? 0 : std::prev(last)->first);
                for (; first != last; ++first) o.w64(first->first);
            }
            reply(conn, o);
            break;
        }
        case Op::PublishHandle: {
            u64 handle = in.r64(), id = in.r64();
            u32 access = in.r32(), attributes = in.r32();
            bool update = in.r8();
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
            auto slot = table.find(handle);
            if (update && (slot == table.end() || slot->second.objid != id)) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            if (!id) {
                if (!table.erase(handle)) {
                    reply_status(conn, st::INVALID_HANDLE);
                    break;
                }
            } else table[handle] = {id, access, attributes};
            reply_status(conn, st::SUCCESS);
            break;
        }
        case Op::DuplicateHandle: {
            u64 src = in.r64(), handle = in.r64(), dst = in.r64();
            u32 attributes = in.r32();
            u32 access = in.r32(), options = in.r32();
            close_in_fd();
            auto source = ss.procs.find(src), target = ss.procs.find(dst);
            if (!in.ok || source == ss.procs.end() || target == ss.procs.end() ||
                source->second->exited || target->second->exited || !conn.pid) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            auto& table = source->second->transfers;
            auto it = table.find(handle);
            auto& dest = *target->second;
            if (it == table.end() || !ss.holds_ref(src, it->second.objid)) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            if (!(options & 2) && (access & ~it->second.access) &&
                is_registry_object(ss.find_object(it->second.objid)->type)) {
                reply_status(conn, st::ACCESS_DENIED);
                break;
            }
            // Validate before allocating the destination; the source may already be cached.
            if ((options & 1) && (it->second.attributes & 1)) {
                reply_status(conn, 0xc0000235); // STATUS_HANDLE_NOT_CLOSABLE
                break;
            }
            while (dest.transfers.count(dest.next_remote_handle)) dest.next_remote_handle += 4;
            if (dest.next_remote_handle >= 0x80000000) {
                reply_status(conn, st::NO_MEMORY);
                break;
            }
            u64 h = dest.next_remote_handle;
            dest.next_remote_handle += 4;
            auto& entry = dest.transfers[h];
            entry.objid = it->second.objid;
            entry.access = (options & 2) ? it->second.access : access;
            entry.attributes = (options & 4) ? it->second.attributes : attributes;
            ss.acquire(dst, entry.objid);
            if (options & 1) {
                table.erase(it);
                ss.release(src, entry.objid);
            }
            BufOut o;
            o.w32(st::SUCCESS);
            o.w64(h);
            reply(conn, o);
            break;
        }
        case Op::LookupHandle: {
            u64 handle = in.r64();
            close_in_fd();
            auto pit = ss.procs.find(conn.pid);
            if (!in.ok || pit == ss.procs.end() || !pit->second->transfers.count(handle)) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            auto& entry = pit->second->transfers.at(handle);
            BufOut o;
            o.w32(st::SUCCESS);
            o.w64(entry.objid);
            o.w32(entry.access);
            o.w32(entry.attributes);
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
        case Op::CreateDirectory: {
            std::u16string name = in.rstr();
            bool open_if = in.r8() != 0;
            close_in_fd();
            if (!in.ok || conn.pid == 0) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            if (!name.empty()) {
                auto ex = k.ns().lookup(name);
                if (ex) {
                    if (ex->type != ObjType::Directory) {
                        reply_status(conn, st::OBJECT_TYPE_MISMATCH);
                        break;
                    }
                    if (!open_if) {
                        reply_status(conn, st::OBJECT_NAME_COLLISION);
                        break;
                    }
                    u64 id = ss.id_of(ex.get());
                    if (!id) id = ss.add_object(ex);
                    ss.acquire(conn.pid, id);
                    BufOut o;
                    o.w32(st::SUCCESS);
                    o.w64(id);
                    reply(conn, o);
                    break;
                }
            }
            auto d = std::make_shared<Object>(ObjType::Directory);
            d->permanent = true;
            u64 id = ss.add_object(d);
            if (!name.empty()) {
                std::shared_ptr<Object> old;
                k.ns().insert(name, d, old);
            }
            ss.acquire(conn.pid, id);
            BufOut o;
            o.w32(st::SUCCESS);
            o.w64(id);
            reply(conn, o);
            break;
        }
        case Op::ListDirectory: {
            u64 id = in.r64();
            close_in_fd();
            auto obj = lookup_held(conn, id, ObjType::Directory, s);
            if (!obj) {
                reply_status(conn, s);
                break;
            }
            std::vector<std::pair<std::u16string, std::shared_ptr<Object>>> entries;
            if (!obj->name.empty()) entries = k.ns().list(obj->name);
            BufOut o;
            o.w32(st::SUCCESS);
            o.w32(static_cast<u32>(entries.size()));
            for (auto& [name, e] : entries) {
                o.wstr(name);
                o.w32(static_cast<u32>(e->type));
            }
            reply(conn, o);
            break;
        }
        case Op::CreatePort: {
            std::u16string name = in.rstr();
            bool csr = in.r8() != 0;
            bool open_if = in.r8() != 0;
            bool acquire = in.r8() != 0;
            close_in_fd();
            if (!in.ok || conn.pid == 0) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            if (!name.empty()) {
                auto ex = k.ns().lookup(name);
                if (ex) {
                    if (ex->type != ObjType::Port) {
                        reply_status(conn, st::OBJECT_TYPE_MISMATCH);
                        break;
                    }
                    if (!open_if) {
                        reply_status(conn, st::OBJECT_NAME_COLLISION);
                        break;
                    }
                    u64 id = ss.id_of(ex.get());
                    if (!id) id = ss.add_object(ex);
                    ss.acquire_if(conn.pid, id, acquire);
                    BufOut o;
                    o.w32(st::OBJECT_NAME_EXISTS);
                    o.w64(id);
                    reply(conn, o);
                    break;
                }
            }
            auto port = std::make_shared<Port>();
            port->csr = csr;
            auto up = upcase(name);
            if (csr || (!name.empty() && up.rfind(u"\\SESSIONS\\1\\WINDOWS\\", 0) == 0)) port->permanent = true;
            u64 id = ss.add_object(port);
            if (!name.empty()) {
                std::shared_ptr<Object> old;
                k.ns().insert(name, port, old);
            }
            ss.acquire_if(conn.pid, id, acquire);
            BufOut o;
            o.w32(st::SUCCESS);
            o.w64(id);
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
