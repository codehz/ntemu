#include "server_internal.hpp"

namespace nt::server {

void Server::handle_memory(Conn& conn, Op op, BufIn& in, int in_fd) {
    NTSTATUS s;
    auto close_in_fd = [&] {
        if (in_fd >= 0) {
            ::close(in_fd);
            in_fd = -1;
        }
    };
    switch (op) {
        case Op::RemoteAlloc: {
            u64 proc_objid = in.r64();
            u64 base = in.r64();
            u64 size = in.r64();
            u32 type = in.r32();
            u32 prot = in.r32();
            close_in_fd();
            (void)type;
            if (!in.ok) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            auto obj = lookup_held(conn, proc_objid, ObjType::Process, s);
            if (!obj) {
                reply_status(conn, s);
                break;
            }
            auto proc = std::static_pointer_cast<Process>(obj);
            auto pit = ss.procs.find(proc->pid);
            if (pit == ss.procs.end() || !pit->second->arena_size || !pit->second->arena_base) {
                reply_status(conn, st::NOT_SUPPORTED);
                break;
            }
            ProcState& ps = *pit->second;
            constexpr u64 kPage = 0x1000;
            if (size == 0) size = kPage;
            if (size > ps.arena_size) {
                reply_status(conn, st::NO_MEMORY);
                break;
            }
            size = (size + kPage - 1) & ~(kPage - 1);
            base &= ~(kPage - 1);
            u64 found = 0;
            u64 arena_end = ps.arena_base + ps.arena_size;
            if (base == 0) {
                u64 candidate = ps.arena_base;
                for (auto& [rbase, rgn] : ps.remote_allocs) {
                    if (candidate + size <= rbase) break;
                    if (rbase + rgn.size > candidate) candidate = rbase + rgn.size;
                }
                if (candidate >= ps.arena_base && candidate + size <= arena_end && candidate + size >= candidate)
                    found = candidate;
                if (!found) {
                    reply_status(conn, st::NO_MEMORY);
                    break;
                }
            } else {
                if (base < ps.arena_base || base + size > arena_end) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                bool overlap = false;
                for (auto& [rbase, rgn] : ps.remote_allocs) {
                    if (base < rbase + rgn.size && rbase < base + size) {
                        overlap = true;
                        break;
                    }
                }
                if (overlap) {
                    reply_status(conn, st::CONFLICTING_ADDRESSES);
                    break;
                }
                found = base;
            }
            ps.remote_allocs[found] = RemoteRegion{size, prot};
            BufOut o;
            o.w32(st::SUCCESS);
            o.w64(found);
            o.w64(size);
            reply(conn, o);
            break;
        }
        case Op::RemoteFree: {
            u64 proc_objid = in.r64();
            u64 base = in.r64();
            u64 size = in.r64();
            u32 type = in.r32();
            close_in_fd();
            (void)type;
            auto obj = lookup_held(conn, proc_objid, ObjType::Process, s);
            if (!obj) {
                reply_status(conn, s);
                break;
            }
            auto proc = std::static_pointer_cast<Process>(obj);
            auto pit = ss.procs.find(proc->pid);
            if (pit == ss.procs.end()) {
                reply_status(conn, st::SUCCESS);
                break;
            }
            ProcState& ps = *pit->second;
            auto it = ps.remote_allocs.find(base);
            if (it != ps.remote_allocs.end()) {
                if (size == 0 || size >= it->second.size) {
                    ps.remote_allocs.erase(it);
                } else {
                    RemoteRegion r = it->second;
                    ps.remote_allocs.erase(it);
                    ps.remote_allocs[base + size] = RemoteRegion{r.size - size, r.prot};
                }
            }
            reply_status(conn, st::SUCCESS);
            break;
        }
        case Op::RemoteProtect: {
            u64 proc_objid = in.r64();
            u64 base = in.r64();
            u64 size = in.r64();
            u32 prot = in.r32();
            close_in_fd();
            auto obj = lookup_held(conn, proc_objid, ObjType::Process, s);
            if (!obj) {
                reply_status(conn, s);
                break;
            }
            auto proc = std::static_pointer_cast<Process>(obj);
            auto pit = ss.procs.find(proc->pid);
            if (pit == ss.procs.end()) {
                reply_status(conn, st::NOT_FOUND);
                break;
            }
            ProcState& ps = *pit->second;
            u32 old = 4;  // PAGE_READWRITE
            auto it = ps.remote_allocs.upper_bound(base);
            if (it != ps.remote_allocs.begin()) {
                --it;
                if (base >= it->first && base + size <= it->first + it->second.size) {
                    old = it->second.prot;
                    it->second.prot = prot;
                }
            }
            BufOut o;
            o.w32(st::SUCCESS);
            o.w32(old);
            reply(conn, o);
            break;
        }
        case Op::RemoteQuery: {
            u64 proc_objid = in.r64();
            u64 addr = in.r64();
            close_in_fd();
            auto obj = lookup_held(conn, proc_objid, ObjType::Process, s);
            if (!obj) {
                reply_status(conn, s);
                break;
            }
            auto proc = std::static_pointer_cast<Process>(obj);
            auto pit = ss.procs.find(proc->pid);
            if (pit == ss.procs.end()) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            ProcState& ps = *pit->second;
            u64 page = addr & ~0xFFFull;
            u64 base = page, alloc_base = page, region = 0x1000;
            u32 prot = 4, state = 0x1000, type = 0x20000, alloc_prot = 4;
            bool found = false;
            auto it = ps.remote_allocs.upper_bound(page);
            if (it != ps.remote_allocs.begin()) {
                --it;
                if (addr >= it->first && addr < it->first + it->second.size) {
                    found = true;
                    base = it->first;
                    alloc_base = it->first;
                    region = it->second.size;
                    prot = it->second.prot;
                    alloc_prot = prot;
                }
            }
            if (!found && ps.host_pid) {
                char path[64];
                std::snprintf(path, sizeof(path), "/proc/%llu/maps",
                              static_cast<unsigned long long>(ps.host_pid));
                FILE* f = std::fopen(path, "r");
                if (f) {
                    char line[512];
                    while (std::fgets(line, sizeof(line), f)) {
                        unsigned long long a = 0, b = 0;
                        char perms[8] = {};
                        if (std::sscanf(line, "%llx-%llx %7s", &a, &b, perms) != 3) continue;
                        if (addr >= a && addr < b) {
                            found = true;
                            base = a;
                            alloc_base = a;
                            region = b - a;
                            state = 0x1000;
                            type = 0x20000;
                            u32 p = 0x1;
                            if (perms[2] == 'x') p = perms[1] == 'w' ? 0x40 : 0x20;
                            else if (perms[1] == 'w') p = 0x4;
                            else if (perms[0] == 'r') p = 0x2;
                            prot = p;
                            alloc_prot = p;
                            break;
                        }
                    }
                    std::fclose(f);
                }
            }
            if (!found) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            BufOut o;
            o.w32(st::SUCCESS);
            o.w64(base);
            o.w64(alloc_base);
            o.w64(region);
            o.w32(prot);
            o.w32(state);
            o.w32(type);
            o.w32(alloc_prot);
            reply(conn, o);
            break;
        }
        case Op::CreateSection: {
            std::u16string name = in.rstr();
            bool image = in.r8() != 0;
            u32 flags = in.r32();
            bool acquire = in.r8() != 0;
            u32 attrs = in.r32();
            u32 prot = in.r32();
            u64 size = in.r64();
            std::u16string nt_path = in.rstr();
            std::u16string host_path = in.rstr();
            int fd = in_fd;
            in_fd = -1;
            if (!in.ok || conn.pid == 0) {
                if (fd >= 0) ::close(fd);
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            if (!name.empty()) {
                std::shared_ptr<Object> ex;
                s = k.ns().resolve(name, flags & OBJ_CASE_INSENSITIVE, true, ex);
                if (!ok(s)) {
                    if (fd >= 0) ::close(fd);
                    reply_status(conn, s);
                    break;
                }
                if (ex) {
                    if (ex->type != ObjType::Section) {
                        if (fd >= 0) ::close(fd);
                        reply_status(conn, st::OBJECT_TYPE_MISMATCH);
                        break;
                    }
                    if (!(flags & OBJ_OPENIF)) {
                        if (fd >= 0) ::close(fd);
                        reply_status(conn, st::OBJECT_NAME_COLLISION);
                        break;
                    }
                    u64 id = ss.id_of(ex.get());
                    if (!id) id = ss.add_object(ex);
                    ss.acquire_if(conn.pid, id, acquire);
                    auto sx = std::static_pointer_cast<ServerSection>(ex);
                    if (fd >= 0) ::close(fd);
                    send_section_reply(conn, st::OBJECT_NAME_EXISTS, id, *sx, true);
                    break;
                }
            }
            auto sec = std::make_shared<ServerSection>();
            sec->image = image;
            sec->attrs = attrs;
            sec->prot = prot;
            sec->size = size;
            sec->nt_path = nt_path;
            sec->host_path = host_path;
            sec->fd = fd;
            auto up = upcase(name);
            bool session_obj = !name.empty() && up.rfind(u"\\SESSIONS\\1\\WINDOWS\\", 0) == 0;
            if (session_obj) sec->permanent = true;
            u64 id = ss.add_object(sec);
            if (!name.empty()) {
                std::shared_ptr<Object> old;
                k.ns().insert(name, sec, old);
            }
            ss.acquire_if(conn.pid, id, acquire);
            send_section_reply(conn, st::SUCCESS, id, *sec, false);
            break;
        }
        case Op::OpenSection: {
            std::u16string name = in.rstr();
            u32 flags = in.r32();
            close_in_fd();
            if (!in.ok || conn.pid == 0) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            std::shared_ptr<Object> ex;
            s = k.ns().resolve(name, flags & OBJ_CASE_INSENSITIVE, true, ex);
            if (!ok(s)) {
                reply_status(conn, s);
                break;
            }
            if (!ex) {
                // Lazy KnownDll creation needs the resolved directory even through links.
                BufOut out;
                out.w32(st::OBJECT_NAME_NOT_FOUND);
                out.wstr(name);
                reply(conn, out);
                break;
            }
            if (ex->type != ObjType::Section) {
                reply_status(conn, st::OBJECT_TYPE_MISMATCH);
                break;
            }
            u64 id = ss.id_of(ex.get());
            if (!id) id = ss.add_object(ex);
            ss.acquire(conn.pid, id);
            auto sx = std::static_pointer_cast<ServerSection>(ex);
            send_section_reply(conn, st::SUCCESS, id, *sx, true);
            break;
        }
        case Op::ExtendSection: {
            u64 id = in.r64();
            u64 size = in.r64();
            close_in_fd();
            auto obj = lookup_held(conn, id, ObjType::Section, s);
            if (!obj) {
                reply_status(conn, s);
                break;
            }
            auto sx = std::static_pointer_cast<ServerSection>(obj);
            if (sx->fd >= 0 && size > sx->size) {
                if (ftruncate(sx->fd, static_cast<off_t>(size)) != 0) {
                    reply_status(conn, st::SECTION_NOT_EXTENDED);
                    break;
                }
                sx->size = size;
            }
            reply_status(conn, st::SUCCESS);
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
