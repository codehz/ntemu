#include "server_internal.hpp"
#include "csr.hpp"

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
            if (it == ps.remote_allocs.end()) {
                reply_status(conn, st::MEMORY_NOT_ALLOCATED);
                break;
            }
            RemoteRegion r = it->second;
            ps.remote_allocs.erase(it);
            if (size && size < r.size) ps.remote_allocs[base + size] = RemoteRegion{r.size - size, r.prot};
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
                s = resolve_name(conn.pid, name, flags & OBJ_CASE_INSENSITIVE, true, ex);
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
            u64 id = ss.add_object(sec);
            if (!name.empty()) {
                std::shared_ptr<Object> old;
                k.ns().insert(name, sec, old);
            }
            ss.acquire_if(conn.pid, id, acquire);
            send_section_reply(conn, st::SUCCESS, id, *sec, false);
            break;
        }
        case Op::RegisterThemeHook:
        case Op::PublishCaptionGlyphs:
        case Op::PublishSessionBitmap:
        case Op::FetchSessionBitmap:
        case Op::ClearSessionBitmap: {
            close_in_fd();
            auto proc = ss.procs.find(conn.pid);
            if (proc == ss.procs.end() || proc->second->exited) return reply_status(conn, st::INVALID_HANDLE);
            auto& session = ss.sessions.entries.at(proc->second->proc->session_id);
            auto& table = session.bitmaps;
            if (op == Op::PublishCaptionGlyphs) {
                if (session.theme_publisher != conn.pid) return reply_status(conn, st::ACCESS_DENIED);
                u32 bank = in.r32();
                if (!in.ok || in.n - in.at != sizeof(CaptionGlyphs) ||
                    !session.user_table->publish_glyphs(bank, in.p + in.at))
                    return reply_status(conn, st::INVALID_PARAMETER);
                return reply_status(conn, st::SUCCESS);
            }
            if (op == Op::RegisterThemeHook) {
                u8 command = in.r8();
                if (!in.ok || command > 8) return reply_status(conn, st::INVALID_PARAMETER);
                if (command == 8) {
                    auto flags = in.r32();
                    if (!in.ok || in.at != in.n) return reply_status(conn, st::INVALID_PARAMETER);
                    if (!is_logon(conn.pid)) return reply_status(conn, st::ACCESS_DENIED);
                    session.theme_active = (flags & 1) != 0;
                    session.resolve_frame();
                    session.notify_theme(false, true);
                    return reply_status(conn, st::SUCCESS);
                }
                if (command <= 1 && is_logon(conn.pid)) {
                    // Registration precedes publication. Neither the hook nor
                    // the bitmap producer owns the session control section.
                    session.user_table->set_theme_hook(command == 1);
                    return reply_status(conn, st::SUCCESS);
                }
                bool active = command == 1;
                if (!session.theme_publisher && active) {
                    if (std::none_of(table.begin(), table.end(), [&](const auto& entry) {
                            return entry.second.producer == conn.pid;
                        })) return reply_status(conn, st::ACCESS_DENIED);
                    auto held = [&](std::u16string name, u64 size) -> std::shared_ptr<ServerSection> {
                        std::shared_ptr<Object> obj;
                        if (!ok(k.ns().resolve(name, true, true, obj)) || !obj || obj->type != ObjType::Section ||
                            !lookup_held(conn, ss.id_of(obj.get()), ObjType::Section, s)) return {};
                        auto section = std::static_pointer_cast<ServerSection>(obj);
                        if (section->image || !section->host_path.empty() || section->size < size ||
                            section->prot != PAGE_READWRITE) return {};
                        return section;
                    };
                    auto prefix = session_prefix(session.id) + u"\\Windows\\Theme";
                    auto control = held(prefix + u"Section", 0x414);
                    char16_t names[520];
                    if (!control || pread(control->fd, names, sizeof(names), 0) != sizeof(names) ||
                        !names[0] || !names[260] || names[519]) return reply_status(conn, st::INVALID_PARAMETER);
                    std::u16string name(names + 260);
                    if (!name.starts_with(prefix)) return reply_status(conn, st::INVALID_PARAMETER);
                    auto data = held(name, 8);
                    u32 flags;
                    if (!data || data == control || pread(data->fd, &flags, 4, 0) != 4 || !(flags & 1))
                        return reply_status(conn, st::INVALID_PARAMETER);
                    session.theme_initial = names[0];
                    session.theme_flags = flags;
                    session.theme_control = std::move(control);
                    session.theme_data = std::move(data);
                    session.theme_publisher = conn.pid;
                    session.theme_active = false;
                    session.theme_generation = 0;
                }
                if (session.theme_publisher != conn.pid) return reply_status(conn, st::ACCESS_DENIED);
                if (command == 7) {
                    auto accent = in.r32();
                    if (!in.ok || (accent > 0x1ffffff && accent != UINT32_MAX))
                        return reply_status(conn, st::INVALID_PARAMETER);
                    session.set_accent(accent == UINT32_MAX ? accent : accent & 0xffffff,
                                       accent != UINT32_MAX && (accent & 0x1000000));
                    return reply_status(conn, st::SUCCESS);
                }
                if (command >= 2) active = command != 4;
                else if (session.user_table->color_mode() == ColorMode::HighContrast) active = false;
                return reply_status(conn, session.switch_theme(active, int(command) - 2) ? st::SUCCESS : st::UNSUCCESSFUL);
            }
            BufOut out;
            if (op == Op::PublishSessionBitmap) {
                auto b = proto::get_bitmap(in);
                if (!in.ok || b.width <= 0 || !b.height || b.bpp != 32 || (b.offset & 3))
                    return reply_status(conn, st::INVALID_PARAMETER);
                auto obj = lookup_held(conn, b.section_id, ObjType::Section, s);
                if (!obj) return reply_status(conn, s);
                auto sec = std::static_pointer_cast<ServerSection>(obj);
                u64 stride = ((u64(b.width) * b.bpp + 31) / 32) * 4;
                u64 rows = b.height < 0 ? -i64(b.height) : b.height;
                if (sec->image || sec->fd < 0 || b.offset > sec->size || rows > (sec->size - b.offset) / stride)
                    return reply_status(conn, st::INVALID_PARAMETER);
                if (table.size() == 0x4000) return reply_status(conn, st::NO_MEMORY);
                u32 serial;
                u16 index;
                do {
                    serial = session.next_bitmap++;
                    index = 0xc000 | (serial & 0x3fff);
                } while (table.contains(index));
                u32 handle = ((serial >> 14) << 24) | 0x00850000 | index;
                table.emplace(index, NtSession::BitmapEntry{handle, conn.pid, b, std::move(sec)});
                out.w32(st::SUCCESS);
                out.w32(handle);
                return reply(conn, out);
            }
            u32 handle = in.r32();
            auto it = table.find(static_cast<u16>(handle));
            if (!in.ok || it == table.end() || it->second.handle != handle)
                return reply_status(conn, st::INVALID_HANDLE);
            auto& entry = it->second;
            if (op == Op::ClearSessionBitmap) {
                if (entry.producer != conn.pid) return reply_status(conn, st::ACCESS_DENIED);
                table.erase(it);
                return reply_status(conn, st::SUCCESS);
            }
            out.w32(st::SUCCESS);
            put_bitmap(out, entry.info);
            if (in.at == in.n) return reply(conn, out); // Validate an imported bitmap.

            // Cache hints can suppress an fd, never select one. Both the metadata
            // and the borrowed fd come from the same validated session entry.
            u64 expected = in.r64();
            if (!in.ok || (in.n - in.at) % sizeof(u64)) return reply_status(conn, st::INVALID_PARAMETER);
            if (expected && expected != entry.info.section_id) return reply_status(conn, st::INVALID_HANDLE);
            out.w64(entry.section->size);
            while (in.at < in.n) {
                if (in.r64() == entry.info.section_id) return reply(conn, out);
            }
            return reply(conn, out, entry.section->fd);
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
            s = resolve_name(conn.pid, name, flags & OBJ_CASE_INSENSITIVE, true, ex);
            // Permit a lookup miss, not creation. The loader opens and
            // checks the System32 image locally for a package caller.
            constexpr std::u16string_view known = u"\\KnownDlls\\";
            if (s == st::ACCESS_DENIED && !ex && name.starts_with(known) &&
                name.find(u'\\', known.size()) == name.npos) s = st::SUCCESS;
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
