#include "message_internal.hpp"
#include "shell_view.hpp"
#include "cm_rpc.hpp"
#include "image.hpp"
#include "vm.hpp"
#include <algorithm>
#include <cstring>
#include <map>
#include "dir_notify.hpp"
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

namespace nt::messages {
namespace {
struct Point { i32 x, y; };
struct DragNotice {
    u64 list, id;
    i32 code, pad, item, subitem;
    u32 state, old, changed;
    Point start;
};
static_assert(offsetof(DragNotice, start) == 44);
struct LegacyPosition {
    Point point;
    u32 dpi;
    char16_t name[260];
};
struct Position {
    Point point;
    u32 dpi;
    char16_t name[260];
    u32 hidden_extension;
    u64 volume, id;
};
constexpr u32 format = 0x32434e49; // INC2
constexpr unsigned limit = 256;
static_assert(sizeof(LegacyPosition) == 532 && sizeof(Position) == 552);
struct Layout {
    std::u16string bag;
    std::vector<Position> items;
    std::vector<IconFile> files;
    std::u16string path;
    std::shared_ptr<DirectoryWatch> watch;
    bool dirty = false;
    bool pending = false;
};
thread_local std::map<u64, Layout> layouts;

std::u16string_view stem(const std::u16string& name) {
    auto dot = name.rfind(u'.');
    return std::u16string_view(name).substr(0, dot ? dot : name.size());
}

void identify(const Layout& layout, Position& pos) {
    std::u16string_view name(pos.name);
    const IconFile* match = nullptr;
    for (const auto& file : layout.files) {
        if (file.name != name && stem(file.name) != name) continue;
        if (match) return; // ambiguous display name
        match = &file;
    }
    if (match) {
        pos.volume = match->volume;
        pos.id = match->id;
        pos.hidden_extension = match->name != name;
    }
}

// Keep a bounded per-user history without paths or filenames. Only a
// matching volume, file ID and creation time may cross a folder boundary.
struct Placement {
    u64 volume, id, created;
    Point point;
    u32 dpi, hidden;
};

void transfer(Layout& layout, bool saving) {
    if (layout.files.empty()) return;
    cm::Request open;
    open.op = saving ? cm::Command::Create : cm::Command::Open;
    open.name = std::u16string(u"\\Registry\\User\\") + kCurrentUserSid + u"\\Software\\Ntemu";
    open.access = saving ? 3 : 1;
    cm::Reply key;
    if (!ok(cm::call(open, key))) return;
    cm::Request request;
    request.op = cm::Command::QueryValue;
    request.key = key.object;
    request.name = u"ShellIconLocations";
    cm::Reply reply;
    std::vector<Placement> records;
    if (ok(cm::call(request, reply)) && reply.values.size() == 1) {
        auto& value = reply.values.front();
        if (value.type == 3 && !value.data.empty() && value.data.size() <= limit*sizeof(Placement) &&
            value.data.size()%sizeof(Placement) == 0) {
            records.resize(value.data.size()/sizeof(Placement));
            std::memcpy(records.data(), value.data.data(), value.data.size());
        }
    }
    for (auto& file : layout.files) {
        if (!file.created || !file.id) continue;
        auto same = [&](const auto& entry) { return entry.volume == file.volume && entry.id == file.id; };
        auto pos = std::find_if(layout.items.begin(), layout.items.end(), same);
        if (saving) {
            if (pos == layout.items.end()) continue;
            std::erase_if(records, same);
            records.push_back({file.volume, file.id, file.created, pos->point, pos->dpi, pos->hidden_extension});
            continue;
        }
        auto record = std::find_if(records.begin(), records.end(), same);
        if (record == records.end() || record->created != file.created || record->dpi < 48 || record->dpi > 768 ||
            u32(record->point.x) > 65535 || u32(record->point.y) > 65535) continue;
        if (pos == layout.items.end()) {
            if (layout.items.size() == limit) continue;
            layout.items.emplace_back();
            pos = layout.items.end()-1;
        }
        *pos = {record->point, record->dpi, {}, record->hidden, file.volume, file.id};
    }
    if (saving && !records.empty()) {
        if (records.size() > limit) records.erase(records.begin(), records.end()-limit);
        request.op = cm::Command::SetValue;
        request.type = 3;
        request.data.resize(records.size()*sizeof(Placement));
        std::memcpy(request.data.data(), records.data(), request.data.size());
        cm::call(request, reply);
    }
    client().release_object(key.object);
}

struct Member {
    u32 index;
    Point original;
    Position pos;
};
struct Api {
    using Send = u64 (__attribute__((ms_abi)) *)(u64, u32, u64, u64);
    using Capture = u64 (__attribute__((ms_abi)) *)(u64);
    using Get = u64 (__attribute__((ms_abi)) *)();
    using Message = i32 (__attribute__((ms_abi)) *)(void*, u64, u32, u32);
    using Dispatch = u64 (__attribute__((ms_abi)) *)(void*);
    using Quit = void (__attribute__((ms_abi)) *)(i32);
    Send send;
    Capture capture;
    Get owner, release;
    Message get;
    Dispatch dispatch;
    Quit quit;
    Point start;
    i32 width, height;
    bool manual, external;
    Point drop;
    u32 modifiers;
    u32 count;
    Member members[limit];
};

// Run under USER32's callback on the guest stack. COMCTL32 has already
// handled selection and the drag threshold before sending LVN_BEGINDRAG.
__attribute__((ms_abi, no_stack_protector))
u64 place(u64 list, u32 index, Api* api, u64 restoring) {
    struct Item {
        u32 mask, index, sub, state, state_mask, pad;
        char16_t* text;
        i32 capacity;
        u32 extra[15];
    };
    auto send = api->send;
    auto& pos = api->members[0].pos;
    bool grid = send(list, 0x1037, 0, 0) & 0x80000;
    if (restoring) {
        u32 count = send(list, 0x1004, 0, 0);
        char16_t text[260];
        for (index = 0; index < count; ++index) {
            Item item{1, index, 0, 0, 0, 0, text, 260, {}};
            auto n = send(list, 0x1073, index, reinterpret_cast<u64>(&item));
            if (!n || n >= 260 || pos.name[n]) continue;
            unsigned i = 0;
            while (i < n && text[i] == pos.name[i]) ++i;
            if (i == n) break;
        }
        if (index == count) return 0;
        if (pos.point.x >= api->width || pos.point.y >= api->height) return 0;
        send(list, 0x1031, index, reinterpret_cast<u64>(&pos.point));
        return 1;
    }
    // Snapshot the whole selection before taking capture. Index zero in
    // this array is always the grabbed item, not the first selected row.
    api->count = 1;
    api->members[0].index = index;
    if (send(list, 0x102c, index, 2) & 2) { // LVM_GETITEMSTATE, LVIS_SELECTED
        i32 last = -1;
        for (;;) {
            i32 row = send(list, 0x100c, last, 2); // LVM_GETNEXTITEM, LVNI_SELECTED
            if (row <= last) break;
            last = row;
            if (u32(row) == index) continue;
            if (api->count == limit) return 0;
            api->members[api->count++].index = row;
        }
    }
    i32 left = 0, top = 0, right = 0, bottom = 0;
    for (unsigned i = 0; i < api->count; ++i) {
        auto& member = api->members[i];
        if (api->manual && !send(list, 0x1010, member.index, reinterpret_cast<u64>(&member.original))) return 0;
        Item item{1, member.index, 0, 0, 0, 0, member.pos.name, 260, {}};
        send(list, 0x1073, member.index, reinterpret_cast<u64>(&item));
        auto [x, y] = member.original;
        if (!i || x < left) left = x;
        if (!i || y < top) top = y;
        if (!i || x > right) right = x;
        if (!i || y > bottom) bottom = y;
    }
    auto spacing = send(list, 0x1033, 0, 0);
    i32 cx = grid && api->manual ? u16(spacing) : 1, cy = grid && api->manual ? u16(spacing >> 16) : 1;
    if (!cx || !cy) return 0;
    bool dropped = false;
    {
        api->capture(list);
        struct Message { u64 hwnd; u32 code, pad; u64 wp, lp; u32 time; Point pt; u32 extra; } msg;
        while (api->owner() == list) {
            auto status = api->get(&msg, 0, 0, 0);
            if (status <= 0) {
                if (!status) api->quit(msg.wp);
                break;
            }
            if (msg.code == 0x1f || (msg.code == 0x100 && msg.wp == 27)) break;
            if (msg.hwnd == list && (msg.code == 0x200 || msg.code == 0x202)) {
                if (api->owner() != list) break;
                i32 x = i16(msg.lp), y = i16(msg.lp >> 16);
                if (x < 0 || y < 0 || x >= api->width || y >= api->height) {
                    if (msg.code == 0x200) continue;
                    api->drop = msg.pt;
                    api->modifiers = msg.wp;
                    api->external = true;
                    break;
                }
                if (!api->manual) {
                    if (msg.code == 0x202) break;
                    continue;
                }
                if (grid && msg.code == 0x200) continue;
                // Clamp a single delta in whole grid steps, including for
                // negative moves. Never clamp each member independently.
                i32 dx = x - api->start.x, dy = y - api->start.y;
                dx = (dx + (dx < 0 ? -cx/2 : cx/2)) / cx;
                dy = (dy + (dy < 0 ? -cy/2 : cy/2)) / cy;
                if (dx < -left/cx) dx = -left/cx;
                if (dy < -top/cy) dy = -top/cy;
                if (dx > (api->width-1-right)/cx) dx = (api->width-1-right)/cx;
                if (dy > (api->height-1-bottom)/cy) dy = (api->height-1-bottom)/cy;
                for (unsigned i = 0; i < api->count; ++i) {
                    auto& m = api->members[i];
                    m.pos.point = {m.original.x + dx*cx, m.original.y + dy*cy};
                    send(list, 0x1031, m.index, reinterpret_cast<u64>(&m.pos.point));
                }
                if (msg.code == 0x200) continue;
                dropped = true;
                break;
            }
            api->dispatch(&msg);
        }
        if (api->owner() == list) api->release();
    }
    for (unsigned i = 0; api->manual && i < api->count; ++i) {
        auto& m = api->members[i];
        if (dropped) send(list, 0x1010, m.index, reinterpret_cast<u64>(&m.pos.point));
        else send(list, 0x1031, m.index, reinterpret_cast<u64>(&m.original));
    }
    return api->external ? 2 : dropped;
}

u64 invoke(Call& c, const WindowInfo& list, const DragNotice* drag, size_t next, u64 result) {
    auto& vm = AddressSpace::get();
    // Keep selection snapshots off the guest stack, including nested restores.
    auto rsp = c.rsp();
    u64 ptr = 0, size = sizeof(Api);
    if (!drag && next >= layouts.at(list.hwnd).items.size()) return result;
    if (!ok(vm.allocate(ptr, size, 0x3000, 4))) return result;
    auto& api = *gp<Api>(ptr);
    for (const auto& section : vm.sections()) {
        if (!section->image || !upcase(section->nt_path).ends_with(u"\\SYSTEM32\\USER32.DLL") ||
            vm.section_at(section->mapped_base) != section) continue;
        auto base = section->mapped_base;
        api.send = reinterpret_cast<Api::Send>(pe_export(base, "SendMessageW"));
        api.capture = reinterpret_cast<Api::Capture>(pe_export(base, "SetCapture"));
        api.owner = reinterpret_cast<Api::Get>(pe_export(base, "GetCapture"));
        api.release = reinterpret_cast<Api::Get>(pe_export(base, "ReleaseCapture"));
        api.get = reinterpret_cast<Api::Message>(pe_export(base, "GetMessageW"));
        api.dispatch = reinterpret_cast<Api::Dispatch>(pe_export(base, "DispatchMessageW"));
        api.quit = reinterpret_cast<Api::Quit>(pe_export(base, "PostQuitMessage"));
        break;
    }
    if (!api.send || !api.capture || !api.owner || !api.release || !api.get || !api.dispatch || !api.quit) {
        size = 0;
        vm.free(ptr, size, 0x8000);
        return result;
    }
    api.width = list.width;
    api.height = list.height;
    api.manual = !(list.style & 0x103);
    if (drag) {
        api.start = drag->start;
    } else {
        auto& items = layouts.at(list.hwnd).items;
        auto& p = api.members[0].pos;
        p = items[next++];
        p.point.x = (i64(p.point.x)*list.dpi + p.dpi/2)/p.dpi;
        p.point.y = (i64(p.point.y)*list.dpi + p.dpi/2)/p.dpi;
    }
    auto entry = list;
    entry.proc = reinterpret_cast<u64>(place);
    return call_window_proc(c, entry, drag ? drag->item : 0, ptr, !drag,
        [rsp, ptr, next, result, hwnd = list.hwnd, dpi = list.dpi](Call& end, u64 success) {
            end.reg(REG_RSP) = rsp;
            auto it = layouts.find(hwnd);
            if (next) {
                u64 base = ptr, size = 0;
                AddressSpace::get().free(base, size, 0x8000);
                if (it == layouts.end()) return result;
                auto& layout = it->second;
                if (next < layout.items.size()) {
                    auto target = lookup(hwnd);
                    if (!target.error && target.window.tid == t_self->tid)
                        return invoke(end, target.window, nullptr, next, result);
                }
                return result;
            }
            auto& vm = AddressSpace::get();
            if (success == 2 && it != layouts.end() && vm.readable(ptr, sizeof(Api))) {
                auto& snapshot = *gp<Api>(ptr);
                auto point = snapshot.drop;
                bool copy = snapshot.modifiers & 8;
                auto& layout = it->second;
                std::vector<std::u16string> names;
                for (unsigned i = 0; i < std::min(snapshot.count, limit); ++i) {
                    auto p = snapshot.members[i].pos;
                    if (!p.name[0] || p.name[259]) break;
                    identify(layout, p);
                    auto file = std::find_if(layout.files.begin(), layout.files.end(), [&](auto& f) {
                        return f.volume == p.volume && f.id == p.id && f.name.size() < 260;
                    });
                    if (file == layout.files.end() || !layout.watch) break;
                    struct stat info{};
                    auto name = narrow(file->name);
                    if (::fstatat(layout.watch->retained, name.c_str(), &info, AT_SYMLINK_NOFOLLOW) ||
                        !S_ISREG(info.st_mode) || info.st_dev != file->volume || info.st_ino != file->id) break;
                    names.push_back(file->name);
                }
                bool complete = names.size() == snapshot.count;
                u64 base = ptr, size = 0;
                vm.free(base, size, 0x8000);
                auto source = lookup(hwnd);
                if (source.error || !complete) return result;
                return drop_files(end, source.window, layout.path, names, point.x, point.y, copy);
            }
            if (success && it != layouts.end() && vm.readable(ptr, sizeof(Api))) {
                auto& layout = it->second;
                auto& snapshot = *gp<Api>(ptr);
                for (unsigned i = 0; i < std::min(snapshot.count, limit); ++i) {
                    auto p = snapshot.members[i].pos;
                    if (!p.name[0] || p.name[259]) continue;
                    p.dpi = dpi;
                    identify(layout, p);
                    auto found = std::find_if(layout.items.begin(), layout.items.end(), [&](const Position& old) {
                        if (old.id && p.id) return old.id == p.id && old.volume == p.volume;
                        return std::u16string_view(old.name) == p.name;
                    });
                    if (found != layout.items.end()) *found = p;
                    else if (layout.items.size() < limit) layout.items.push_back(p);
                    layout.dirty = true;
                }
                transfer(layout, true);
            }
            u64 base = ptr, size = 0;
            vm.free(base, size, 0x8000);
            return result;
        });
}
} // namespace

u64 icon_drag(Call& c, const WindowInfo& view, u64 wp, u64 lp) {
    auto& vm = AddressSpace::get();
    if (vm.readable(lp, sizeof(DragNotice))) {
        auto drag = *gp<DragNotice>(lp);
        if (drag.code == -109 && drag.item >= 0 && layouts.contains(drag.list)) {
            auto list = lookup(drag.list);
            if (!list.error && list.window.parent == view.hwnd && list.window.tid == t_self->tid &&
                (!(list.window.style & 0x103) || !layouts.at(drag.list).path.empty()))
                return invoke(c, list.window, &drag, 0, 0);
        }
    }
    return call_window_proc(c, view, 0x4e, wp, lp, [](Call&, u64 r) { return r; });
}

void icons_reflowed(u64 hwnd) {
    auto it = layouts.find(hwnd);
    if (it != layouts.end() && !it->second.items.empty()) it->second.pending = true;
}

static void reconcile(Layout& layout);

void attach_icons(u64 hwnd, FolderFlags& folder) {
    auto& layout = layouts[hwnd];
    layout.bag = folder.bag;
    layout.files = std::move(folder.files);
    layout.watch = std::move(folder.watch);
    if (layout.watch && layout.watch->fd >= 0) {
        char path[4096];
        auto link = "/proc/self/fd/" + std::to_string(layout.watch->retained);
        auto length = ::readlink(link.c_str(), path, sizeof(path));
        if (length > 0 && size_t(length) < sizeof(path)) {
            layout.path = host_to_dos(std::string(path, length));
            WindowRequest target{WindowOp::SetDropFolder};
            target.window.hwnd = hwnd;
            target.name = layout.path;
            client().window(target);
        }
        QueueRequest timer{QueueOp::SetTimer};
        timer.flags = 1;
        timer.msg.hwnd = hwnd;
        timer.msg.wparam = folder_timer;
        timer.first = 200;
        client().user_queue(timer);
    }
    auto& data = folder.positions;
    if (data.size() < sizeof(u32)) return reconcile(layout);
    u32 header;
    std::memcpy(&header, data.data(), sizeof(header));
    if (header == format) {
        auto bytes = data.size() - sizeof(header);
        if (!bytes || bytes % sizeof(Position) || bytes > limit * sizeof(Position)) return;
        layout.items.resize(bytes/sizeof(Position));
        std::memcpy(layout.items.data(), data.data() + sizeof(header), bytes);
    } else {
        if (data.size() % sizeof(LegacyPosition) || data.size() > limit * sizeof(LegacyPosition)) return;
        layout.items.resize(data.size()/sizeof(LegacyPosition));
        for (size_t i = 0; i < layout.items.size(); ++i)
            std::memcpy(&layout.items[i], data.data() + i*sizeof(LegacyPosition), sizeof(LegacyPosition));
    }
    reconcile(layout);
}

static void reconcile(Layout& layout) {
    transfer(layout, false);
    std::erase_if(layout.items, [&](Position& p) {
        if (p.id && (layout.watch || !layout.files.empty())) {
            auto match = std::find_if(layout.files.begin(), layout.files.end(), [&](const IconFile& f) {
                return f.volume == p.volume && f.id == p.id;
            });
            if (match == layout.files.end()) return true;
            auto name = p.hidden_extension ? stem(match->name) : std::u16string_view(match->name);
            if (name.size() >= 260) return true;
            std::copy(name.begin(), name.end(), p.name);
            p.name[name.size()] = 0;
        }
        return !p.name[0] || p.name[259] || p.dpi < 48 || p.dpi > 768 ||
               u32(p.point.x) > 65535 || u32(p.point.y) > 65535;
    });
    layout.pending = !layout.items.empty();
}

bool watches_folder(u64 hwnd) { return layouts.contains(hwnd); }

bool folder_changed(u64 hwnd) {
    auto it = layouts.find(hwnd);
    if (it == layouts.end() || !it->second.watch) return false;
    auto& layout = it->second;
    alignas(8) u8 changes[16384];
    u32 used = 0;
    auto status = layout.watch->collect(reinterpret_cast<u64>(changes), sizeof(changes), 1, used);
    if (status == st::NOTIFY_ENUM_DIR) return true;
    if (!used || !ok(status)) return false;
    for (u32 offset = 0; offset < used;) {
        u32 header[3];
        std::memcpy(header, changes + offset, sizeof(header));
        std::u16string name(reinterpret_cast<char16_t*>(changes + offset + 12), header[2]/2);
        std::erase_if(layout.files, [&](const IconFile& f) { return f.name == name; });
        if (header[1] == 1 || header[1] == 5) {
            auto path = narrow(name);
            int dir = layout.watch->retained;
            struct stat sb{};
            struct statx sx{};
            if (!::fstatat(dir, path.c_str(), &sb, AT_SYMLINK_NOFOLLOW) && layout.files.size() < 4096) {
                bool have = !::statx(dir, path.c_str(), AT_SYMLINK_NOFOLLOW, STATX_BTIME, &sx);
                auto info = basic_with_statx(sb, have ? &sx : nullptr);
                layout.files.push_back({std::move(name), sb.st_dev, sb.st_ino, info.CreationTime});
            }
        }
        if (!header[0]) break;
        offset += header[0];
    }
    reconcile(layout);
    return true;
}

void forget_icons(u64 hwnd) { layouts.erase(hwnd); }

u64 restore_icons(Call& c, u64 hwnd, u64 result) {
    auto it = layouts.find(hwnd);
    if (it == layouts.end() || !it->second.pending) return result;
    auto list = lookup(hwnd);
    if (list.error || list.window.tid != t_self->tid || (list.window.style & 0x103)) return result;
    it->second.pending = false;
    return invoke(c, list.window, nullptr, 0, result);
}

void save_icons(const std::u16string& bag, u64 object) {
    for (auto& [hwnd, layout] : layouts) {
        if (!layout.dirty || (!layout.bag.empty() && layout.bag != bag)) continue;
        if (layout.bag.empty() && layouts.size() != 1) continue;
        cm::Request req;
        req.op = cm::Command::SetValue;
        req.key = object;
        req.type = 3;
        req.name = u"NtemuIconPositions";
        auto bytes = sizeof(Position)*layout.items.size();
        req.data.resize(sizeof(format) + bytes);
        std::memcpy(req.data.data(), &format, sizeof(format));
        std::memcpy(req.data.data() + sizeof(format), layout.items.data(), bytes);
        cm::Reply reply;
        if (ok(cm::call(req, reply))) {
            layout.dirty = false;
            layout.bag = bag;
        }
    }
}
} // namespace nt::messages
