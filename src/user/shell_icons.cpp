#include "message_internal.hpp"
#include "shell_view.hpp"
#include "cm_rpc.hpp"
#include "image.hpp"
#include "vm.hpp"
#include <algorithm>
#include <cstring>
#include <map>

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
struct Position {
    Point point;
    u32 dpi;
    char16_t name[260];
};
struct Layout {
    std::u16string bag;
    std::vector<Position> items;
    bool dirty = false;
    bool pending = false;
};
thread_local std::map<u64, Layout> layouts;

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
    Position position;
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
    auto& pos = api->position;
    Point point = pos.point;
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
    } else {
        if (!send(list, 0x1010, index, reinterpret_cast<u64>(&point))) return 0;
        Point original = point;
        pos.point = original;
        Item item{1, index, 0, 0, 0, 0, pos.name, 260, {}};
        send(list, 0x1073, index, reinterpret_cast<u64>(&item));
        api->capture(list);
        struct Message { u64 hwnd; u32 code, pad; u64 wp, lp; u32 time; Point pt; u32 extra; } msg;
        bool dropped = false;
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
                    break;
                }
                point.x = original.x + x - api->start.x;
                point.y = original.y + y - api->start.y;
                if (msg.code == 0x200) {
                    // Snapping each intermediate point can displace other items.
                    if (!grid && point.x >= 0 && point.y >= 0)
                        send(list, 0x1031, index, reinterpret_cast<u64>(&point));
                    continue;
                }
                dropped = true;
                break;
            }
            api->dispatch(&msg);
        }
        if (api->owner() == list) api->release();
        if (!dropped) {
            send(list, 0x1031, index, reinterpret_cast<u64>(&original));
            return 0;
        }
    }
    // COMCTL32 resolves occupied cells. Preserve the grid offset of the
    // starting icon and round the displacement, not the cursor location.
    if (!restoring && grid) {
        auto spacing = send(list, 0x1033, 0, 0);
        i32 cx = u16(spacing), cy = u16(spacing >> 16);
        if (cx && cy) {
            i32 dx = pos.point.x % cx, dy = pos.point.y % cy;
            point.x = dx + ((point.x - dx + cx/2) / cx) * cx;
            point.y = dy + ((point.y - dy + cy/2) / cy) * cy;
            if (point.x > api->width - cx/2) point.x -= cx;
            if (point.y > api->height - cy/2) point.y -= cy;
        }
    }
    if (point.x >= api->width || point.y >= api->height) return 0;
    if (point.x < 0) point.x = 0;
    if (point.y < 0) point.y = 0;
    send(list, 0x1031, index, reinterpret_cast<u64>(&point)); // LVM_SETITEMPOSITION32
    return send(list, 0x1010, index, reinterpret_cast<u64>(&pos.point));
}

u64 invoke(Call& c, const WindowInfo& list, const DragNotice* drag, size_t next, u64 result) {
    auto& vm = AddressSpace::get();
    auto rsp = c.rsp(), ptr = align_down(rsp - sizeof(Api), 16);
    if (!vm.writable(ptr, sizeof(Api))) return result;
    auto& api = *gp<Api>(ptr);
    api = {};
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
    if (!api.send || !api.capture || !api.owner || !api.release || !api.get || !api.dispatch || !api.quit) return result;
    api.width = list.width;
    api.height = list.height;
    if (drag) {
        api.start = drag->start;
        api.position.dpi = list.dpi;
    } else {
        auto& items = layouts.at(list.hwnd).items;
        if (next >= items.size()) return result;
        api.position = items[next++];
        auto& p = api.position;
        p.point.x = (i64(p.point.x)*list.dpi + p.dpi/2)/p.dpi;
        p.point.y = (i64(p.point.y)*list.dpi + p.dpi/2)/p.dpi;
    }
    auto entry = list;
    entry.proc = reinterpret_cast<u64>(place);
    c.reg(REG_RSP) = ptr;
    return call_window_proc(c, entry, drag ? drag->item : 0, ptr, !drag,
        [rsp, ptr, next, result, hwnd = list.hwnd](Call& end, u64 success) {
            end.reg(REG_RSP) = rsp;
            auto it = layouts.find(hwnd);
            if (it == layouts.end()) return result;
            auto& layout = it->second;
            if (next) {
                if (next < layout.items.size()) {
                    auto target = lookup(hwnd);
                    if (!target.error && target.window.tid == t_self->tid)
                        return invoke(end, target.window, nullptr, next, result);
                }
                return result;
            }
            if (!success || !AddressSpace::get().readable(ptr, sizeof(Api))) return result;
            const auto& p = gp<Api>(ptr)->position;
            if (!p.name[0] || p.name[259]) return result;
            auto found = std::find_if(layout.items.begin(), layout.items.end(), [&](const Position& old) {
                return std::u16string_view(old.name) == p.name;
            });
            if (found != layout.items.end()) *found = p;
            else if (layout.items.size() < 256) layout.items.push_back(p);
            layout.dirty = true;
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
                !(list.window.style & 0x103)) return invoke(c, list.window, &drag, 0, 0);
        }
    }
    return call_window_proc(c, view, 0x4e, wp, lp, [](Call&, u64 r) { return r; });
}

void attach_icons(u64 hwnd, const FolderFlags& folder) {
    auto& layout = layouts[hwnd];
    layout.bag = folder.bag;
    auto& data = folder.positions;
    if (data.empty() || data.size() % sizeof(Position) || data.size() > 256 * sizeof(Position)) return;
    layout.items.resize(data.size()/sizeof(Position));
    std::memcpy(layout.items.data(), data.data(), data.size());
    std::erase_if(layout.items, [](const Position& p) {
        return !p.name[0] || p.name[259] || p.dpi < 48 || p.dpi > 768 ||
               u32(p.point.x) > 65535 || u32(p.point.y) > 65535;
    });
    layout.pending = !layout.items.empty();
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
        auto begin = reinterpret_cast<const u8*>(layout.items.data());
        req.data.assign(begin, begin + sizeof(Position)*layout.items.size());
        cm::Reply reply;
        if (ok(cm::call(req, reply))) {
            layout.dirty = false;
            layout.bag = bag;
        }
    }
}
} // namespace nt::messages
