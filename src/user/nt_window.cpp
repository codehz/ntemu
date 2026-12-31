#include "boot.hpp"
#include "abi/environment.hpp"
#include "dpi.hpp"
#include "frame_geometry.hpp"
#include <map>
#include <set>
#include "window_call.hpp"
#include "window_class.hpp"
#include "menu.hpp"
#include "menu_layout.hpp"
#include "position.hpp"
#include "user/user_view.hpp"
#include "abi/user_shared.hpp"
#include "kernel_client.hpp"
#include "vm.hpp"
#include "image.hpp"
#include "log.hpp"

namespace nt {
namespace {
constexpr u32 wm_create = 1, wm_nccreate = 0x81;

// Keep registration alive through the last callback, including destruction
// initiated from inside WM_CREATE. Only the owner thread runs the procedure.
struct LiveWindow {
    std::shared_ptr<WindowClass> cls;
    u64 extra = 0;
    u64 activation_context = 0;
    ~LiveWindow() {
        u64 size = 0;
        if (extra) AddressSpace::get().free(extra, size, MEM_RELEASE);
    }
};
thread_local std::map<u64, LiveWindow> live_classes;

u64 fail(u32 error) {
    *gp<u32>(t_self->teb + teb::LastErrorValue) = error;
    return 0;
}

struct CreateStruct {
    u64 params, instance, menu, parent;
    i32 height, width, y, x;
    u32 style, padding;
    u64 name, class_name;
    u32 exstyle, reserved;
};
static_assert(sizeof(CreateStruct) == 0x50 && offsetof(CreateStruct, name) == 0x38);

// Win32k LARGE_STRING lengths are byte counts, not UNICODE_STRING's USHORTs.
bool read_string(u64 address, std::u16string& text, u64& ptr, u32 limit, bool* ansi = nullptr) {
    struct LargeString { u32 length, capacity; u64 data; };
    auto& vm = AddressSpace::get();
    if (!address) return true;
    if (!vm.readable(address, sizeof(LargeString))) return false;
    auto s = *gp<LargeString>(address);
    bool bytes = s.capacity >> 31;
    if (s.length > (s.capacity & 0x7fffffff) ||
        (bytes ? (!ansi || s.length > limit) : ((s.length & 1) || s.length > limit * 2))) return false;
    if (ansi) *ansi = bytes;
    ptr = s.data;
    if (!s.length) return true;
    if (!vm.readable(s.data, s.length)) return false;
    if (bytes) text.assign(gp<const unsigned char>(s.data), gp<const unsigned char>(s.data) + s.length);
    else text.assign(gp<const char16_t>(s.data), s.length / 2);
    return true;
}

u64 forget(u64 hwnd) {
    WindowRequest r{WindowOp::Destroy};
    r.window.hwnd = hwnd;
    auto result = client().window(r);
    release_control_state(hwnd);
    forget_system_menu(hwnd);
    live_classes.erase(hwnd);
    return result.error ? fail(result.error) : 1;
}

thread_local std::set<u64> destroying;

// Visit children after WM_DESTROY and retire each handle only after its
// WM_NCDESTROY. Each step resumes on the original syscall's guest stack.
struct Destruction {
    enum Phase { Begin, Children, NonClient, Release };
    struct Step { u64 hwnd; Phase phase; };
    std::vector<Step> work;
    u64 result;
};

u64 advance(Call& c, const std::shared_ptr<Destruction>& state) {
    while (!state->work.empty()) {
        auto [hwnd, phase] = state->work.back();
        state->work.pop_back();
        if (!live_classes.contains(hwnd)) continue;
        if (phase == Destruction::Release) {
            destroying.erase(hwnd);
            auto context = live_classes.at(hwnd).activation_context;
            forget(hwnd);
            // USER32 transferred a reference with the successful creation.
            // Release it in guest mode, after the last WM_NCDESTROY callback.
            if (context && context < 0x800000000000ull) {
                WindowInfo entry{};
                entry.hwnd = context;
                entry.pid = process().pid;
                entry.tid = t_self->tid;
                entry.proc = pe_export(g_ntdll.base, "RtlReleaseActivationContext");
                return call_window_proc(c, entry, 0, 0, 0,
                    [state](Call& next, u64) { return advance(next, state); });
            }
            continue;
        }
        if (phase == Destruction::Children) {
            state->work.push_back({hwnd, Destruction::NonClient});
            WindowRequest r{WindowOp::Children};
            r.flags = 1; // Include owned popups in the destruction walk.
            r.window.hwnd = hwnd;
            auto children = client().window(r).handles;
            for (auto it = children.rbegin(); it != children.rend(); ++it)
                state->work.push_back({*it, Destruction::Begin});
            continue;
        }
        if (phase == Destruction::Begin && !destroying.insert(hwnd).second) continue;
        const bool nc = phase == Destruction::NonClient;
        state->work.push_back({hwnd, nc ? Destruction::Release : Destruction::Children});
        WindowRequest r{WindowOp::Lookup};
        r.window.hwnd = hwnd;
        auto w = client().window(r);
        if (w.error) continue;
        return call_window_proc(c, w.window, nc ? 0x82 : 2, 0, 0,
                                [state](Call& next, u64) { return advance(next, state); });
    }
    return state->result;
}

u64 retire(Call& c, u64 hwnd, bool created, u64 result) {
    auto state = std::make_shared<Destruction>();
    if (!created) destroying.insert(hwnd);
    state->work.push_back({hwnd, created ? Destruction::Begin : Destruction::Children});
    state->result = result;
    return advance(c, state);
}

u64 create_window(Call& c, u64 loaded_menu = 0) {
    WindowRequest request{WindowOp::Create};
    auto& w = request.window;
    u64 class_ptr = c.arg(1), title_ptr = 0;
    u32 atom = 0;
    if (class_ptr <= 0xffff) atom = class_ptr;
    else if (!read_string(c.arg(1), w.class_name, class_ptr, 255)) return fail(87);
    // Keep the API argument in CREATESTRUCT, but look up the versioned
    // class supplied by USER32. A miss drives its lazy registration loop.
    u64 resolved = c.arg(2);
    if (resolved && resolved <= 0xffff) atom = resolved;
    else if (resolved) {
        atom = 0;
        if (!read_string(resolved, w.class_name, resolved, 255)) return fail(87);
    }
    bool ansi_title = false;
    if (!read_string(c.arg(3), w.title, title_ptr, 28000, &ansi_title)) return fail(87);
    w.instance = c.arg(11);
    auto cls = find_window_class(w.class_name, atom, w.instance);
    if (!cls) {
        LOG_TRACE("[window] unknown class '%s' atom=%x", narrow(w.class_name).c_str(), atom);
        return fail(1407);
    }
    w.class_name = cls->name;
    w.atom = cls->atom;
    w.activation_context = c.arg(16);
    w.common_control = cls->common_control;
    w.proc = cls->proc;
    // ComboLBox has its own class thunk, but shares ListBox's tagWND FNID.
    w.fnid = cls->fnid == 0x2a3 ? 0x2a6 : cls->fnid;
    w.class_style = cls->style;
    w.class_instance = cls->instance;
    w.class_small_icon = cls->small_icon;
    w.class_large_icon = cls->icon;
    w.class_cursor = cls->cursor;
    w.class_background = cls->background;
    w.class_menu = cls->menu_wide <= 0xffff ? cls->menu_wide : 0;
    w.class_extra = cls->class_extra;
    w.window_extra = cls->extra_bytes;
    w.style = c.arg32(4);
    // The low word of USER32's expected Windows version gates the edge
    // on fixed captions for applications targeting versions before 4.0.
    w.exstyle = window_edge_style(w.style, c.arg32(0), u16(c.arg32(14)) >= 0x400);
    w.x = c.arg32(5);
    w.y = c.arg32(6);
    w.width = c.arg32(7);
    w.height = c.arg32(8);
    w.parent = c.arg(9);
    w.menu = loaded_menu ? loaded_menu : c.arg(10);
    if (!w.menu && cls->menu_wide && (w.style & 0xc0000000u) != 0x40000000u) {
        return load_menu_resource(c, cls->instance, cls->menu_wide, [](Call& next, u64 handle) -> u64 {
            return handle ? create_window(next, handle) : 0;
        });
    }
    if (has_menu(w)) {
        if (!valid_menu(w.menu)) return fail(1401);
        // resolve_initial_bounds runs before the server creates the window;
        // the server re-derives this from the request's own width and DPI.
        auto shared = user_view();
        auto& menu = shared->menus[u16(w.menu)];
        auto items = reinterpret_cast<const UserMenuItem*>(reinterpret_cast<const u8*>(shared) + menu.items);
        auto frame = frame_insets(w.style, w.exstyle, current_dpi());
        int available = w.width - frame.left - frame.right;
        u32 rows = menu.count ? 1 : 0;
        int x = 0;
        for (u32 i = 0; i < menu.count; ++i) {
            int width = frame_px(menu_tab_width(items[i].caption_width), current_dpi());
            if (i && menu_new_line(x, width, available, items[i].type)) {
                ++rows;
                x = 0;
            }
            x += width;
        }
        w.menu_rows = rows ? rows : 1;
    }
    w.dpi_context = current_dpi_context();
    w.dpi = current_dpi();
    if (auto error = resolve_initial_bounds(w)) return fail(error);
    request.flags = cls->extra_bytes;
    const auto rsp = c.rsp();
    u64 top = rsp;
    if (ansi_title && title_ptr) {
        auto bytes = (w.title.size() + 1) * sizeof(char16_t);
        top -= bytes;
        if (!AddressSpace::get().writable(top, bytes)) return fail(1001);
        std::memcpy(gp<void>(top), w.title.c_str(), bytes);
        title_ptr = top;
    }
    u64 cs = align_down(top - sizeof(CreateStruct), 16);
    if (!AddressSpace::get().writable(cs, sizeof(CreateStruct))) return fail(1001);
    *gp<CreateStruct>(cs) = {c.arg(12), w.instance, w.menu, w.parent, w.height, w.width, w.y, w.x,
                             w.style, 0, title_ptr, class_ptr, w.exstyle, 0};
    // cbWndExtra belongs to the class, including application and common
    // controls without a USER32 fnid. Publish the client mapping before
    // WM_NCCREATE and keep it alive through WM_NCDESTROY.
    LiveWindow pending;
    if (cls->extra_bytes > 4096) return fail(8);
    const auto extra_size = window_extra_size(cls->extra_bytes);
    u64 bytes = extra_size;
    if (!ok(AddressSpace::get().allocate(pending.extra, bytes, MEM_RESERVE | MEM_COMMIT,
                                         PAGE_READWRITE))) return fail(8);
    request.value = pending.extra;
    auto result = client().window(request);
    if (result.error) return fail(result.error);
    lock_process_dpi();
    const u64 hwnd = result.window.hwnd;
    // The callback uses a client pointer, unlike GetScrollPos's desktop offset.
    auto internal = gp<WindowExtraInternal>(pending.extra + extra_size - sizeof(WindowExtraInternal));
    internal->scroll = reinterpret_cast<u64>(&user_view()->scrolls[u16(hwnd)]);
    auto& live = live_classes[hwnd];
    live.cls = std::move(cls);
    live.activation_context = w.activation_context;
    live.extra = pending.extra;
    pending.extra = 0;
    LOG_TRACE("[window] creating %llx class=%s parent=%llx", (unsigned long long)hwnd,
              narrow(w.class_name).c_str(), (unsigned long long)w.parent);
    c.reg(REG_RSP) = cs;
    return call_window_proc(c, result.window, wm_nccreate, 0, cs, [hwnd, cs, rsp](Call& c, u64 accepted) -> u64 {
        if (accepted && live_classes.contains(hwnd)) {
            WindowRequest lookup{WindowOp::Lookup};
            lookup.window.hwnd = hwnd;
            auto current = client().window(lookup);
            if (!current.error) {
                bool child = current.window.parent && current.window.parent != ~2ull;
                return call_window_proc(c, current.window, wm_create, 0, cs, [hwnd, rsp, child](Call& c, u64 value) -> u64 {
                    c.reg(REG_RSP) = rsp;
                    if (!live_classes.contains(hwnd)) return 0;
                    if (value != UINT64_MAX) {
                        WindowRequest ready{WindowOp::Ready};
                        ready.window.hwnd = hwnd;
                        client().window(ready);
                        LOG_TRACE("[window] ready %llx", (unsigned long long)hwnd);
                        auto finish = [hwnd](Call&, u64) -> u64 {
                            return live_classes.contains(hwnd) ? hwnd : 0;
                        };
                        // Child controls receive their initial WM_SIZE even when
                        // the parent never changes their template dimensions.
                        auto size_child = [hwnd, finish](Call& c, u64) -> u64 {
                            WindowRequest lookup{WindowOp::Lookup};
                            lookup.window.hwnd = hwnd;
                            auto target = client().window(lookup);
                            if (target.error) return 0;
                            auto& w = target.window;
                            auto f = frame_insets(w);
                            u32 size = u16(std::max(0, w.width - f.left - f.right)) |
                                       (u32(std::max(0, w.height - f.top - f.bottom)) << 16);
                            return call_window_proc(c, w, 5, 0, size, finish);
                        };
                        auto& cls = *live_classes.at(hwnd).cls;
                        if (cls.fnid == 0x2a5 || (cls.atom == 0xc001 && cls.common_control)) {
                            WindowRequest lookup{WindowOp::Lookup};
                            lookup.window.hwnd = hwnd;
                            auto target = client().window(lookup);
                            if (target.error) return 0;
                            return call_window_proc(c, target.window, 0x30, control_font(), 0, size_child);
                        }
                        if (child) return size_child(c, 0);
                        return finish(c, 0);
                    }
                    LOG_TRACE("[window] rejected %llx WM_CREATE", (unsigned long long)hwnd);
                    return retire(c, hwnd, true, 0);
                });
            }
        }
        LOG_TRACE("[window] rejected %llx WM_NCCREATE", (unsigned long long)hwnd);
        c.reg(REG_RSP) = rsp;
        return live_classes.contains(hwnd) ? retire(c, hwnd, false, 0) : 0;
    });
}

NTSYS(NtUserCreateWindowEx) { return create_window(c); }

NTSYS(NtUserGetClassIcoCur) {
    WindowRequest request{WindowOp::Lookup};
    request.window.hwnd = c.arg(0);
    auto result = client().window(request);
    if (result.error) return fail(result.error);
    switch (static_cast<i32>(c.arg32(1))) {
    case -12: return result.window.class_cursor;
    case -14: return result.window.class_large_icon;
    case -34: return result.window.class_small_icon;
    default: return fail(1413); // ERROR_INVALID_INDEX
    }
}

NTSYS(NtUserSetDialogPointer) {
    auto it = live_classes.find(c.arg(0));
    if (it == live_classes.end() || !it->second.extra || it->second.cls->extra_bytes < 30) return fail(1400);
    if (!AddressSpace::get().writable(it->second.extra + 8, sizeof(u64))) return fail(998);
    WindowRequest req{WindowOp::SetDialog};
    req.window.hwnd = c.arg(0);
    req.value = c.arg(1);
    auto reply = client().window(req);
    if (reply.error) return fail(reply.error);
    *gp<u64>(it->second.extra + 8) = req.value;
    return 1;
}

}  // namespace

void publish_control_bytes(u64 hwnd, u32 offset, u32 size, u64 value) {
    auto it = live_classes.find(hwnd);
    if (it == live_classes.end() || !it->second.extra || u64(offset) + size > it->second.cls->extra_bytes) return;
    auto addr = it->second.extra + offset;
    if (AddressSpace::get().writable(addr, size)) std::memcpy(gp<void>(addr), &value, size);
}

u64 destroy_window(Call& c, u64 hwnd) {
    if (!live_classes.contains(hwnd)) {
        WindowRequest request{WindowOp::Lookup};
        request.window.hwnd = hwnd;
        return fail(client().window(request).error ? 1400 : 5);
    }
    return retire(c, hwnd, true, 1);
}

NTSYS(NtUserDestroyWindow) { return destroy_window(c, c.arg(0)); }

}  // namespace nt
