#include "dpi.hpp"
#include "frame_geometry.hpp"
#include <map>
#include <set>
#include "window_call.hpp"
#include "window_class.hpp"
#include "menu.hpp"
#include "position.hpp"
#include "callback.hpp"
#include "csr.hpp"
#include "user_table.hpp"
#include "kernel_client.hpp"
#include "vm.hpp"
#include "image.hpp"
#include "class_atoms.hpp"
#include "theme_paint.hpp"
#include "system_colors.hpp"
#include "log.hpp"
#include "shell_view.hpp"

namespace nt {
namespace {
constexpr u32 wm_create = 1, wm_nccreate = 0x81;

// Keep registration alive through the last callback, including destruction
// initiated from inside WM_CREATE. Only the owner thread runs the procedure.
struct LiveWindow {
    std::shared_ptr<WindowClass> cls;
    u64 extra = 0;
    ~LiveWindow() {
        u64 size = 0;
        if (extra) AddressSpace::get().free(extra, size, MEM_RELEASE);
    }
};
thread_local std::map<u64, LiveWindow> live_classes;

u64 fail(u32 error) {
    *gp<u32>(t_self->teb + 0x68) = error;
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
    messages::forget_icons(hwnd);
    messages::finish_navigation(hwnd);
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
            forget(hwnd);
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

bool native_edit(const WindowClass& cls) {
    if (cls.fnid == 0x2a5) return true;
    if (cls.atom != 0xc001 || common_controls_path().empty()) return false;
    auto section = AddressSpace::get().section_at(cls.instance);
    return section && section->nt_path == common_controls_path();
}

// System atoms are also used directly by dialog templates. Resolve only
// built-ins with a v6 replacement, never an application-defined class.
const char16_t* redirected_control(u32 atom) {
    switch (atom) {
        case 0xc000: return u"Button";
        case 0xc001: return u"Edit";
        case 0xc002: return u"Static";
        case 0xc003: return u"ListBox";
        case 0xc004: return u"ScrollBar";
        case 0xc005: return u"ComboBox";
        default: return nullptr;
    }
}

u64 create_window(Call& c, bool resolve, u64 loaded_menu = 0) {
    WindowRequest request{WindowOp::Create};
    auto& w = request.window;
    u64 class_ptr = c.arg(1), title_ptr = 0;
    u32 atom = 0;
    if (class_ptr <= 0xffff) atom = class_ptr;
    else if (!read_string(c.arg(1), w.class_name, class_ptr, 255)) return fail(87);
    bool ansi_title = false;
    if (!read_string(c.arg(3), w.title, title_ptr, 28000, &ansi_title)) return fail(87);
    w.instance = c.arg(11);
    auto cls = find_window_class(w.class_name, atom, w.instance);
    if (!cls || (resolve && cls->fnid && redirected_control(cls->atom))) {
        // Without a full activation-context class section USER32 cannot
        // request lazy registration. Ask the bound assembly itself, on the
        // guest thread, then repeat lookup against the registered class.
        if (resolve && (!w.class_name.empty() || redirected_control(atom)) && !common_controls_path().empty()) {
            if (atom) w.class_name = redirected_control(atom);
            u16 known;
            if (ok(client().find_atom(w.class_name, known)) && !redirected_control(known)) {
                for (const auto& builtin : class_atoms)
                    if (known == builtin.atom) return fail(1407);
            }
            auto& vm = AddressSpace::get();
            for (const auto& section : vm.sections()) {
                if (!section->image || section->nt_path != common_controls_path() ||
                    vm.section_at(section->mapped_base) != section) continue;
                WindowInfo entry{};
                entry.proc = pe_export(section->mapped_base, "RegisterClassNameW");
                if (!entry.proc) break;
                entry.tid = t_self->tid;
                entry.pid = process().pid;
                auto rsp = c.rsp();
                auto bytes = (w.class_name.size() + 1) * sizeof(char16_t);
                entry.hwnd = align_down(rsp - bytes, 16); // first x64 argument: LPCWSTR
                if (!vm.writable(entry.hwnd, bytes)) return fail(1001);
                std::memcpy(gp<void>(entry.hwnd), w.class_name.c_str(), bytes);
                c.reg(REG_RSP) = entry.hwnd;
                return call_window_proc(c, entry, 0, 0, 0, [rsp](Call& c, u64) {
                    c.reg(REG_RSP) = rsp;
                    return create_window(c, false);
                });
            }
        }
    }
    if (!cls) {
        LOG_TRACE("[window] unknown class '%s' atom=%x", narrow(w.class_name).c_str(), atom);
        return fail(1407);
    }
    w.class_name = cls->name;
    w.atom = cls->atom;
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
    w.exstyle = c.arg32(0);
    w.style = c.arg32(4);
    w.x = c.arg32(5);
    w.y = c.arg32(6);
    w.width = c.arg32(7);
    w.height = c.arg32(8);
    w.parent = c.arg(9);
    w.menu = loaded_menu ? loaded_menu : c.arg(10);
    if (!w.menu && cls->menu_wide && (w.style & 0xc0000000u) != 0x40000000u) {
        // Win11 x64 __ClientLoadMenu: pass the registered resource name
        // in the guest address space. USER32 resolves MUI and template format.
        struct LoadMenu { u64 capture[5], module, reserved, name; };
        LoadMenu packet{{}, cls->instance, 0, cls->menu_wide};
        auto complete = [](Call& next, NTSTATUS status, u64 output, u32 size) -> u64 {
            if (!ok(status) || size != 24 || !AddressSpace::get().readable(output, size)) return 0;
            auto handle = *gp<u64>(output);
            return handle ? create_window(next, false, handle) : 0;
        };
        auto status = dispatch_user_callback(c, 76, &packet, sizeof(packet), complete);
        return ok(status) ? 0 : fail(1814);
    }
    if (has_menu(w) && !valid_menu(w.menu)) return fail(1401);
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
    live.extra = pending.extra;
    pending.extra = 0;
    LOG_TRACE("[window] creating %llx class=%s parent=%llx", (unsigned long long)hwnd,
              narrow(w.class_name).c_str(), (unsigned long long)w.parent);
    if (w.class_name == u"SHELLDLL_DefView") messages::begin_navigation(hwnd, w.parent);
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
                        auto apply_theme = [hwnd, finish](Call& next, u64) -> u64 {
                            if (!theme_available() || session_color_mode() != ColorMode::Dark) return finish(next, 0);
                            WindowRequest lookup{WindowOp::Lookup};
                            lookup.window.hwnd = hwnd;
                            auto target = client().window(lookup);
                            return target.error ? 0 : theme_control(next, target.window, finish);
                        };
                        // Child controls receive their initial WM_SIZE even when
                        // the parent never changes their template dimensions.
                        auto size_child = [hwnd, apply_theme](Call& c, u64) -> u64 {
                            WindowRequest lookup{WindowOp::Lookup};
                            lookup.window.hwnd = hwnd;
                            auto target = client().window(lookup);
                            if (target.error) return 0;
                            auto& w = target.window;
                            auto f = frame_insets(w);
                            u32 size = u16(std::max(0, w.width - f.left - f.right)) |
                                       (u32(std::max(0, w.height - f.top - f.bottom)) << 16);
                            return call_window_proc(c, w, 5, 0, size, apply_theme);
                        };
                        if (native_edit(*live_classes.at(hwnd).cls)) {
                            WindowRequest lookup{WindowOp::Lookup};
                            lookup.window.hwnd = hwnd;
                            auto target = client().window(lookup);
                            if (target.error) return 0;
                            return call_window_proc(c, target.window, 0x30, control_font(), 0, size_child);
                        }
                        if (child) return size_child(c, 0);
                        return apply_theme(c, 0);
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

NTSYS(NtUserCreateWindowEx) { return create_window(c, true); }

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

u64 call_window_proc(Call& c, const WindowInfo& w, u32 message, u64 wp, u64 lp, WindowCompletion done) {
    // USER32!__fnDWORD receives a scalar packet. All pointer arguments have
    // already been placed in the receiving process's guest address space.
    struct Packet { u64 hwnd; u32 message, padding; u64 wp, lp, extra, proc; };
    Packet packet{w.hwnd, message, 0, wp, lp, 0, w.proc};
    if (!w.proc || w.tid != t_self->tid || w.pid != process().pid) return done(c, 0);
    // Guest execution outlives this stack frame. Restore before the continuation
    // on both NtCallbackReturn and synchronous dispatch failure.
    auto dpi = enter_window_dpi(w);
    auto finish = [dpi, done = std::move(done)](Call& c, NTSTATUS status, u64 buffer, u32 size) {
        dpi.restore();
        u64 value = 0;
        if (ok(status) && size == 0x18 && AddressSpace::get().readable(buffer, size))
            std::memcpy(&value, gp<void>(buffer), sizeof(value));
        return done(c, value);
    };
    auto status = dispatch_user_callback(c, 2, &packet, sizeof(packet), finish);
    return ok(status) ? 0 : finish(c, status, 0, 0);
}
}  // namespace nt
