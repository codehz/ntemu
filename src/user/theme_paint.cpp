#include "theme_paint.hpp"
#include "boot.hpp"
#include "csr.hpp"
#include "gdi/menu_gdi.hpp"
#include "gdi/gdi.hpp"
#include "image.hpp"
#include "user_table.hpp"
#include "vm.hpp"
#include <cstring>
#include <atomic>

namespace nt {
namespace {
struct Batch {
    u64 (__attribute__((ms_abi)) *open)(u64, const char16_t*, u32);
    i32 (__attribute__((ms_abi)) *draw)(u64, u64, int, int, const int*, const int*);
    i32 (__attribute__((ms_abi)) *color)(u64, int, int, int, u32*);
    i32 (__attribute__((ms_abi)) *close)(u64);
    char16_t name[32];
    u64 hwnd;
    ThemeInk ink;
};

// Runs on the guest stack via USER32's scalar callback, never in the
// syscall handler. No libc, TLS, locks or host object references here.
__attribute__((ms_abi, no_stack_protector))
u64 render(Batch* b, u32 count, u64 dc, u64 dpi) {
    auto theme = b->open(b->hwnd, b->name, dpi);
    if (!theme) return 0;
    auto parts = reinterpret_cast<const ThemePart*>(b + 1);
    bool painted = true;
    for (u32 i = 0; i < count; ++i) {
        const auto& p = parts[i];
        if (p.right <= p.left || p.bottom <= p.top) continue;
        if (b->draw(theme, dc, p.part, p.state, &p.left, nullptr) < 0) painted = false;
    }
    // TMT_TEXTCOLOR. Menu bar and popup states have different numbering.
    if (b->hwnd) {
        b->close(theme);
        return painted;
    }
    if (b->name[0] == u'W') {
        b->color(theme, parts[0].part, parts[0].state, 3803, &b->ink.normal);
    } else {
        bool bar = parts[0].part == 7;
        int item = bar ? 8 : 14;
        b->color(theme, item, 1, 3803, &b->ink.normal);
        b->color(theme, item, bar ? 3 : 2, 3803, &b->ink.hot);
        b->color(theme, item, bar ? 4 : 3, 3803, &b->ink.disabled);
        b->color(theme, item, bar ? 6 : 4, 3803, &b->ink.disabled_hot);
    }
    b->close(theme);
    return painted;
}

u64 theme_module() {
    auto& vm = AddressSpace::get();
    for (const auto& section : vm.sections()) {
        if (section->image && upcase(section->nt_path).ends_with(u"\\UXTHEME.DLL") &&
            vm.section_at(section->mapped_base) == section) return section->mapped_base;
    }
    return 0;
}

// Guest-only callback. Resolve the private ABI through the guest loader, not
// host RVAs. The publisher accepts only the matching 26100.9444 UxTheme.
__attribute__((ms_abi, no_stack_protector))
u64 set_dark(u64 hwnd, u32 flags, u64 base, u64 loader) {
    using Resolve = i32 (__attribute__((ms_abi)) *)(u64, void*, u32, void*);
    auto resolve = reinterpret_cast<Resolve>(loader);
    u32 (__attribute__((ms_abi)) *prefer)(u32);
    u8 (__attribute__((ms_abi)) *allow)(u64, u8);
    u8 (__attribute__((ms_abi)) *should_dark)();
    i32 (__attribute__((ms_abi)) *set_theme)(u64, const char16_t*, const char16_t*);
    if (resolve(base, nullptr, 135, &prefer) < 0 || resolve(base, nullptr, 133, &allow) < 0 ||
        resolve(base, nullptr, 132, &should_dark) < 0 || resolve(base, nullptr, 196, &set_theme) < 0) return 0;
    bool dark = !(flags & 16);
    if (flags & 1) {
        auto previous = prefer(dark ? 2 : 0);
        if (previous && previous != 2) prefer(previous); // preserve explicit application policy
    }
    if (dark && !should_dark()) return 0;
    allow(hwnd, dark);
    if (!(flags & 2)) return 1;
    // UxTheme adds DarkMode_ itself for opted-in windows, including when
    // applications subsequently request Explorer via SetWindowTheme.
    const char16_t explorer[] = u"Explorer", controls[] = u"DarkTheme";
    return set_theme(hwnd, flags & 4 ? explorer : dark ? controls : nullptr, nullptr) == 0;
}
} // namespace

bool theme_available() {
    auto shared = user_view();
    return shared && (shared->flags & 0x10);
}

// Update the process once per palette generation, and opt in each control.
u64 theme_control(Call& c, const WindowInfo& w, WindowCompletion done) {
    auto base = theme_module();
    if (!base || *gp<u32>(base + *gp<u32>(base + 60) + 8) != 0x2bcdff75) return done(c, 0);
    static const auto loader = pe_export(g_ntdll.base, "LdrGetProcedureAddress");
    if (!loader) return done(c, 0);
    static std::atomic<u64> initialized{};
    auto view = user_view();
    u64 generation = base ^ view->color_generation;
    u32 flags = initialized.exchange(generation) != generation ? 1 : 0;
    if (view->color_mode != ColorMode::Dark) flags |= 16;
    auto module = AddressSpace::get().section_at(w.class_instance);
    if (module && !common_controls_path().empty() && module->nt_path == common_controls_path()) {
        flags |= 2;
        auto name = upcase(w.class_name);
        if (name == u"SYSTREEVIEW32" || name == u"SYSLISTVIEW32") flags |= 4;
        if (name == u"SYSTREEVIEW32") flags |= 8;
    }
    WindowInfo entry{};
    entry.hwnd = w.hwnd;
    entry.pid = w.pid;
    entry.tid = w.tid;
    entry.dpi = w.dpi;
    entry.proc = reinterpret_cast<u64>(set_dark);
    if (!(flags & 8)) return call_window_proc(c, entry, flags, base, loader, std::move(done));
    // Explorer styles the selection and glyphs, but TreeView keeps separate
    // item colors. Initialize them before returning the HWND to the caller.
    return call_window_proc(c, entry, flags, base, loader,
        [w, done = std::move(done)](Call& next, u64 dark) mutable {
            if (!dark) return done(next, 0);
            return call_window_proc(next, w, 0x111d, 0, session_colors()[5], // TVM_SETBKCOLOR
                [w, done = std::move(done)](Call& c, u64) mutable {
                    return call_window_proc(c, w, 0x111e, 0, session_colors()[8], std::move(done)); // TVM_SETTEXTCOLOR
                });
        });
}

u64 paint_scroll_theme(Call& c, const WindowInfo& w, u64 dc, bool vertical, const ThemePart& bounds,
                       int start, int length, int pressed, WindowCompletion done) {
    auto& vm = AddressSpace::get();
    const auto& controls = common_controls_path();
    // DrawScrollBar returns void. Its private range snapshot is valid only
    // for this paint; USER32 continues to own the live position and capture.
    if (!controls.empty() && pressed == -1) {
        for (const auto& section : vm.sections()) {
            if (!section->image || section->nt_path != controls) continue;
            auto base = section->mapped_base;
            if (vm.section_at(base) != section || *gp<u32>(base + *gp<u32>(base + 60) + 8) != 0xfd9f2a0b) continue;
            auto draw = pe_export(base, "DrawScrollBar"), detach = pe_export(base, "DetachScrollBars");
            u64 rsp = c.rsp(), rect = align_down(rsp - 16, 16);
            if (!draw || !detach || !vm.writable(rect, 16)) break;
            std::memcpy(gp<void>(rect), &bounds.left, 16);
            c.reg(REG_RSP) = rect;
            auto entry = w;
            entry.proc = draw;
            return call_window_proc(c, entry, dc, rect, vertical, [=](Call& next, u64) mutable {
                next.reg(REG_RSP) = rsp;
                entry.proc = detach;
                return call_window_proc(next, entry, 0, 0, 0, [=](Call& last, u64) {
                    if (dc_painted(dc)) return done(last, 1);
                    return paint_scroll_theme(last, entry, dc, vertical, bounds, start, length, -2, done);
                });
            });
        }
    }
    auto base = theme_module();
    if (!base) return done(c, 0);
    struct Packet { Batch batch; ThemePart parts[5]; } packet{};
    auto& b = packet.batch;
    b.hwnd = w.hwnd;
    b.open = reinterpret_cast<decltype(b.open)>(pe_export(base, "OpenThemeDataForDpi"));
    b.draw = reinterpret_cast<decltype(b.draw)>(pe_export(base, "DrawThemeBackground"));
    b.close = reinterpret_cast<decltype(b.close)>(pe_export(base, "CloseThemeData"));
    if (!b.open || !b.draw || !b.close) return done(c, 0);
    std::u16string_view name = session_color_mode() == ColorMode::Dark ? u"DarkMode_DarkTheme::ScrollBar" : u"ScrollBar";
    std::memcpy(b.name, name.data(), name.size() * sizeof(char16_t));
    int x = bounds.left, y = bounds.top, width = bounds.right - x, height = bounds.bottom - y;
    int extent = vertical ? height : width, button = std::min(extent / 2, vertical ? width : height);
    auto part = [&](int id, int state, int a, int z) -> ThemePart {
        if (vertical) return {id, state, x, y+a, bounds.right, y+z};
        return {id, state, x+a, y, x+z, bounds.bottom};
    };
    // COMCTL32 uses ABS_*HOVER (17..20) on both arrows while another
    // part is active. The normal Aero states deliberately have no glyph.
    auto state = [&](int command) {
        if (!length || (w.style & 0x08000000)) return 4;
        if (pressed == command) return 3;
        if (pressed == command + 5) return 2;
        return pressed >= 0 ? 5 : 1;
    };
    auto arrow = [&](int command) {
        int direction = (vertical ? 0 : 2) + command;
        int s = state(command);
        return s == 5 ? 17 + direction : direction * 4 + s;
    };
    packet.parts[0] = part(vertical ? 7 : 5, state(2), button, length ? start : extent-button);
    packet.parts[4] = part(vertical ? 6 : 4, state(3), length ? start+length : extent-button, extent-button);
    packet.parts[1] = part(1, arrow(0), 0, button);
    packet.parts[2] = part(1, arrow(1), extent-button, extent);
    packet.parts[3] = part(vertical ? 3 : 2, state(4), start, start+length);
    u64 rsp = c.rsp(), ptr = align_down(rsp - sizeof(packet), 16);
    if (!vm.writable(ptr, sizeof(packet))) return done(c, 0);
    *gp<Packet>(ptr) = packet;
    auto entry = w;
    entry.hwnd = ptr;
    entry.proc = reinterpret_cast<u64>(render);
    c.reg(REG_RSP) = ptr;
    return call_window_proc(c, entry, 5, dc, w.dpi, [=](Call& next, u64 painted) {
        next.reg(REG_RSP) = rsp;
        return done(next, painted && dc_painted(dc));
    });
}

u64 paint_theme(Call& c, const std::shared_ptr<Surface>& s, u32 dpi, bool caption,
                const std::vector<ThemePart>& parts, ThemeCompletion done) {
    if (parts.empty() || !theme_available()) return done(c, nullptr);
    auto& vm = AddressSpace::get();
    bool dark = session_color_mode() == ColorMode::Dark;
    // Aero has DarkMode::Menu but no DarkMode::Window.
    if (caption && system_dark()) return done(c, nullptr);
    auto base = theme_module();
    if (!base) return done(c, nullptr);
    Batch b{};
    b.open = reinterpret_cast<decltype(b.open)>(pe_export(base, "OpenThemeDataForDpi"));
    b.draw = reinterpret_cast<decltype(b.draw)>(pe_export(base, "DrawThemeBackground"));
    b.color = reinterpret_cast<decltype(b.color)>(pe_export(base, "GetThemeColor"));
    b.close = reinterpret_cast<decltype(b.close)>(pe_export(base, "CloseThemeData"));
    if (!b.open || !b.draw || !b.color || !b.close) return done(c, nullptr);
    std::u16string_view name = caption ? u"WINDOW" : dark ? u"DarkMode::Menu" : u"MENU";
    std::memcpy(b.name, name.data(), name.size() * sizeof(char16_t));
    b.ink = {0, 0, 0x6d6d6d, 0x6d6d6d};
    u64 rsp = c.rsp(), bytes = sizeof(b) + parts.size() * sizeof(ThemePart);
    u64 ptr = align_down(rsp - bytes, 16);
    if (rsp < bytes || !vm.writable(ptr, bytes)) return done(c, nullptr);
    auto dc = acquire_menu_dc(s->hwnd, true, dpi);
    if (!dc) return done(c, nullptr);
    *gp<Batch>(ptr) = b;
    std::memcpy(gp<void>(ptr + sizeof(b)), parts.data(), bytes - sizeof(b));
    WindowInfo entry{};
    entry.hwnd = ptr;
    entry.pid = process().pid;
    entry.tid = t_self->tid;
    entry.dpi = dpi;
    entry.proc = reinterpret_cast<u64>(render);
    c.reg(REG_RSP) = ptr;
    return call_window_proc(c, entry, parts.size(), dc, dpi, [rsp, ptr, dc, done = std::move(done)](Call& next, u64 ok) {
        next.reg(REG_RSP) = rsp;
        release_menu_dc(dc);
        ThemeInk ink{};
        if (!ok || !AddressSpace::get().readable(ptr, sizeof(Batch))) return done(next, nullptr);
        ink = gp<Batch>(ptr)->ink;
        return done(next, &ink);
    });
}
} // namespace nt
