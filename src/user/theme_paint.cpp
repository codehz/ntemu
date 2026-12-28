#include "theme_paint.hpp"
#include "boot.hpp"
#include "csr.hpp"
#include "gdi/menu_gdi.hpp"
#include "image.hpp"
#include "user_table.hpp"
#include "vm.hpp"
#include <cstring>

namespace nt {
namespace {
struct Batch {
    u64 (__attribute__((ms_abi)) *open)(u64, const char16_t*, u32);
    i32 (__attribute__((ms_abi)) *draw)(u64, u64, int, int, const int*, const int*);
    i32 (__attribute__((ms_abi)) *color)(u64, int, int, int, u32*);
    i32 (__attribute__((ms_abi)) *close)(u64);
    char16_t name[16];
    ThemeInk ink;
};

// Runs on the guest stack via USER32's scalar callback, never in the
// syscall handler. No libc, TLS, locks or host object references here.
__attribute__((ms_abi, no_stack_protector))
u64 render(Batch* b, u32 count, u64 dc, u64 dpi) {
    auto theme = b->open(0, b->name, dpi);
    if (!theme) return 0;
    auto parts = reinterpret_cast<const ThemePart*>(b + 1);
    bool painted = true;
    for (u32 i = 0; i < count; ++i) {
        const auto& p = parts[i];
        if (p.right <= p.left || p.bottom <= p.top) continue;
        if (b->draw(theme, dc, p.part, p.state, &p.left, nullptr) < 0) painted = false;
    }
    // TMT_TEXTCOLOR. Menu bar and popup states have different numbering.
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

__attribute__((ms_abi, no_stack_protector))
u64 set_dark(u64 hwnd, u32, u64 proc, u64) {
    using SetTheme = i32 (__attribute__((ms_abi)) *)(u64, const char16_t*, const char16_t*);
    const char16_t app[] = u"DarkMode_DarkTheme";
    return reinterpret_cast<SetTheme>(proc)(hwnd, app, nullptr) == 0;
}
} // namespace

bool theme_available() {
    auto shared = user_view();
    return shared && (shared->flags & 0x10);
}

// Apply a default only at creation. Later application overrides take precedence.
u64 theme_control(Call& c, const WindowInfo& w, WindowCompletion done) {
    if (common_controls_path().empty())
        return done(c, 0);
    auto module = AddressSpace::get().section_at(w.class_instance);
    if (!module || module->nt_path != common_controls_path()) return done(c, 0);
    auto base = theme_module();
    auto proc = base ? pe_export(base, "SetWindowTheme") : 0;
    if (!proc) return done(c, 0);
    WindowInfo entry{};
    entry.hwnd = w.hwnd;
    entry.pid = w.pid;
    entry.tid = w.tid;
    entry.dpi = w.dpi;
    entry.proc = reinterpret_cast<u64>(set_dark);
    return call_window_proc(c, entry, 0, proc, 0, std::move(done));
}

u64 paint_theme(Call& c, const std::shared_ptr<Surface>& s, u32 dpi, bool caption,
                const std::vector<ThemePart>& parts, ThemeCompletion done) {
    if (parts.empty() || !theme_available()) return done(c, nullptr);
    auto& vm = AddressSpace::get();
    bool dark = session_color_mode() == ColorMode::Dark;
    // Aero has DarkMode::Menu but no DarkMode::Window.
    if (dark && caption) return done(c, nullptr);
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
