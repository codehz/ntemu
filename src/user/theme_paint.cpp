#include "theme_paint.hpp"
#include "boot.hpp"
#include "frame_geometry.hpp"
#include "csr.hpp"
#include "gdi/menu_gdi.hpp"
#include "gdi/gdi.hpp"
#include "image.hpp"
#include "abi/user_shared.hpp"
#include "vm.hpp"
#include <cstring>

namespace nt {
namespace {
struct Batch {
    u64 (__attribute__((ms_abi)) *open)(u64, const char16_t*, u32);
    i32 (__attribute__((ms_abi)) *draw)(u64, u64, int, int, const int*, const int*);
    i32 (__attribute__((ms_abi)) *color)(u64, int, int, int, u32*);
    i32 (__attribute__((ms_abi)) *close)(u64);
    i32 (__attribute__((ms_abi)) *defined)(u64, int, int);
    i32 (__attribute__((ms_abi)) *margins)(u64, u64, int, int, int, const int*, int*);
    i32 (__attribute__((ms_abi)) *size)(u64, u64, int, int, const int*, int, int*);
    u64 base, loader;
    char16_t name[32];
    ThemeInk ink;
};

// Runs on the guest stack via USER32's scalar callback, never in the
// syscall handler. No libc, TLS, locks or host object references here.
__attribute__((ms_abi, no_stack_protector))
u64 render(Batch* b, u32 count, u64 dc, u64 dpi) {
    // The menu class follows the guest process's effective dark-mode policy,
    // not the session palette. Only the matching UxTheme exposes the private
    // ordinals; resolve them through the guest loader and require both the
    // app opt-in (#139) and the system/app decision (#132). Neither call
    // has side effects.
    bool dark = false;
    if (b->base && b->loader) {
        using Resolve = i32 (__attribute__((ms_abi)) *)(u64, void*, u32, void*);
        auto resolve = reinterpret_cast<Resolve>(b->loader);
        u8 (__attribute__((ms_abi)) *allowed)();
        u8 (__attribute__((ms_abi)) *should_dark)();
        if (resolve(b->base, nullptr, 139, &allowed) == 0 &&
            resolve(b->base, nullptr, 132, &should_dark) == 0)
            dark = allowed() && should_dark();
    }
    const char16_t* name = dark ? u"DarkMode::Menu" : u"MENU";
    for (u32 i = 0;; ++i) {
        b->name[i] = name[i];
        if (!name[i]) break;
    }
    auto theme = b->open(0, b->name, dpi);
    auto parts = reinterpret_cast<const ThemePart*>(b + 1);
    bool bar = parts[0].part == 7;
    bool dark_bar = bar && b->name[0] == u'D';
    // Win11's extended MENU item has its own rounded, opaque state strip.
    // DarkMode::Menu inherits the light bar, not a dark bar image.
    constexpr int rounded_item = 27;
    bool modern = (!bar || dark_bar) && b->defined && b->defined(theme, rounded_item, 0);
    if (dark_bar && !modern) {
        b->close(theme);
        return 0;
    }
    int item = modern ? rounded_item : bar ? 8 : 14;
    int padding[4], separator[2];
    int left = 3, right = 3, height = 5;
    if (!bar) {
        // TMT_CONTENTMARGINS is in logical units. TS_TRUE returns the
        // actual separator strip height, including its transparent rows.
        if (b->margins && !b->margins(theme, 0, item, 1, 3602, nullptr, padding)) {
            left = padding[0];
            right = padding[1];
        }
        if (b->size && !b->size(theme, 0, 15, 0, nullptr, 1, separator)) height = separator[1];
        left = (left * dpi + 48) / 96;
        right = (right * dpi + 48) / 96;
    }
    bool painted = true;
    for (u32 i = 0; i < count; ++i) {
        auto p = parts[i];
        if (modern) {
            if (p.part == 13 || p.part == 12) continue; // No legacy gutter or square check tile.
            if (p.part == 9 || p.part == 7) {
                p.part = item;
                p.state = 1;
            } else if (p.part == 14 || p.part == 8) {
                // MBI has separate hot and pushed states; MPI has only hot.
                if (dark_bar) p.state = 1 + 2 * (p.state >= 4) + (p.state == 3 || p.state == 6);
                if (p.state == 1 || p.state == 3) continue; // Same fill as the normal background.
                p.part = item;
            }
        }
        if (p.part == 15) {
            p.left += left;
            p.right -= right;
            p.top += (p.bottom - p.top - height) / 2;
            p.bottom = p.top + height;
        }
        if (p.right <= p.left || p.bottom <= p.top) continue;
        if (b->draw(theme, dc, p.part, p.state, &p.left, nullptr) < 0) painted = false;
    }
    // TMT_TEXTCOLOR. Menu bar and popup states have different numbering.
    bar = item == 8;
    b->color(theme, item, 1, 3803, &b->ink.normal);
    b->color(theme, item, bar ? 3 : 2, 3803, &b->ink.hot);
    b->color(theme, item, bar ? 4 : 3, 3803, &b->ink.disabled);
    b->color(theme, item, bar ? 6 : 4, 3803, &b->ink.disabled_hot);
    b->close(theme);
    return painted;
}
} // namespace

u64 theme_module() {
    auto& vm = AddressSpace::get();
    for (const auto& section : vm.sections()) {
        if (section->image && upcase(section->nt_path).ends_with(u"\\UXTHEME.DLL") &&
            vm.section_at(section->mapped_base) == section) return section->mapped_base;
    }
    return 0;
}

bool theme_available() {
    auto shared = user_view();
    return shared && (shared->flags & 0x10);
}

FrameMode frame_visual(const WindowInfo& w) {
    return window_frame(w, user_view()->frame_mode);
}

u64 paint_menu_theme(Call& c, const std::shared_ptr<Surface>& s, u32 dpi,
                     const std::vector<ThemePart>& parts, ThemeCompletion done, FrameClip clip) {
    if (parts.empty() || !theme_available()) return done(c, nullptr);
    auto& vm = AddressSpace::get();
    auto base = theme_module();
    if (!base) return done(c, nullptr);
    Batch b{};
    b.open = reinterpret_cast<decltype(b.open)>(pe_export(base, "OpenThemeDataForDpi"));
    b.draw = reinterpret_cast<decltype(b.draw)>(pe_export(base, "DrawThemeBackground"));
    b.color = reinterpret_cast<decltype(b.color)>(pe_export(base, "GetThemeColor"));
    b.close = reinterpret_cast<decltype(b.close)>(pe_export(base, "CloseThemeData"));
    b.defined = reinterpret_cast<decltype(b.defined)>(pe_export(base, "IsThemePartDefined"));
    b.margins = reinterpret_cast<decltype(b.margins)>(pe_export(base, "GetThemeMargins"));
    b.size = reinterpret_cast<decltype(b.size)>(pe_export(base, "GetThemePartSize"));
    if (!b.open || !b.draw || !b.color || !b.close) return done(c, nullptr);
    // The private #132/#139 policy ordinals are only trusted for the
    // matched 26100.9444 UxTheme (PE time stamp); other versions paint
    // with the light class.
    if (*gp<u32>(base + *gp<u32>(base + 60) + 8) == 0x2bcdff75)
        b.loader = pe_export(g_ntdll.base, "LdrGetProcedureAddress");
    b.base = base;
    b.ink = {0, 0, 0x6d6d6d, 0x6d6d6d};
    u64 rsp = c.rsp(), bytes = sizeof(b) + parts.size() * sizeof(ThemePart);
    u64 ptr = align_down(rsp - bytes, 16);
    if (rsp < bytes || !vm.writable(ptr, bytes)) return done(c, nullptr);
    auto dc = acquire_menu_dc(s->hwnd, true, dpi);
    if (!dc) return done(c, nullptr);
    if (clip) clip_dc(dc, clip);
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
