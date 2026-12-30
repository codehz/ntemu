#include "abi/environment.hpp"
#include "abi/user_shared.hpp"
#include <cstring>
#include <iterator>
#include "boot.hpp"
#include "gdi/gdi_font.hpp"
#include "kernel_client.hpp"
#include "dpi.hpp"
#include "position.hpp"
#include "syscall.hpp"
#include "system_colors.hpp"
#include "vm.hpp"

namespace nt {
bool publish_caption_atlas(const CaptionAtlas& atlas);
namespace {
struct NonClientMetrics {
    u32 size;
    i32 border, scroll_width, scroll_height, caption_width, caption_height;
    LogFont caption;
    i32 small_width, small_height;
    LogFont small;
    i32 menu_width, menu_height;
    LogFont menu, status, message;
    i32 padding;
};
struct IconMetrics {
    u32 size;
    i32 horizontal, vertical, wrap;
    LogFont font;
};
static_assert(sizeof(LogFont) == 92 && sizeof(NonClientMetrics) == 504 && sizeof(IconMetrics) == 108);

u64 fail(u32 error) {
    *gp<u32>(t_self->teb + teb::LastErrorValue) = error;
    return 0;
}

template<class T>
u64 output(u64 address, const T& value, size_t bytes = sizeof(T)) {
    if (!AddressSpace::get().writable(address, bytes)) return fail(998);
    std::memcpy(gp<void>(address), &value, bytes);
    return 1;
}

u64 parameters(Call& c, u32 dpi) {
    auto action = c.arg32(0);
    auto size = c.arg32(1);
    auto ptr = c.arg(2);
    switch (action) {
    case 0x10000: // private theme host command; server checks publisher identity
        if (size > 4 || ptr) return fail(87);
        return ok(client().set_theme_hook(2 + size)) ? 1 : fail(5);
    case 0x10001: // theme host accent; CLR_INVALID restores the profile default
        if ((size > 0x1ffffff && size != UINT32_MAX) || ptr) return fail(87);
        return ok(client().set_theme_hook(7, size)) ? 1 : fail(5);
    case 0x10002: { // Publisher's borrowed bitmap and optional IST_SIZE rule.
        if (size >= UserShared::image_count || ptr > UINT32_MAX) return fail(87);
        ThemeSizeRule rule{};
        if (auto address = c.arg(3)) {
            if (!UserShared::arrow_slot(size)) return fail(87);
            if (!AddressSpace::get().readable(address, sizeof(rule))) return fail(998);
            std::memcpy(&rule, gp<void>(address), sizeof(rule));
        }
        return ok(client().set_theme_hook(8 + size, u32(ptr), rule)) ? 1 : fail(5);
    }
    case 0x10003: // theme host: scope extra resource enumeration to LoadTheme
        if (size > 1 || ptr) return fail(87);
        preload_theme_dpi = size != 0;
        return 1;
    case 0x10004: {
        if (size != sizeof(CaptionAtlas) || !AddressSpace::get().readable(ptr, size)) return fail(87);
        CaptionAtlas atlas;
        std::memcpy(&atlas, gp<void>(ptr), sizeof(atlas));
        return publish_caption_atlas(atlas) ? 1 : fail(87);
    }
    case 0x42: { // SPI_GETHIGHCONTRAST, x64 HIGHCONTRASTW
        struct HighContrast { u32 size, flags; u64 scheme; };
        if (size != sizeof(HighContrast)) return fail(87);
        if (!AddressSpace::get().readable(ptr, sizeof(u32))) return fail(998);
        u32 cb;
        std::memcpy(&cb, gp<void>(ptr), sizeof(cb));
        if (cb != size) return fail(87);
        bool on = session_color_mode() == ColorMode::HighContrast;
        return output(ptr, HighContrast{size, 2u | u32(on), 0}); // HCF_AVAILABLE | HCF_HIGHCONTRASTON
    }
    case 0x59: return output(ptr, u64{0x04090409}); // SPI_GETDEFAULTINPUTLANG, even without a keyboard DLL
    case 0x05: return output(ptr, frame_px(1, dpi ? dpi : current_dpi())); // border
    case 0x0a: return output(ptr, 31); // keyboard speed
    case 0x16: return output(ptr, 1); // keyboard delay
    case 0x26: return output(ptr, 1); // drag full windows
    case 0x68: case 0x6c: return output(ptr, 3); // wheel lines / characters
    case 0x6a: return output(ptr, 400); // menu show delay
    case 0x2006: return output(ptr, default_caret_width);
    case 0x200e: case 0x2010: return output(ptr, focus_border); // SPI_GETFOCUSBORDERWIDTH/HEIGHT
    case 0x30: case 0x1f: case 0x29: case 0x2d: break;
    default: return fail(50);
    }
    if (!dpi) dpi = current_dpi();
    if (action == 0x30) { // SPI_GETWORKAREA: no reserved taskbar on the emulated desktop
        auto primary = client().window(WindowRequest{WindowOp::Monitor});
        if (primary.error) return fail(primary.error);
        const auto& w = primary.window;
        WindowRect bounds{w.x, w.y, i32(u32(w.x) + w.width), i32(u32(w.y) + w.height)};
        return output(ptr, monitor_bounds(bounds, primary.value, dpi));
    }
    auto font = icon_font(dpi);
    if (action == 0x1f) return output(ptr, font);
    constexpr auto legacy = offsetof(NonClientMetrics, padding);
    if (action == 0x29 ? (size != sizeof(NonClientMetrics) && size != legacy) : size != sizeof(IconMetrics))
        return fail(87);
    if (!AddressSpace::get().readable(ptr, sizeof(u32))) return fail(998);
    u32 cb;
    std::memcpy(&cb, gp<void>(ptr), sizeof(cb));
    if (cb != size) return fail(87);
    auto px = [dpi](u32 slot) { return dpi_metrics[slot].scale(dpi); };
    if (action == 0x2d) return output(ptr, IconMetrics{size, px(18), px(19), 1, font});
    NonClientMetrics metrics{size, frame_px(1, dpi), px(0), px(1), px(12), px(13), font,
                             px(23), px(24), font, px(25), px(26), menu_font(dpi),
                             message_font(dpi), message_font(dpi), px(29)};
    if (size == legacy) metrics.border += metrics.padding;
    return output(ptr, metrics, size);
}

NTSYS(NtUserSystemParametersInfo) { return parameters(c, 0); }
NTSYS(NtUserSystemParametersInfoForDpi) {
    auto dpi = c.arg32(4);
    return dpi && dpi <= 0xffff ? parameters(c, dpi) : fail(87);
}
NTSYS(NtUserScaleSystemMetricForDPIWithoutCache) {
    auto slot = c.arg32(0), dpi = c.arg32(1);
    if (slot >= std::size(dpi_metrics) || !dpi || dpi > 0xffff) return fail(87);
    return dpi_metrics[slot].scale(dpi);
}
} // namespace
} // namespace nt
