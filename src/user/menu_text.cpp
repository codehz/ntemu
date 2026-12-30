#include "abi/callbacks.hpp"
#include <algorithm>
#include <atomic>
#include <cstring>
#include <cairo/cairo.h>
#include "log.hpp"
#include "gdi/gdi.hpp"
#include "frame_geometry.hpp"
#include "menu_text.hpp"
#include "paint_surface.hpp"
#include "gdi/menu_gdi.hpp"
#include "callback.hpp"
#include "vm.hpp"

namespace nt {
namespace {
// USER32 retains the hook pointers; win32k records only their presence.
// Shared by all GUI threads in this guest process.
std::atomic<u32> lpk_flags{};
NTSYS(NtUserRegisterLPK) {
    lpk_flags.store(c.arg32(0), std::memory_order_relaxed);
    LOG_TRACE("[menu] RegisterLPK mask=%x", c.arg32(0));
    return 1;
}

// Win11 x64 capture header. FixupCallbackPointers adds the guest packet
// base to the pointer at +0x30. No host pointers survive dispatch.
struct TextPacket {
    u32 bytes, reserved, pointers = 1, pad;
    u64 unused, offsets = 0x28, external;
    u32 fixup = 0x30, padding;
    u64 text, dc;
    i32 x, y;
    u32 options;
    WindowRect rect;
    u32 count, has_rect;
};
static_assert(offsetof(TextPacket, text) == 0x30 && offsetof(TextPacket, count) == 0x5c &&
              sizeof(TextPacket) == 0x68);

bool send_text(Call& c, u32 slot, TextPacket packet, std::u16string_view text, CallbackCompletion done) {
    u32 fixed = slot == callback_slot::ExtTextOut ? 0x68 : 0x50;
    packet.text = fixed;
    packet.bytes = fixed + (text.size() + 1) * 2;
    std::vector<u8> data(packet.bytes);
    std::memcpy(data.data(), &packet, fixed);
    std::memcpy(data.data() + fixed, text.data(), text.size() * 2);
    LOG_TRACE("[menu] callback=%u count=%zu", slot, text.size());
    return ok(dispatch_user_callback(c, slot, data.data(), data.size(), std::move(done)));
}

struct Result { u64 value, bytes, output; };
const Result* reply(NTSTATUS status, u64 buffer, u32 size) {
    if (!ok(status) || size != sizeof(Result) || !AddressSpace::get().readable(buffer, size)) return nullptr;
    return gp<Result>(buffer);
}

struct Measure {
    MenuLabel label;
    MenuMeasured done;
    u32 dc;
    MenuExtent sizes[2]{};
};
u64 measure(Call& c, const std::shared_ptr<Measure>& m, int i) {
    for (; i < 2; ++i) {
        auto& text = i ? m->label.shortcut : m->label.caption;
        if (text.empty()) continue;
        if (m->dc) {
            TextPacket packet{};
            packet.dc = m->dc;
            packet.x = text.size(); // +0x40 count, +0x44 output SIZE
            auto finish = [m, i](Call& next, NTSTATUS status, u64 buffer, u32 size) {
                auto r = reply(status, buffer, size);
                auto& extent = m->sizes[i];
                if (r && r->value && r->bytes == sizeof(extent) &&
                    AddressSpace::get().readable(r->output, sizeof(extent)))
                    std::memcpy(&extent, gp<void>(r->output), sizeof(extent));
                if (extent.height <= 0 || extent.width < 0)
                    extent = menu_text_extent(i ? m->label.shortcut : m->label.caption);
                return measure(next, m, i + 1);
            };
            if (send_text(c, callback_slot::GetTextExtent, packet, text, finish)) return 0;
        }
        m->sizes[i] = menu_text_extent(text);
    }
    if (m->dc) release_menu_dc(m->dc);
    // Both runs use one font and share a baseline, even for shortcut-only items.
    auto& [caption, shortcut] = m->sizes;
    return m->done(c, caption.width, shortcut.width, std::max(caption.height, shortcut.height));
}

struct Paint {
    std::shared_ptr<Surface> target;
    std::vector<MenuRun> runs;
    WindowCompletion done;
    u32 dc, dpi;
    u32 popup_border;
    bool frame;
    FrameClip clip;
    size_t index = 0;
    void fallback(const MenuRun& r) {
        auto image = cairo_image_surface_create_for_data(reinterpret_cast<unsigned char*>(target->pixels),
            CAIRO_FORMAT_RGB24, target->width, target->height, target->width * 4);
        auto cr = cairo_create(image);
        clip_menu(cr, clip);
        menu_text_draw(cr, r.text, r.x, r.y, r.color, r.underline, dpi);
        cairo_destroy(cr);
        cairo_surface_destroy(image);
    }
};

u64 draw(Call& c, const std::shared_ptr<Paint>& paint) {
    while (paint->index < paint->runs.size()) {
        auto& r = paint->runs[paint->index++];
        if (r.text.empty()) continue;
        if (paint->dc) {
            menu_dc_color(paint->dc, r.color);
            TextPacket packet{};
            packet.dc = paint->dc;
            packet.x = r.x;
            packet.y = r.y;
            packet.count = r.text.size();
            bool prefix = r.underline >= 0 && (lpk_flags.load() & 2);
            auto finish = [paint, prefix](Call& next, NTSTATUS status, u64 buffer, u32 size) {
                auto result = reply(status, buffer, size);
                // PSMTextOut is void; only ExtTextOutW returns a BOOL.
                if (!result || (!prefix && !result->value)) paint->fallback(paint->runs[paint->index - 1]);
                return draw(next, paint);
            };
            if (prefix) {
                std::u16string marked;
                for (int i = 0; i < int(r.text.size()); ++i) {
                    if (i == r.underline || r.text[i] == u'&') marked += u'&';
                    marked += r.text[i];
                }
                packet.options = marked.size(); // PSM count at +0x48, flags at +0x4c
                if (send_text(c, callback_slot::PsmTextOut, packet, marked, finish)) return 0;
            } else if (r.underline < 0 && send_text(c, callback_slot::ExtTextOut, packet, r.text, finish)) return 0;
        }
        paint->fallback(r);
    }
    if (paint->dc) release_menu_dc(paint->dc);
    auto& s = *paint->target;
    if (paint->frame) finish_surface(s, SurfaceUpdate::Frame);
    else finish_surface(s, SurfaceUpdate::Menu, paint->popup_border);
    return paint->done(c, 0);
}
}

MenuLabel::MenuLabel(std::u16string_view raw) {
    auto tab = raw.find(u'\t');
    if (tab != raw.npos) {
        shortcut = raw.substr(tab + 1);
        raw = raw.substr(0, tab);
    }
    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == u'&') {
            if (++i == raw.size()) break;
            if (raw[i] != u'&' && mnemonic < 0) mnemonic = caption.size();
        }
        caption += raw[i];
    }
}

u64 measure_menu(Call& c, MenuLabel label, MenuMeasured done) {
    // Shared HMENUs retain canonical extents, independent of the drawing HWND.
    u32 dc = (lpk_flags.load() & 15) ? acquire_menu_dc(0, false, 96) : 0;
    return measure(c, std::make_shared<Measure>(Measure{std::move(label), std::move(done), dc}), 0);
}

void clip_menu(cairo_t* cr, const FrameClip& clip) {
    if (!clip) return;
    for (const auto& r : *clip) {
        if (r.left < r.right && r.top < r.bottom)
            cairo_rectangle(cr, r.left, r.top, double(r.right) - r.left, double(r.bottom) - r.top);
    }
    cairo_clip(cr);
}

u64 paint_menu_text(Call& c, std::shared_ptr<Surface> s, bool frame, u32 dpi, std::vector<MenuRun> runs,
                    u32 popup_border, WindowCompletion done, FrameClip clip) {
    u32 dc = (lpk_flags.load() & 15) ? acquire_menu_dc(s->hwnd, frame, dpi) : 0;
    if (dc && clip) clip_dc(dc, clip);
    return draw(c, std::make_shared<Paint>(Paint{std::move(s), std::move(runs), std::move(done),
                                                 dc, dpi, popup_border, frame, std::move(clip)}));
}
} // namespace nt
