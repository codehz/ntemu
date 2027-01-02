#include <algorithm>
#include <cstring>
#include "boot.hpp"
#include "user/user_view.hpp"
#include "frame.hpp"
#include "frame_geometry.hpp"
#include "gdi/dib.hpp"
#include "gdi/menu_gdi.hpp"
#include "image.hpp"
#include "kernel_client.hpp"
#include "menu.hpp"
#include "theme_paint.hpp"
#include "abi/user_shared.hpp"
#include "vm.hpp"

namespace nt {
namespace {
struct Vertex { int x, y; u16 red, green, blue, alpha; };
struct Message { u64 hwnd; u32 code, pad; u64 wp, lp; u32 time; i32 x, y; u32 extra; };
using Rect = WindowRect;
struct MouseTrack { u32 size, flags; u64 hwnd; u32 time, pad; };
struct Api {
    i32 (__attribute__((ms_abi)) *fill)(u64, const Rect*, u64);
    i32 (__attribute__((ms_abi)) *edge)(u64, Rect*, u32, u32);
    i32 (__attribute__((ms_abi)) *button)(u64, Rect*, u32, u32);
    i32 (__attribute__((ms_abi)) *text)(u64, const char16_t*, int, Rect*, u32);
    i32 (__attribute__((ms_abi)) *icon)(u64, int, int, u64, int, int, u32, u64, u32);
    i32 (__attribute__((ms_abi)) *gradient)(u64, Vertex*, u32, u32*, u32, u32);
    int (__attribute__((ms_abi)) *pat)(u64, int, int, int, int, u32);
    int (__attribute__((ms_abi)) *dib)(u64, int, int, int, int, int, int, int, int, const void*, const void*, u32, u32);
    u64 (__attribute__((ms_abi)) *brush)(u32);
    int (__attribute__((ms_abi)) *remove)(u64);
    int (__attribute__((ms_abi)) *leave)(MouseTrack*);
    u64 (__attribute__((ms_abi)) *capture)(u64);
    u64 (__attribute__((ms_abi)) *owner)();
    i32 (__attribute__((ms_abi)) *release)();
    i32 (__attribute__((ms_abi)) *get)(Message*, u64, u32, u32);
    u64 (__attribute__((ms_abi)) *dispatch)(Message*);
    void (__attribute__((ms_abi)) *quit)(int);
    u64 (__attribute__((ms_abi)) *window_dc)(u64);
    int (__attribute__((ms_abi)) *release_dc)(u64, u64);
    u64 (__attribute__((ms_abi)) *send)(u64, u32, u64, u64);
    int (__attribute__((ms_abi)) *position)(u64, u64, int, int, int, int, u32);
};

// USER32 and GDI32 stay loaded for the lifetime of a GUI process.
Api resolve_api() {
    Api a{};
    auto& vm = AddressSpace::get();
    for (auto& s : vm.sections()) {
        if (!s->image || vm.section_at(s->mapped_base) != s) continue;
        auto name = upcase(s->nt_path);
        auto base = s->mapped_base;
        if (name.ends_with(u"\\SYSTEM32\\GDI32.DLL")) {
            a.gradient = reinterpret_cast<decltype(a.gradient)>(pe_export(base, "GdiGradientFill"));
            a.pat = reinterpret_cast<decltype(a.pat)>(pe_export(base, "PatBlt"));
            a.dib = reinterpret_cast<decltype(a.dib)>(pe_export(base, "StretchDIBits"));
            a.brush = reinterpret_cast<decltype(a.brush)>(pe_export(base, "CreateSolidBrush"));
            a.remove = reinterpret_cast<decltype(a.remove)>(pe_export(base, "DeleteObject"));
        }
        if (!name.ends_with(u"\\SYSTEM32\\USER32.DLL")) continue;
        a.fill = reinterpret_cast<decltype(a.fill)>(pe_export(base, "FillRect"));
        a.edge = reinterpret_cast<decltype(a.edge)>(pe_export(base, "DrawEdge"));
        a.button = reinterpret_cast<decltype(a.button)>(pe_export(base, "DrawFrameControl"));
        a.text = reinterpret_cast<decltype(a.text)>(pe_export(base, "DrawTextW"));
        a.leave = reinterpret_cast<decltype(a.leave)>(pe_export(base, "TrackMouseEvent"));
        a.icon = reinterpret_cast<decltype(a.icon)>(pe_export(base, "DrawIconEx"));
        a.capture = reinterpret_cast<decltype(a.capture)>(pe_export(base, "SetCapture"));
        a.owner = reinterpret_cast<decltype(a.owner)>(pe_export(base, "GetCapture"));
        a.release = reinterpret_cast<decltype(a.release)>(pe_export(base, "ReleaseCapture"));
        a.get = reinterpret_cast<decltype(a.get)>(pe_export(base, "GetMessageW"));
        a.dispatch = reinterpret_cast<decltype(a.dispatch)>(pe_export(base, "DispatchMessageW"));
        a.quit = reinterpret_cast<decltype(a.quit)>(pe_export(base, "PostQuitMessage"));
        a.window_dc = reinterpret_cast<decltype(a.window_dc)>(pe_export(base, "GetWindowDC"));
        a.release_dc = reinterpret_cast<decltype(a.release_dc)>(pe_export(base, "ReleaseDC"));
        a.send = reinterpret_cast<decltype(a.send)>(pe_export(base, "SendMessageW"));
        a.position = reinterpret_cast<decltype(a.position)>(pe_export(base, "SetWindowPos"));
    }
    return a;
}

const Api& frame_api() {
    static const Api api = resolve_api();
    return api;
}

// WINDOW is Aero's non-composited style. Resolve it per paint, since the
// session can switch to classic and unload the USER API hook at runtime.
struct Basic {
    u64 (__attribute__((ms_abi)) *open)(u64, const char16_t*, u32);
    int (__attribute__((ms_abi)) *draw)(u64, u64, int, int, const Rect*, const Rect*);
    int (__attribute__((ms_abi)) *text)(u64, u64, int, int, const char16_t*, int, u32, u32, const Rect*);
    int (__attribute__((ms_abi)) *close)(u64);
    u32 dpi;
    int caption, edge, state;
    u32 background;
};

bool dark_caption(const WindowInfo& w) {
    return w.dark_caption && session_color_mode() == ColorMode::Dark;
}

Basic basic_style(const WindowInfo& w, bool active) {
    Basic b{};
    auto base = theme_module();
    if (!base) return b;
    b.open = reinterpret_cast<decltype(b.open)>(pe_export(base, "OpenThemeDataForDpi"));
    b.draw = reinterpret_cast<decltype(b.draw)>(pe_export(base, "DrawThemeBackground"));
    b.text = reinterpret_cast<decltype(b.text)>(pe_export(base, "DrawThemeText"));
    b.close = reinterpret_cast<decltype(b.close)>(pe_export(base, "CloseThemeData"));
    if (!b.open || !b.draw || !b.close) return {};
    b.dpi = w.dpi;
    bool tool = w.exstyle & 0x80;
    b.caption = (w.style & 0x01000000 ? 5 : w.style & (1u << 29) ? 3 : 1) + tool;
    b.edge = tool ? 10 : 7;
    b.state = active ? 1 : 2;
    if (dark_caption(w)) b.background = active ? 0x303030 : 0x252525;
    return b;
}

struct Hover { u64 hwnd; int button; };
thread_local Hover hover{};

// The session mapping stays read-only even inside the guest callback.
struct Modern {
    u32 background, ink, disabled, hot, pressed;
    int side, stroke, inset;
    bool active;
    u8* bits;
    const CaptionGlyphs* atlas;
};

Modern modern_style(const WindowInfo& w, bool active, u8* bits) {
    bool dark = dark_caption(w);
    // uDWM UpdateButtonVisuals selects the highest available DPI plateau.
    unsigned bank = (dark ? 4 : 0) + (w.dpi >= 192 ? 3 : w.dpi >= 144 ? 2 : w.dpi >= 120 ? 1 : 0);
    auto view = user_view();
    bool ready = __atomic_load_n(&view->glyph_banks, __ATOMIC_ACQUIRE) & (1u << bank);
    // Mica fallback tint. Inactive text is 40% foreground on 60% tint.
    u32 tint = dark ? 32 : 243, text = dark ? 255 : 0;
    if (!active) text = (3*tint + 2*text) / 5;
    return {tint * 0x010101, text * 0x010101,
            dark ? 0x606060u : 0xbababau, dark ? 0x393939u : 0xe5e5e5u,
            dark ? 0x484848u : 0xccccccu, frame_px(10, w.dpi), frame_px(1, w.dpi),
            (w.exstyle & 0x200) && !maximized_frame(w.style) ? client_edge : 0,
            active, bits, ready ? &view->caption_glyphs[bank] : nullptr};
}

size_t button_bytes(Rect r) {
    return size_t((r.right-r.left+31)/32)*4*(r.bottom-r.top);
}

__attribute__((ms_abi, no_stack_protector))
void modern_button(const Api& a, const Modern& m, u64 dc, Rect r, u32 flags, int state, bool tracking = false) {
    int width = r.right-r.left, height = r.bottom-r.top-m.inset;
    int stride = ((width+31)/32)*4, n = m.side, t = m.stroke;
    u32 face = m.background, ink = m.ink;
    int glyph = flags & 15;
    if (flags & 0x100) ink = m.disabled;
    else if (state != 1) {
        if (!glyph) {
            face = state == 3 ? 0xc42b1c : 0xe81123;
            ink = 0xffffff;
        }
        else face = state == 3 ? m.pressed : m.hot;
    }
    if (m.atlas) {
        const auto& strip = m.atlas->glyph[glyph];
        int w = strip.width, h = strip.height;
        if (w <= width && h <= height) {
            if (tracking || face != m.background) {
                // CreateSolidBrush takes COLORREF, unlike a DIB pixel.
                auto brush = a.brush((face >> 16) | (face & 0xff00) | ((face & 255) << 16));
                if (!brush) return;
                r.bottom = r.top + height;
                a.fill(dc, &r, brush);
                a.remove(brush);
            }
            // Flatten premultiplied pixels onto a fresh face, never onto the
            // previous hover state. Keep the DIB small even at very high DPI.
            const auto* src = strip.pixels[flags & 0x100 ? 3 : state-1];
            u32 pixels[24*20];
            unsigned opacity = !m.active && state == 1 ? 2 : 5;
            for (int i = 0; i < w*h; ++i) {
                u32 p = src[i], dest = 0, inv = 5*255 - (p >> 24)*opacity;
                for (int shift = 0; shift < 24; shift += 8) {
                    u32 channel = ((p >> shift) & 255)*opacity*255 + ((face >> shift) & 255)*inv;
                    dest |= ((channel + 637) / (5*255)) << shift;
                }
                pixels[i] = dest;
            }
            BitmapInfoHeader header{sizeof(header), w, -h, 1, 32, 0, u32(w*h*4), 0, 0, 0, 0};
            a.dib(dc, r.left+(width-w+1)/2, r.top+(height-h+1)/2, w, h, 0, 0, w, h,
                  pixels, &header, 0, 0xcc0020);
            return;
        }
    }
    // Missing/incompatible themes retain the procedural two-color symbols.
    struct { BitmapInfoHeader header; u32 palette[2]; } image{
        {sizeof(BitmapInfoHeader), width, -height, 1, 1, 0, u32(stride*height), 0, 0, 2, 0}, {face, ink}};
    // No libc calls from the guest stack.
    volatile u8* bits = m.bits;
    for (int i = 0; i < stride*height; ++i) bits[i] = 0;
    int dx = (width-n)/2, dy = (height-n)/2;
    for (int y = 0; y < n; ++y) {
        for (int x = 0; x < n; ++x) {
            bool on;
            if (!glyph) {
                int d = x-y, e = x+y+1-n;
                on = (d > -t && d < t) || (e > -t && e < t);
            } else if (glyph == 1) on = y >= (n-t)/2 && y < (n-t)/2+t;
            else if (glyph == 2) on = x < t || y < t || x >= n-t || y >= n-t;
            else {
                int gap = n/5;
                if (x < n-gap && y >= gap)
                    on = x < t || y < gap+t || x >= n-gap-t || y >= n-t;
                else on = x >= gap && y < n-gap && (x < gap+t || y < t || x >= n-t || y >= n-gap-t);
            }
            if (on) {
                int index = (dy+y)*stride+(dx+x)/8;
                bits[index] = bits[index] | (0x80 >> ((dx+x)&7));
            }
        }
    }
    a.dib(dc, r.left, r.top, width, height, 0, 0, width, height, m.bits, &image, 0, 0xcc0020);
}

struct Frame {
    Api api;
    Basic basic;
    Modern modern;
    Rect client_edge;
    CaptionLayout layout;
    Rect outer, bands[4];
    Vertex ramp[2];
    u64 icon;
    u32 states[3], edge, brush;
    int hot;
};

// These helpers run inside the guest callback, with only packet and stack data.
__attribute__((ms_abi, no_stack_protector))
u64 open_window(const Basic& b) {
    const char16_t name[] = u"WINDOW";
    return b.open ? b.open(0, name, b.dpi) : 0;
}

__attribute__((ms_abi, no_stack_protector))
void draw_button(const Api& a, const Basic& b, u64 theme, u64 dc, Rect r, u32 flags, int state) {
    if (theme) {
        // WP_CLOSEBUTTON / SMALLCLOSEBUTTON, MINBUTTON, MAXBUTTON, RESTOREBUTTON.
        int part = (flags & 15) == 0 ? (b.edge == 10 ? 19 : 18) :
                   (flags & 15) == 1 ? 15 : (flags & 15) == 2 ? 17 : 21;
        if (b.draw(theme, dc, part, flags & 0x100 ? 4 : state, &r, nullptr) >= 0) return;
    }
    a.button(dc, &r, 1, flags | (state == 3 ? 0x200 : 0));
}

__attribute__((ms_abi, no_stack_protector))
bool draw_basic(Frame* p, u64 theme, u64 dc) {
    auto& b = p->basic;
    // Aero has no DarkMode::Window. Tint the backing bands for opted-in
    // captions, retaining the native button strips.
    auto brush = b.background && p->api.brush && p->api.remove ? p->api.brush(b.background) : 0;
    bool painted = true;
    for (int i = 0; i < 4; ++i) {
        auto& r = p->bands[i];
        if (r.right <= r.left || r.bottom <= r.top) continue;
        if (brush) painted &= p->api.fill(dc, &r, brush) != 0;
        else if (b.draw(theme, dc, i ? b.edge+i-1 : b.caption, b.state, &r, nullptr) < 0) painted = false;
    }
    if (brush) p->api.remove(brush);
    return painted;
}

// Scalar USER32 callbacks run on the guest stack. All data, including
// writable RECTs and the UTF-16 title following the packet, lives there.
__attribute__((ms_abi, no_stack_protector))
u64 draw(u64 hwnd, u32 length, Frame* p, u64 dc) {
    auto& api = p->api;
    auto& b = p->basic;
    auto theme = open_window(b);
    // DrawThemeBackground uses source-over. Start both corners on transparent
    // black on every repaint, otherwise activation accumulates edge coverage.
    bool corners = theme && !b.background && b.caption <= 2 && api.pat;
    if (corners) {
        int side = p->bands[1].right;
        corners = api.pat(dc, 0, 0, side, side, 0x42) && // BLACKNESS, respects the DC clip
                  api.pat(dc, p->outer.right-side, 0, side, side, 0x42);
    }
    if (theme && !draw_basic(p, theme, dc)) {
        b.close(theme);
        theme = 0;
    }
    if (p->modern.background) {
        auto brush = api.brush(p->modern.background);
        if (!brush) return 0;
        for (auto& r : p->bands)
            if (r.right > r.left && r.bottom > r.top) api.fill(dc, &r, brush);
        api.remove(brush);
    } else if (!theme) {
        for (auto& r : p->bands)
            if (r.right > r.left && r.bottom > r.top) api.fill(dc, &r, p->edge ? 16 : 7);
        if (p->edge) api.edge(dc, &p->outer, p->edge, 15); // BF_RECT
        if (!p->brush) return 1;
        u32 mesh[] = {0, 1};
        if (!api.gradient || !api.gradient(dc, p->ramp, 2, mesh, 1, 0)) {
            Rect r{p->ramp[0].x, p->ramp[0].y, p->ramp[1].x, p->ramp[1].y};
            api.fill(dc, &r, p->brush);
        }
    }
    if (p->client_edge.right) api.edge(dc, &p->client_edge, 10, 15); // EDGE_SUNKEN
    auto& c = p->layout;
    auto icon = c.icon;
    // Only the real HICON is drawn; a failed DrawIconEx leaves the
    // caption backing, as in the original nonclient paint. Never invent
    // a placeholder box for a shared system icon.
    if (icon.right && p->icon)
        api.icon(dc, icon.left, icon.top, p->icon, icon.right-icon.left,
                 icon.bottom-icon.top, 0, 0, 3);
    if (length && c.text.left < c.text.right) {
        const auto title = reinterpret_cast<const char16_t*>(p+1);
        constexpr u32 flags = 0x8824; // SINGLELINE | VCENTER | NOPREFIX | END_ELLIPSIS
        if (!theme || b.background || !b.text || b.text(theme, dc, b.caption, b.state, title, length, flags, 0, &c.text) < 0)
            api.text(dc, title, length, &c.text, flags);
    }
    for (int i = 0; i < 3 && c.buttons[i].right; ++i) {
        int state = p->hot == i ? 2 : 1;
        if (p->modern.background) modern_button(api, p->modern, dc, c.buttons[i], p->states[i], state);
        else draw_button(api, b, theme, dc, c.buttons[i], p->states[i], state);
    }
    if (theme) b.close(theme);
    if (p->hot >= 0 && api.leave) {
        MouseTrack event{sizeof(event), 0x12, hwnd, 0, 0}; // TME_NONCLIENT | TME_LEAVE
        api.leave(&event);
    }
    if (p->modern.background)
        return static_cast<u64>(p->modern.active ? FrameAlpha::CompositedActive : FrameAlpha::CompositedInactive);
    return static_cast<u64>(theme && corners ? FrameAlpha::Corners : FrameAlpha::Opaque);
}

struct Track {
    Api api;
    Rect button;
    int x, y, client_x, client_y;
    u32 state;
    Basic basic;
    Rect caption;
    Modern modern;
};

__attribute__((ms_abi, no_stack_protector))
u64 track(u64 hwnd, u32, Track* p, u64) {
    auto& api = p->api;
    api.capture(hwnd);
    auto& b = p->basic;
    auto theme = open_window(b);
    bool pressed = false, inside = true, finished = false;
    u64 result = 0;
    for (;;) {
        if (api.owner() != hwnd) inside = false, finished = true;
        if (pressed != inside) {
            pressed = inside;
            if (auto dc = api.window_dc(hwnd)) {
                Rect r = p->button;
                // The button strip can be translucent. Restore its backing
                // pixels before drawing a new state, not the entire title.
                if (theme && !b.background) b.draw(theme, dc, b.caption, b.state, &p->caption, &r);
                if (theme && b.background && api.brush && api.remove) {
                    if (auto brush = api.brush(b.background)) {
                        api.fill(dc, &r, brush);
                        api.remove(brush);
                    }
                }
                if (p->modern.background) modern_button(api, p->modern, dc, r, p->state, pressed ? 3 : 1, true);
                else draw_button(api, b, theme, dc, r, p->state, pressed ? 3 : 1);
                api.release_dc(hwnd, dc);
            }
        }
        if (finished) break;
        Message m;
        int got = api.get(&m, 0, 0, 0);
        if (got <= 0 || m.code == 0x1f || (m.code == 0x100 && m.wp == 27)) {
            if (!got) api.quit(m.wp);
            inside = false;
            finished = true;
            continue;
        }
        // Fast clicks can already have a screen-space WM_NCLBUTTONUP in
        // the queue when capture starts. Later events are client-relative.
        bool nc = m.code == 0xa0 || m.code == 0xa2;
        if (nc || m.code == 0x200 || m.code == 0x202) {
            int x = i16(m.lp) + (nc ? -p->x : p->client_x);
            int y = i16(m.lp >> 16) + (nc ? -p->y : p->client_y);
            auto r = p->button;
            inside = m.hwnd == hwnd && x >= r.left && x < r.right && y >= r.top && y < r.bottom;
            if (m.code == 0xa2 || m.code == 0x202) {
                if (inside && api.owner() == hwnd) result = 1;
                finished = true;
                inside = false;
            }
        } else api.dispatch(&m);
    }
    if (theme) b.close(theme);
    if (api.owner() == hwnd) api.release();
    return result;
}

// The release may already be queued as NC, or arrive as client input
// under capture. MSG.pt is in screen coordinates in either case.
__attribute__((ms_abi, no_stack_protector))
u64 track_context(u64 hwnd, u32, Api* api, u64) {
    api->capture(hwnd);
    u64 point = 0;
    while (api->owner() == hwnd) {
        Message m;
        int got = api->get(&m, 0, 0, 0);
        if (got <= 0 || m.code == 0x1f || (m.code == 0x100 && m.wp == 27)) {
            if (!got) api->quit(m.wp);
            break;
        }
        if (m.code == 0xa5 || m.code == 0x205) {
            if (m.hwnd == hwnd && api->owner() == hwnd)
                point = (1ull << 32) | u16(m.x) | (u32(u16(m.y)) << 16);
            break;
        }
        api->dispatch(&m);
    }
    if (api->owner() == hwnd) api->release();
    return point;
}

bool caption_command_enabled(const WindowInfo& w, int i) {
    return i ? caption_enabled(w, i) : system_close_enabled(w);
}

bool button_enabled(const WindowInfo& w, int i) {
    return !(w.style & 0x08000000) && caption_command_enabled(w, i);
}

struct MoveSize {
    Api api;
    Rect initial;
    int step, min_width, min_height;
};

// Menu commands have no live mouse-down serial to pass to a compositor.
// Use the ordinary USER32 position path so WndProc can constrain each move.
__attribute__((ms_abi, no_stack_protector))
u64 move_size(u64 hwnd, u32 sizing, MoveSize* p, u64) {
    auto& a = p->api;
    Rect r = p->initial;
    a.send(hwnd, 0x231, 0, 0); // WM_ENTERSIZEMOVE
    a.capture(hwnd);
    int edge = 0;
    bool commit = false;
    while (a.owner() == hwnd) {
        Message m;
        int status = a.get(&m, 0, 0, 0);
        if (!status) a.quit(m.wp);
        if (status <= 0 || m.code == 0x1f || (m.code == 0x100 && m.wp == 27)) break;
        if (m.code == 0x202 || (m.code == 0x100 && m.wp == 13)) { commit = true; break; }
        if (m.code != 0x100 || m.wp < 37 || m.wp > 40) {
            a.dispatch(&m);
            continue;
        }
        int dx = m.wp == 37 ? -p->step : m.wp == 39 ? p->step : 0;
        int dy = m.wp == 38 ? -p->step : m.wp == 40 ? p->step : 0;
        if (!sizing) {
            r.left += dx; r.right += dx;
            r.top += dy; r.bottom += dy;
        } else {
            if (!edge) edge = dx ? (dx < 0 ? 1 : 2) : (dy < 0 ? 3 : 6);
            auto old = r;
            if (edge == 1) r.left += dx;
            if (edge == 2) r.right += dx;
            if (edge == 3) r.top += dy;
            if (edge == 6) r.bottom += dy;
            if (r.right-r.left < p->min_width || r.bottom-r.top < p->min_height) {
                r = old;
                continue;
            }
        }
        a.send(hwnd, sizing ? 0x214 : 0x216, edge, reinterpret_cast<u64>(&r));
        if (!a.position(hwnd, 0, r.left, r.top, r.right-r.left, r.bottom-r.top, 0x14)) break;
    }
    if (a.owner() == hwnd) a.release();
    if (!commit) {
        r = p->initial;
        a.position(hwnd, 0, r.left, r.top, r.right-r.left, r.bottom-r.top, 0x14);
    }
    a.send(hwnd, 0x232, 0, 0); // WM_EXITSIZEMOVE
    return 0;
}

u32 button_state(const WindowInfo& w, int i) {
    if (!i) return 0; // DFCS_CAPTIONCLOSE
    if (w.style & (i == 1 ? 0x1000000 : 0x20000000)) return 3; // RESTORE
    return i == 1 ? 2 : 1; // MAX, MIN
}
} // namespace

u64 paint_native_frame(Call& c, const WindowInfo& w, bool active, WindowCompletion done, FrameClip clip) {
    const auto& api = frame_api();
    auto m = frame_metrics(w.style, w.exstyle, w.dpi);
    int b = m.caption_inset(), width = w.width, height = w.height;
    auto length = std::min<size_t>(w.title.size(), 8192);
    auto mode = frame_visual(w);
    bool modern = mode == FrameMode::Composited;
    if (modern && (!api.dib || !api.brush || !api.remove)) return done(c, 0);
    auto layout = caption_layout(w, m, mode);
    size_t scratch = modern ? button_bytes(layout.buttons[0]) : 0;
    u64 rsp = c.rsp(), size = sizeof(Frame) + align_up((length+1)*2, 4) + scratch, ptr = align_down(rsp-size, 16);
    if (!api.fill || !api.edge || !api.text || !api.icon || !api.button || rsp < size ||
        !AddressSpace::get().writable(ptr, size)) return done(c, 0);
    auto dc = acquire_menu_dc(w.hwnd, true, w.dpi);
    if (!dc) return done(c, 0);
    clip_dc(dc, clip);
    Frame f{};
    f.api = api;
    f.outer = {0, 0, width, height};
    f.edge = b >= 2 ? (w.exstyle & 0x200 && !m.caption ? 10 : 5) : 0;
    f.bands[0] = {0, 0, width, b + m.caption};
    f.bands[1] = {0, b + m.caption, b, height-b};
    f.bands[2] = {width-b, b + m.caption, width, height-b};
    f.bands[3] = {0, height-b, width, height};
    f.hot = -1;
    if (modern) {
        f.modern = modern_style(w, active, gp<u8>(ptr+size-scratch));
        menu_dc_color(dc, f.modern.ink);
    }
    if ((modern || m.maximized) && (w.exstyle & 0x200)) {
        int inset = m.border - client_edge;
        f.client_edge = {inset, inset+m.caption, width-inset, height-inset};
    }
    if (m.caption && width > 2*b && height >= b + m.caption) {
        if (mode == FrameMode::Basic) f.basic = basic_style(w, active);
        f.layout = layout;
        if (mode != FrameMode::Classic && hover.hwnd == w.hwnd && !(w.style & 0x08000000))
            f.hot = hover.button;
        const auto& wnd = user_view()->windows[u16(w.hwnd)];
        f.icon = wnd.small_icon ? wnd.small_icon : wnd.large_icon;
        if (!f.icon) f.icon = w.class_small_icon ? w.class_small_icon : w.class_large_icon;
        if (!f.icon) f.icon = user_view()->default_small_icon;
        // A modal dialog blocks input to its owner, but DWM still draws the
        // owner's normal glyphs at inactive opacity for available commands.
        for (int i = 0; i < m.buttons; ++i) {
            bool enabled = modern ? caption_command_enabled(w, i) : button_enabled(w, i);
            f.states[i] = button_state(w, i) | (enabled ? 0 : 0x100);
        }
        if (!modern) {
            const auto& colors = session_colors();
            menu_dc_color(dc, f.basic.background ? (active ? 0xffffff : 0xcccccc) : colors[active ? 9 : 19]);
            auto vertex = [](int x, int y, u32 color) -> Vertex {
                return {x, y, u16(color << 8), u16(color & 0xff00), u16((color >> 8) & 0xff00), 0};
            };
            f.brush = active ? 3 : 4;
            f.ramp[0] = vertex(b, b, colors[active ? 2 : 3]);
            f.ramp[1] = vertex(width-b, b + m.caption - !m.maximized, colors[active ? 27 : 28]);
        }
    }
    *gp<Frame>(ptr) = f;
    auto title = gp<char16_t>(ptr + sizeof(Frame));
    std::memcpy(title, w.title.data(), length*2);
    title[length] = 0;
    WindowInfo entry{};
    entry.pid = process().pid;
    entry.tid = t_self->tid;
    entry.dpi = w.dpi;
    entry.hwnd = w.hwnd;
    entry.proc = reinterpret_cast<u64>(draw);
    c.reg(REG_RSP) = ptr;
    return call_window_proc(c, entry, length, ptr, dc, [rsp, dc, done = std::move(done)](Call& next, u64 result) {
        next.reg(REG_RSP) = rsp;
        release_menu_dc(dc);
        return done(next, result);
    });
}

u64 frame_motion(Call& c, u64 hwnd, u32 hit) {
    int i = hit == 20 ? 0 : hit == 9 ? 1 : hit == 8 ? 2 : -1;
    if (user_view()->capture) i = -1;
    if ((i < 0 && !hover.hwnd) || (hover.hwnd == hwnd && hover.button == i)) return 1;
    auto old = hover;
    hover = {};
    bool switching = old.hwnd && i >= 0 && old.hwnd != hwnd;
    WindowRequest req{WindowOp::Lookup};
    req.window.hwnd = old.hwnd ? old.hwnd : hwnd;
    auto reply = client().window(req);
    auto& w = reply.window;
    auto resume = [=](Call& call) {
        return switching ? frame_motion(call, hwnd, hit) : 1;
    };
    if (reply.error || w.parent || w.tid != t_self->tid) return resume(c);
    auto mode = frame_visual(w);
    auto m = frame_metrics(w.style, w.exstyle, w.dpi);
    if (mode == FrameMode::Classic || !m.buttons) return resume(c);
    auto layout = caption_layout(w, m, mode);
    Rect damage = old.hwnd ? layout.buttons[old.button] : Rect{};
    if (!switching && i >= 0 && i < m.buttons && layout.buttons[i].right && button_enabled(w, i)) {
        hover = {hwnd, i};
        auto r = layout.buttons[i];
        if (!damage.right) damage = r;
        damage.left = std::min(damage.left, r.left);
        damage.right = std::max(damage.right, r.right);
    }
    if (!damage.right) return resume(c);
    auto s = surface(w.hwnd);
    if (!s) return resume(c);
    auto clip = std::make_shared<std::vector<Rect>>(1, damage);
    return paint_native_frame(c, w, user_view()->foreground == w.hwnd, [s, damage, resume](Call& call, u64) {
        present(*s, damage.left, damage.top, damage.right-damage.left, damage.bottom-damage.top);
        return resume(call);
    }, clip);
}

u64 track_caption_button(Call& c, const WindowInfo& w, int hit, u64 point) {
    const auto& api = frame_api();
    int i = hit == 20 ? 0 : 10-hit;
    auto m = frame_metrics(w.style, w.exstyle, w.dpi);
    if (w.tid != t_self->tid || i >= m.buttons || !button_enabled(w, i)) return 0;
    auto mode = frame_visual(w);
    bool modern = mode == FrameMode::Composited;
    if (modern && (!api.dib || !api.brush || !api.remove)) return 0;
    auto r = caption_layout(w, m, mode).buttons[i];
    auto client_area = frame_insets(w);
    size_t size = sizeof(Track) + (modern ? button_bytes(r) : 0);
    u64 rsp = c.rsp(), ptr = align_down(rsp-size, 16);
    if (!r.right || !api.button || !api.capture || !api.owner || !api.release || !api.get || !api.quit ||
        !api.dispatch || !api.window_dc || !api.release_dc || !AddressSpace::get().writable(ptr, size)) return 0;
    hover = {};
    *gp<Track>(ptr) = {api, r, w.x, w.y, client_area.left, client_area.top, button_state(w, i),
                       mode == FrameMode::Basic ? basic_style(w, true) : Basic{}, {0, 0, w.width, m.caption_inset()+m.caption},
                       modern ? modern_style(w, user_view()->foreground == w.hwnd, gp<u8>(ptr+sizeof(Track))) : Modern{}};
    auto entry = w;
    entry.proc = reinterpret_cast<u64>(track);
    c.reg(REG_RSP) = ptr;
    return call_window_proc(c, entry, 0, ptr, 0, [rsp, hwnd = w.hwnd, i, point](Call& next, u64 accept) -> u64 {
        next.reg(REG_RSP) = rsp;
        if (!accept) return 0;
        WindowRequest request{WindowOp::Lookup};
        request.window.hwnd = hwnd;
        auto current = client().window(request);
        auto& target = current.window;
        if (current.error || !button_enabled(target, i) || i >= frame_metrics(target.style, target.exstyle).buttons) return 0;
        u32 command = !i ? 0xf060 : button_state(target, i) == 3 ? 0xf120 : i == 1 ? 0xf030 : 0xf020;
        return call_window_proc(next, target, 0x112, command, point, [](Call&, u64) { return 0; });
    });
}

u64 track_caption_context(Call& c, const WindowInfo& w) {
    const auto& api = frame_api();
    u64 rsp = c.rsp(), ptr = align_down(rsp - sizeof(Api), 16);
    if (!api.capture || !api.owner || !api.release || !api.get || !api.quit || !api.dispatch ||
        !AddressSpace::get().writable(ptr, sizeof(Api))) return 0;
    *gp<Api>(ptr) = api;
    auto entry = w;
    entry.proc = reinterpret_cast<u64>(track_context);
    c.reg(REG_RSP) = ptr;
    return call_window_proc(c, entry, 0, ptr, 0, [rsp, hwnd = w.hwnd](Call& next, u64 point) -> u64 {
        next.reg(REG_RSP) = rsp;
        if (!point) return 0;
        WindowRequest request{WindowOp::Lookup};
        request.window.hwnd = hwnd;
        auto current = client().window(request);
        if (current.error) return 0;
        auto& target = current.window;
        int hit = frame_hit_test(target, i16(point), i16(point >> 16), frame_visual(target));
        if (hit != 2 && hit != 3) return 0;
        return call_window_proc(next, target, 0x7b, hwnd, u32(point), [](Call&, u64) { return 0; });
    });
}

u64 keyboard_move_size(Call& c, const WindowInfo& w, bool sizing) {
    const auto& api = frame_api();
    u64 rsp = c.rsp(), ptr = align_down(rsp-sizeof(MoveSize), 16);
    if (w.parent || (w.style & 0x09000000) || !api.capture || !api.owner || !api.release || !api.get ||
        !api.dispatch || !api.quit || !api.send || !api.position || !AddressSpace::get().writable(ptr, sizeof(MoveSize))) return 0;
    auto f = frame_insets(w);
    *gp<MoveSize>(ptr) = {api, {w.x, w.y, i32(i64(w.x)+w.width), i32(i64(w.y)+w.height)},
                          frame_px(8, w.dpi), f.left + f.right + 1, f.top + f.bottom + 1};
    auto entry = w;
    entry.proc = reinterpret_cast<u64>(move_size);
    c.reg(REG_RSP) = ptr;
    return call_window_proc(c, entry, sizing, ptr, 0, [rsp](Call& next, u64) {
        next.reg(REG_RSP) = rsp;
        return 0;
    });
}
} // namespace nt
