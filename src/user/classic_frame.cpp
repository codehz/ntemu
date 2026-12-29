#include <algorithm>
#include <cstring>
#include "boot.hpp"
#include "csr.hpp"
#include "frame.hpp"
#include "frame_geometry.hpp"
#include "gdi/menu_gdi.hpp"
#include "image.hpp"
#include "kernel_client.hpp"
#include "menu.hpp"
#include "user_table.hpp"
#include "vm.hpp"

namespace nt {
namespace {
struct Vertex { int x, y; u16 red, green, blue, alpha; };
struct Message { u64 hwnd; u32 code, pad; u64 wp, lp; u32 time; i32 x, y; u32 extra; };
using Rect = WindowRect;
struct Api {
    i32 (__attribute__((ms_abi)) *fill)(u64, const Rect*, u64);
    i32 (__attribute__((ms_abi)) *edge)(u64, Rect*, u32, u32);
    i32 (__attribute__((ms_abi)) *button)(u64, Rect*, u32, u32);
    i32 (__attribute__((ms_abi)) *text)(u64, const char16_t*, int, Rect*, u32);
    i32 (__attribute__((ms_abi)) *icon)(u64, int, int, u64, int, int, u32, u64, u32);
    i32 (__attribute__((ms_abi)) *gradient)(u64, Vertex*, u32, u32*, u32, u32);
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
        if (name.ends_with(u"\\SYSTEM32\\GDI32.DLL"))
            a.gradient = reinterpret_cast<decltype(a.gradient)>(pe_export(base, "GdiGradientFill"));
        if (!name.ends_with(u"\\SYSTEM32\\USER32.DLL")) continue;
        a.fill = reinterpret_cast<decltype(a.fill)>(pe_export(base, "FillRect"));
        a.edge = reinterpret_cast<decltype(a.edge)>(pe_export(base, "DrawEdge"));
        a.button = reinterpret_cast<decltype(a.button)>(pe_export(base, "DrawFrameControl"));
        a.text = reinterpret_cast<decltype(a.text)>(pe_export(base, "DrawTextW"));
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

struct Frame {
    Api api;
    ClassicCaption layout;
    Rect outer, bands[4];
    Vertex ramp[2];
    u64 icon;
    u32 states[3], edge, brush;
};

// Scalar USER32 callbacks run on the guest stack. All data, including
// writable RECTs and the UTF-16 title following the packet, lives there.
__attribute__((ms_abi, no_stack_protector))
u64 draw(u64 hwnd, u32 length, Frame* p, u64 dc) {
    auto& api = p->api;
    for (auto& r : p->bands)
        if (r.right > r.left && r.bottom > r.top) api.fill(dc, &r, p->edge ? 16 : 7);
    if (p->edge) api.edge(dc, &p->outer, p->edge, 15); // BF_RECT
    if (!p->brush) return 1;
    u32 mesh[] = {0, 1};
    if (!api.gradient || !api.gradient(dc, p->ramp, 2, mesh, 1, 0)) {
        Rect r{p->ramp[0].x, p->ramp[0].y, p->ramp[1].x, p->ramp[1].y};
        api.fill(dc, &r, p->brush);
    }
    auto& c = p->layout;
    auto icon = c.icon;
    if (icon.right && !api.icon(dc, icon.left, icon.top, p->icon, icon.right-icon.left,
                                icon.bottom-icon.top, 0, 0, 3)) {
        // Shared system HICONs may not have a process-local bitmap.
        api.edge(dc, &icon, 5, 0x80f); // EDGE_RAISED | BF_RECT | BF_MIDDLE
        Rect bar{icon.left+2, icon.top+2, icon.right-2, icon.top+(icon.bottom-icon.top)/3};
        api.fill(dc, &bar, 14);
    }
    if (length && c.text.left < c.text.right)
        api.text(dc, reinterpret_cast<const char16_t*>(p+1), length, &c.text, 0x8824); // SINGLELINE | VCENTER | NOPREFIX | END_ELLIPSIS
    for (int i = 0; i < 3 && c.buttons[i].right; ++i)
        api.button(dc, &c.buttons[i], 1, p->states[i]); // DFC_CAPTION
    return 1;
}

struct Track {
    Api api;
    Rect button;
    int x, y, client_x, client_y;
    u32 state;
};

__attribute__((ms_abi, no_stack_protector))
u64 track(u64 hwnd, u32, Track* p, u64) {
    auto& api = p->api;
    api.capture(hwnd);
    bool pressed = false, inside = true, finished = false;
    u64 result = 0;
    for (;;) {
        if (api.owner() != hwnd) inside = false, finished = true;
        if (pressed != inside) {
            pressed = inside;
            if (auto dc = api.window_dc(hwnd)) {
                Rect r = p->button;
                api.button(dc, &r, 1, p->state | (pressed ? 0x200 : 0)); // DFCS_PUSHED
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
    if (api.owner() == hwnd) api.release();
    return result;
}

bool button_enabled(const WindowInfo& w, int i) {
    return !(w.style & 0x08000000) && (i ? caption_enabled(w, i) : system_close_enabled(w));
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

u64 paint_classic_frame(Call& c, const WindowInfo& w, bool active, WindowCompletion done, FrameClip clip) {
    const auto& api = frame_api();
    auto m = frame_metrics(w.style, w.exstyle, w.dpi);
    int b = m.border, width = w.width, height = w.height;
    auto length = std::min<size_t>(w.title.size(), 8192);
    u64 rsp = c.rsp(), size = sizeof(Frame) + (length+1)*2, ptr = align_down(rsp-size, 16);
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
    f.bands[1] = {0, height-b, width, height};
    f.bands[2] = {0, b + m.caption, b, height-b};
    f.bands[3] = {width-b, b + m.caption, width, height-b};
    if (m.caption && width > 2*b && height >= b + m.caption) {
        f.layout = classic_caption(w, m);
        const auto& wnd = user_view()->windows[u16(w.hwnd)];
        f.icon = wnd.small_icon ? wnd.small_icon : wnd.large_icon;
        if (!f.icon) f.icon = w.class_small_icon ? w.class_small_icon : w.class_large_icon;
        if (!f.icon) f.icon = user_view()->default_small_icon;
        for (int i = 0; i < m.buttons; ++i)
            f.states[i] = button_state(w, i) | (button_enabled(w, i) ? 0 : 0x100);
        const auto& colors = session_colors();
        menu_dc_color(dc, colors[active ? 9 : 19]);
        auto vertex = [](int x, int y, u32 color) -> Vertex {
            return {x, y, u16(color << 8), u16(color & 0xff00), u16((color >> 8) & 0xff00), 0};
        };
        f.brush = active ? 3 : 4;
        f.ramp[0] = vertex(b, b, colors[active ? 2 : 3]);
        f.ramp[1] = vertex(width-b, b + m.caption - 1, colors[active ? 27 : 28]);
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

u64 track_caption_button(Call& c, const WindowInfo& w, int hit, u64 point) {
    const auto& api = frame_api();
    int i = hit == 20 ? 0 : 10-hit;
    auto m = frame_metrics(w.style, w.exstyle, w.dpi);
    if (w.tid != t_self->tid || i >= m.buttons || !button_enabled(w, i)) return 0;
    auto r = classic_caption(w, m).buttons[i];
    auto client_area = frame_insets(w);
    u64 rsp = c.rsp(), ptr = align_down(rsp-sizeof(Track), 16);
    if (!r.right || !api.button || !api.capture || !api.owner || !api.release || !api.get || !api.quit ||
        !api.dispatch || !api.window_dc || !api.release_dc || !AddressSpace::get().writable(ptr, sizeof(Track))) return 0;
    *gp<Track>(ptr) = {api, r, w.x, w.y, client_area.left, client_area.top, button_state(w, i)};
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
