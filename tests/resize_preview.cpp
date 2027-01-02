#include "display_preview.hpp"
#include "menu_layout.hpp"
#include <cassert>
#include <numeric>
#include <vector>

using namespace nt;

static void check_mask(int dpi) {
    DisplayPacket p{};
    p.frame_mode = FrameMode::Composited;
    p.style = 0xcf0000;
    p.render_dpi = dpi;
    p.frame_color = 0x66757575;
    FrameMask mask;
    int w = frame_px(100, dpi), h = frame_px(70, dpi);
    int t = (dpi + 48) / 96;
    int l = padded_frame(dpi) - t, r = w - 1 - l, b = h - 1 - l;
    mask.reset(p, w, h, dpi);
    constexpr u32 paper = 0xffabcdef, stroke = 0x662f2f2f;
    std::vector<u32> row(w), partial(w);
    bool mixed = false;
    for (int y = 0; y < h; ++y) {
        std::fill(row.begin(), row.end(), paper);
        mask.apply(row.data(), y, 0, w);
        std::fill(partial.begin(), partial.end(), paper);
        for (int x = 0; x < w; ++x) mask.apply(partial.data(), y, x, 1);
        assert(row == partial);
        for (int x = 0; x < w; ++x) {
            auto pixel = row[x], alpha = pixel >> 24;
            assert(pixel == row[w - 1 - x]);
            if (x < l || x > r || y > b) assert(pixel == 0);
            if (alpha && alpha != 255 && alpha != 102) mixed = true;
            for (int i : {0, 8, 16}) assert(((pixel >> i) & 255) <= alpha);
        }
        if (y < t || (y <= b && y > b-t)) assert(row[w/2] == stroke);
        if (y == t || y == b-t) assert(row[w/2] == paper);
        if (y == b-t) assert(!row[l+t]); // first client pixel at the bottom corner
        if (y == h/2) {
            for (int i = 0; i < t; ++i) assert(row[l+i] == stroke);
            assert(row[l+t] == paper);
        }
    }
    assert(mixed);
    mask.reset(p, w, h, dpi, true);
    mask.apply(row.data(), 0, 0, w);
    assert(row[l] == 0xff757575);
    mask.reset(p, 1, 1, dpi);
    mask.apply(row.data(), 0, 0, 1);
    assert(row[0] == stroke);
    p.style |= 0x01000000;
    mask.reset(p, w, h, dpi);
    assert(!mask.enabled());
    assert(!pixel_margin(p, dpi));
    WindowInfo wmax{};
    wmax.style = p.style | vertical_scroll | horizontal_scroll;
    wmax.width = w;
    wmax.height = h;
    wmax.menu = 1;
    wmax.dpi = dpi;
    for (u32 edge : {0u, 0x200u}) {
        wmax.exstyle = edge;
        auto f = frame_insets(wmax);
        int e = edge ? 2 : 0;
        assert(f.left == e && f.top == caption_height(dpi) + e + menu_bar_height(dpi));
        assert(f.right == e + frame_px(17, dpi) && f.bottom == f.right);
        for (auto mode : {FrameMode::Classic, FrameMode::Basic, FrameMode::Composited}) {
            auto hit = [&](int x, int y) { return frame_hit_test(wmax, x, y, mode); };
            assert(hit(w-1, 0) == 20 && hit(e, f.top-1) == 5);
            assert(hit(e, f.top) == 1 && hit(w-1-e, f.top) == 7 && hit(e, h-1-e) == 6);
            if (edge) assert(hit(0, f.top) == 18 && hit(w/2, caption_height(dpi)) == 18);
            auto multi = wmax;
            multi.menu_rows = 3;
            multi.height += 2 * menu_item_height(dpi);
            auto rows = frame_insets(multi);
            assert(rows.top == f.top + 2 * menu_item_height(dpi));
            assert(frame_hit_test(multi, e, rows.top - 1, mode) == 5);
            assert(frame_hit_test(multi, e, rows.top, mode) == 1);
        }
    }
}

static void check_menu(int dpi) {
    WindowInfo menu{};
    menu.style = 0x90000000;
    menu.exstyle = 0x08000088;
    menu.class_name = u"ComboLBox";
    assert(window_frame(menu, FrameMode::Composited) == FrameMode::Basic);
    menu.class_name = u"#32768";
    assert(window_frame(menu, FrameMode::Basic) == FrameMode::Basic);
    assert(window_frame(menu, FrameMode::Composited) == FrameMode::Composited);
    menu.shaped = true;
    assert(window_frame(menu, FrameMode::Composited) == FrameMode::Basic);
    menu.shaped = false;
    menu.exstyle |= 0x80000;
    assert(window_frame(menu, FrameMode::Composited) == FrameMode::Basic);

    DisplayPacket p{};
    p.role = WindowRole::Menu;
    p.style = menu.style;
    p.render_dpi = dpi;
    p.frame_mode = FrameMode::Composited;
    p.frame_color = 0xff808080;
    int w = frame_px(80, dpi), h = frame_px(26, dpi), t = frame_px(1, dpi), r = frame_px(4, dpi);
    FrameMask mask;
    mask.reset(p, w, h, dpi);
    assert(mask.enabled());
    constexpr u32 fill = 0xff2c2c2c;
    std::vector<u32> top(w, fill), bottom(w, fill);
    mask.apply(top.data(), 0, 0, w);
    mask.apply(bottom.data(), h - 1, 0, w);
    assert(top == bottom && !top.front() && !top.back());
    assert(top[r] == p.frame_color && top[w-1-r] == p.frame_color);
    assert(std::any_of(top.begin(), top.begin() + r, [](u32 pixel) { return pixel && (pixel >> 24) < 255; }));
    std::fill(top.begin(), top.end(), fill);
    mask.apply(top.data(), r, 0, w);
    assert(top[t-1] == p.frame_color && top[t] == fill && top[w-t] == p.frame_color);
    p.frame_mode = FrameMode::Basic;
    mask.reset(p, w, h, dpi);
    assert(!mask.enabled());
}

static void check_layered(int dpi) {
    WindowInfo w{};
    DisplayPacket p{};
    p.style = w.style = 0xcf0000;
    p.exstyle = w.exstyle = 0x80000;
    p.render_dpi = w.dpi = dpi;
    p.width = w.width = frame_px(400, dpi);
    p.height = w.height = frame_px(250, dpi);
    p.flags = DisplayPacket::CaptionAlpha;
    for (u32 flags : {0, 1, 2, 3}) {
        p.layer_flags = w.layer_flags = flags;
        bool uniform = flags == 2;
        assert(window_frame(w, FrameMode::Composited) == (uniform ? FrameMode::Composited : FrameMode::Basic));
        assert(alpha_extent(p, p) == (uniform ? padded_frame(dpi) : 0));
        assert(preview_grid(p, w.width, w.height, w.width+10, w.height, dpi).partitioned == uniform);
    }
    p.layer_flags = w.layer_flags = 2;
    p.shaped = w.shaped = true;
    assert(window_frame(w, FrameMode::Composited) == FrameMode::Basic && !alpha_extent(p, p));
    p.flags = DisplayPacket::LayeredAlpha;
    assert(alpha_extent(p, p) == p.width);
    assert(fade_pixel(0x80604020, 128) == 0x40302010);
    assert(fade_pixel(0xff102030, 255) == 0xff102030 && !fade_pixel(0xff102030, 0));
}

static void check_buffer_edges() {
    // Regedit View at 200%: 265 guest rows occupy 133 logical units.
    BufferAxis menu{265, 266, true, 2};
    assert(menu.sample(261) == 261 && menu.sample(262) == 262);
    assert(menu.sample(263) == 262); // padding, not the first stroke row
    assert(menu.sample(264) == 263 && menu.sample(265) == 264);
    assert(menu.edge(262) == 262 && menu.edge(263) == 264);
    BufferAxis window{287, 288, true, 0};
    // A client-drawn outline has no frame metrics. Keep its last column
    // exactly once and include both copies of the adjacent pixel in damage.
    assert(window.sample(285) == 285 && window.sample(286) == 285 && window.sample(287) == 286);
    assert(window.edge(285) == 285 && window.edge(286) == 287);
    BufferAxis shrink{301, 300, true, 3};
    assert(shrink.sample(296) == 296 && shrink.sample(297) == 298 && shrink.sample(299) == 300);
    // A one-pixel source repaint must update exactly its destination samples,
    // including a repeated padding pixel or an omitted row on shrink.
    for (auto axis : {menu, window, shrink, BufferAxis{301, 300, true, 0}, BufferAxis{53, 54, true, 1},
                      BufferAxis{1, 2, true, 0}, BufferAxis{2, 1, true, 2}, BufferAxis{3, 5, true, 4}}) {
        assert(axis.edge(0) == 0 && axis.edge(axis.src) == axis.dst);
        for (int x = 0; x < axis.dst; ++x) {
            int s = axis.sample(x);
            assert(s >= 0 && s < axis.src);
            assert(axis.edge(s) <= x && x < axis.edge(s + 1));
            if (x < axis.direct()) assert(s == x);
        }
    }
}

// Greedy wrap shared by the server inset and the client bar layout:
// break flags force a line, an item that would overhang starts a new one,
// and an item wider than the line still gets its own line.
static void check_menu_wrap() {
    auto rows = [](const std::vector<int>& widths, const std::vector<u32>& types, int available) {
        u32 rows = 1;
        int x = 0;
        for (size_t i = 0; i < widths.size(); ++i) {
            if (i && menu_new_line(x, widths[i], available, types[i])) {
                ++rows;
                x = 0;
            }
            x += widths[i];
        }
        return rows;
    };
    assert(rows({50, 50, 50}, {0, 0, 0}, 200) == 1);
    assert(rows({50, 50, 50}, {0, 0, 0}, 100) == 2); // exact fit stays on the line
    assert(rows({50, 50, 50}, {0, 0, 0}, 99) == 3);
    assert(rows({50, 50, 50}, {0, 0x20, 0}, 200) == 2); // MFT_MENUBARBREAK
    assert(rows({50, 50, 50}, {0, 0x40, 0}, 200) == 2); // MFT_MENUBREAK
    assert(rows({50, 50, 50}, {0x40, 0, 0}, 200) == 1); // break on first item
    assert(rows({50, 200, 50}, {0, 0, 0}, 100) == 3); // oversize item alone
    assert(rows({0, 0, 0}, {0, 0, 0}, 0) == 1); // degenerate width
    assert(rows({50}, {0}, 10) == 1);
    assert(rows({50, 50}, {0, 0}, -1) == 2);
}

int main() {
    check_menu_wrap();
    check_buffer_edges();
    DisplayPacket state{};
    state.style = 0x00cf0000;
    // Distinct nonzero texels make skipped, displaced and transparent
    // pixels observable even at the seams of the caption/button strip.
    for (int dpi : {96, 120, 144, 168, 192, 288}) {
        check_layered(dpi);
        check_mask(dpi);
        check_menu(dpi);
        WindowInfo window{};
        window.width = 640;
        window.style = state.style;
        window.dpi = dpi;
        auto layout = caption_layout(window, frame_metrics(window.style, 0, dpi), FrameMode::Composited);
        assert(layout.icon.left == 2 * padded_frame(dpi));
        assert(layout.text.left == layout.icon.right + frame_px(5, dpi));
        if (dpi == 192) {
            assert(layout.icon.left - frame_margin(state.style, 0, dpi) == 15);
            assert(layout.text.left - frame_margin(state.style, 0, dpi) == 57);
        }
        auto m = frame_metrics(state.style, state.exstyle, dpi);
        int buttons = m.border + 3 * m.button;
        int bottom = m.border + frame_px(scroll_thickness + 4, dpi) + menu_bar_height(dpi);
        int sw = frame_px(320, dpi), sh = frame_px(180, dpi);
        std::vector<u32> source(sw * sh);
        std::iota(source.begin(), source.end(), 1u);
        for (int dw : {1, sw - 91, sw, sw + 153}) {
            for (int dh : {1, sh - 75, sh, sh + 97}) {
                for (bool shaped : {false, true}) {
                    state.shaped = shaped;
                    auto grid = preview_grid(state, sw, sh, dw, dh, dpi);
                    std::vector<u32> target(dw * dh);
                    preview_copy(grid, source.data(), target.data());
                    for (int y = 0; y < dh; ++y) {
                        for (int x = 0; x < dw; ++x) {
                            u32 p = target[y * dw + x];
                            assert(p && p <= source.size());
                            if (shaped || dw == 1 || dh == 1) {
                                assert(p == source[y * sh / dh * sw + x * sw / dw]);
                            } else if (y < m.border + m.caption && x >= dw - buttons) {
                                assert(p == source[y * sw + sw - (dw - x)]);
                            } else if (y >= dh - m.border && x >= dw - m.border) {
                                assert(p == source[(sh - (dh - y)) * sw + sw - (dw - x)]);
                            } else if (x < std::min(sw, dw) - buttons && y < std::min(sh, dh) - bottom) {
                                assert(p == source[y * sw + x]);
                            }
                        }
                    }
                }
            }
        }
    }
}
