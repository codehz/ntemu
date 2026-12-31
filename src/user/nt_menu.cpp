#include "abi/callbacks.hpp"
#include "abi/environment.hpp"
#include <algorithm>
#include <chrono>
#include <deque>
#include <map>
#include <numbers>
#include <optional>
#include "menu_position.hpp"
#include "menu_layout.hpp"
#include "message_internal.hpp"
#include <cairo/cairo.h>
#include <unistd.h>
#include "callback.hpp"
#include "image.hpp"
#include "menu.hpp"
#include "menu_text.hpp"
#include "gdi/menu_gdi.hpp"
#include "system_colors.hpp"
#include "theme_paint.hpp"
#include "frame.hpp"
#include "frame_geometry.hpp"
#include "kernel_client.hpp"
#include "surface.hpp"
#include "paint_surface.hpp"
#include "user/user_view.hpp"
#include "abi/user_shared.hpp"
#include "user_wait.hpp"
#include "vm.hpp"

namespace nt {
// Win11 x64 __ClientLoadMenu. USER32 selects the MUI resource and parses
// the template; names are either integer IDs or guest string pointers.
u64 load_menu_resource(Call& c, u64 module, u64 name, WindowCompletion done) {
    struct LoadMenu { u64 capture[5], module, reserved, name; } packet{{}, module, 0, name};
    auto complete = [done = std::move(done)](Call& next, NTSTATUS status, u64 output, u32 size) {
        if (!ok(status) || size != 24 || !AddressSpace::get().readable(output, size)) return done(next, 0);
        return done(next, *gp<u64>(output));
    };
    auto status = dispatch_user_callback(c, callback_slot::LoadMenu, &packet, sizeof(packet), complete);
    return ok(status) ? 0 : complete(c, status, 0, 0);
}

namespace {
u64 fail(u32 error) {
    *gp<u32>(t_self->teb + teb::LastErrorValue) = error;
    return 0;
}

WindowReply window(u64 hwnd, WindowOp op = WindowOp::Lookup) {
    WindowRequest request{op};
    request.window.hwnd = hwnd;
    return client().window(request);
}

struct Item {
    u32 id;
    bool enabled, checked, radio, separator;
    u64 submenu;
    MenuLabel label;
    int caption, shortcut, text_height;
    u32 dpi;
    u64 data, bitmap, checked_bitmap, unchecked_bitmap;
    u32 type, state;
    bool custom() const { return (type & 0x100) || bitmap == UINT64_MAX; }
    int width() const {
        return frame_px(menu_tab_width(caption), dpi) + (bitmap && !custom() ? menu_item_height(dpi) : 0);
    }
    int text_top(int y, int height) const { return y + (height - text_height) / 2; }
    bool operator==(const Item&) const = default;
    bool matches(u32 key) const {
        auto upper = [](u32 ch) { return ch >= 'a' && ch <= 'z' ? ch - 32 : ch; };
        return label.mnemonic >= 0 && upper(label.caption[label.mnemonic]) == upper(key);
    }
};

std::vector<Item> entries(u64 handle, u32 dpi) {
    std::vector<Item> result;
    if (!handle) return result;
    auto shared = user_view();
    if (!shared) return result;
    auto& m = shared->menus[u16(handle)];
    if (m.handle != handle) return result;
    result.reserve(m.count);
    auto base = reinterpret_cast<const u8*>(shared);
    auto items = reinterpret_cast<const UserMenuItem*>(base + m.items);
    // A hinted device cell is not the scaled 96-DPI cell (17 -> 31 at 200%).
    int text_height = dpi == 96 ? 0 : menu_text_height(dpi);
    for (u32 i = 0; i < m.count; ++i) {
        auto& v = items[i];
        bool separator = v.type & 0x800;
        auto sub = v.submenu ? reinterpret_cast<const UserMenu*>(base + v.submenu)->handle : 0;
        auto text = reinterpret_cast<const char16_t*>(base + v.text);
        result.push_back({v.id, !separator && !(v.state & 3), bool(v.state & 8), bool(v.type & 0x200), separator, sub,
                          MenuLabel({text, v.length}), int(v.caption_width), int(v.shortcut_width),
                          text_height ? text_height : int(v.text_height), dpi, v.data, v.bitmap, v.checked,
                          v.unchecked, v.type, v.state});
    }
    return result;
}

std::vector<MenuRow> measure_rows(const std::vector<Item>& items) {
    std::vector<MenuRow> rows;
    rows.reserve(items.size());
    size_t first = 0;
    for (auto& item : items) {
        // Convert MFS to ODS independently of the bar's activation state.
        u32 state = (item.state & 3 ? 4 : 0) | ((item.state & 1) << 1) | (item.state & 8) |
                    ((item.state & 0x1000) >> 7) | ((item.state & 0x100) >> 2) | ((item.state & 0x80) >> 7);
        if (item.type & menu_break_mask) first = rows.size();
        rows.push_back({item.id, state, item.data, first, item.custom()});
    }
    return rows;
}

// Each bar line starts at the left edge, each popup column at the top.
// Keep rectangles content-relative so DC, screen and capture coordinates all
// use the same layout, including the unoccupied space under a short column.
MenuMeasuredLayout arrange(const std::vector<Item>& items, u32 dpi, bool popup,
                           std::shared_ptr<MenuLayout> layout = {}, int available = 0) {
    if (!layout) {
        layout = std::make_shared<MenuLayout>();
        layout->rows = measure_rows(items);
    }
    auto& rows = layout->rows;
    if (!popup) {
        int x = 0, y = 0, height = menu_item_height(dpi);
        for (size_t i = 0; i < rows.size(); ++i) {
            auto& row = rows[i];
            int width = layout->themed || (row.custom && row.width) ? row.width : items[i].width();
            if (i && menu_new_line(x, width, available, items[i].type)) {
                x = 0;
                y += height;
            }
            int right = x + width;
            row.rect = {x, y, right, y + height};
            x = right;
        }
        layout->height = y + height;
        return layout;
    }
    for (size_t first = 0; first < rows.size();) {
        size_t end = first;
        MenuColumns columns;
        int width = 0;
        while (end < rows.size() && rows[end].first == first) {
            if (layout->themed || rows[end].custom) width = std::max(width, rows[end].width);
            else columns.include(items[end].caption, items[end].shortcut);
            ++end;
        }
        if (!layout->themed) width = std::max(width, frame_px(columns.width(), dpi));
        int left = layout->width + (first ? frame_px(menu_column_gap, dpi) : 0);
        int y = 0;
        for (size_t i = first; i < end; ++i) {
            auto& row = rows[i];
            int h = row.height ? row.height : frame_px(menu_row_height(items[i].separator), dpi);
            row.rect = {left, y, left + width, y + h};
            y += h;
        }
        layout->width = left + width;
        layout->height = std::max(layout->height, y);
        first = end;
    }
    return layout;
}

WindowRect translated(WindowRect r, int x, int y) {
    return {r.left + x, r.top + y, r.right + x, r.bottom + y};
}

struct Bar {
    u64 menu;
    u32 flags;
    int width;
    std::vector<Item> items;
    MenuMeasuredLayout layout;
    // UxTheme can repaint on its own DC after forwarding WM_NCACTIVATE.
    // Its PaintMenuBar call carries no activation flag.
    mutable bool active;

    WindowRect rect(const WindowInfo& w, size_t index) const {
        auto f = frame_insets(w);
        return translated(layout->rows[index].rect, w.x + f.left, w.y + f.top - menu_bar_extent(w));
    }
    int hit(const WindowInfo& w, int x, int y) const {
        auto f = frame_insets(w);
        if (x >= w.x + w.width - f.right) return -1;
        return layout->hit(x - w.x - f.left, y - w.y - f.top + menu_bar_extent(w));
    }
    bool matches(const WindowInfo& w, const std::vector<Item>& current) const {
        return width == w.width && menu == w.menu && flags == user_view()->menus[u16(menu)].flags && items == current;
    }
};
using BarPtr = std::shared_ptr<const Bar>;
thread_local std::map<u64, BarPtr> bars;

// Hidden windows can be queried before their first paint. Install the
// unmeasured snapshot first so a recursive query from WM_UAHMEASUREMENUITEM
// sees classic dimensions rather than sending another round of callbacks.
u64 with_bar(Call& c, const WindowInfo& w, std::function<u64(Call&, BarPtr)> done) {
    auto items = entries(w.menu, w.dpi);
    bool measure = w.tid == t_self->tid && !items.empty() &&
                   (theme_available() || std::ranges::any_of(items, [](const Item& i) { return i.custom() || i.bitmap; }));
    if (measure) {
        auto it = bars.find(w.hwnd);
        if (it != bars.end() && it->second->matches(w, items)) return done(c, it->second);
    }
    auto bar = std::make_shared<Bar>();
    bar->items = std::move(items);
    bar->menu = w.menu;
    bar->active = user_view()->foreground == w.hwnd;
    bar->flags = user_view()->menus[u16(w.menu)].flags;
    bar->width = w.width;
    auto frame = frame_insets(w);
    int available = w.width - frame.left - frame.right;
    bar->layout = arrange(bar->items, w.dpi, false, {}, available);
    if (!measure) return done(c, bar);
    bars[w.hwnd] = bar;
    return measure_menu_theme(c, w, w.hwnd, w.menu, measure_rows(bar->items),
        [bar, w, available, done = std::move(done)](Call& next, std::shared_ptr<MenuLayout> layout) {
            auto it = bars.find(w.hwnd);
            if (it == bars.end() || it->second != bar || !bar->matches(w, entries(w.menu, w.dpi))) {
                if (it != bars.end() && it->second == bar) bars.erase(it);
                auto empty = std::make_shared<Bar>();
                empty->layout = arrange({}, w.dpi, false);
                return done(next, empty);
            }
            // UxTheme may decline until the first nonclient activation.
            if (layout) bar->layout = arrange(bar->items, w.dpi, false, std::move(layout), available);
            else bars.erase(it);
            u32 rows = bar->layout->height / menu_item_height(w.dpi);
            if (rows != w.menu_rows) {
                WindowRequest update{WindowOp::MenuRows};
                update.window = w;
                update.window.menu_rows = rows;
                client().window(update);
            }
            return done(next, bar);
        });
}

struct MenuInfo {
    u32 size, mask, style, max_height;
    u64 background;
    u32 context_help_id, pad;
    u64 data;
};
static_assert(sizeof(MenuInfo) == 40);

u64 set_info(u64 menu, const MenuInfo& info) {
    // Reuse ChangeMenu's fixed payload; no client pointers cross the wire.
    UserMenuItem v{};
    v.type = info.style;
    v.state = info.max_height;
    v.bitmap = info.background;
    v.id = info.context_help_id;
    v.data = info.data;
    return client().change_menu(menu, menu_info_action, 0, info.mask, v, {}) == UINT32_MAX ? fail(1401) : 1;
}

// Win11 GetMenuInfo reads the desktop directly; SetMenuInfo thunks here.
NTSYS(NtUserThunkedMenuInfo) {
    if (!AddressSpace::get().readable(c.arg(1), sizeof(MenuInfo))) return fail(998);
    auto info = *gp<MenuInfo>(c.arg(1));
    if (info.size != sizeof(info) || (info.mask & ~0x8000001fu)) return fail(87);
    return set_info(c.arg(0), info);
}

NTSYS(NtUserSetMenuContextHelpId) {
    MenuInfo info{};
    info.mask = 4;
    info.context_help_id = c.arg32(1);
    return set_info(c.arg(0), info);
}

struct ItemInfo {
    u32 size, mask, type, state, id, pad;
    u64 submenu, checked, unchecked, data, text;
    u32 length, pad2;
    u64 bitmap;
};
static_assert(sizeof(ItemInfo) == 80);

NTSYS(NtUserThunkedMenuItemInfo) {
    auto& vm = AddressSpace::get();
    if (!vm.readable(c.arg(4), sizeof(ItemInfo))) return fail(998);
    auto info = *gp<ItemInfo>(c.arg(4));
    UserMenuItem v{};
    v.id = info.id;
    v.type = info.type;
    v.state = info.state;
    v.submenu = info.submenu;
    v.checked = info.checked;
    v.unchecked = info.unchecked;
    v.data = info.data;
    v.bitmap = info.bitmap;
    std::u16string text;
    if (c.arg(5) && (info.mask & 0x50)) {
        if (!vm.readable(c.arg(5), sizeof(UnicodeString))) return fail(998);
        auto s = *gp<UnicodeString>(c.arg(5));
        if (s.Length & 1 || s.Length > s.MaximumLength) return fail(87);
        if (s.Length) {
            if (!vm.readable(s.Buffer, s.Length)) return fail(998);
            text.assign(gp<const char16_t>(s.Buffer), s.Length / 2);
        }
    }
    // Standard MENU templates encode separators as a null string with ID zero.
    if (c.flag(3) && !c.arg(5) && !info.submenu && !(info.type & 0x104) && !info.bitmap) {
        v.type |= 0x800;
        info.mask |= 0x100;
    }
    u32 flags = info.mask | (c.flag(2) ? 0x400 : 0);
    if (text.size() >= 256) return fail(1456);
    MenuLabel label(text);
    auto submit = [handle = c.arg(0), insert = c.flag(3), pos = c.arg32(1), flags, v,
                   text = std::move(text)](Call&, int caption, int shortcut, int height) mutable -> u64 {
        v.caption_width = caption;
        v.shortcut_width = shortcut;
        v.text_height = height;
        auto result = client().change_menu(handle, insert, pos, flags, v, text);
        return result == UINT32_MAX ? fail(1456) : 1;
    };
    if (label.caption.empty() && label.shortcut.empty()) return submit(c, 0, 0, 0);
    return measure_menu(c, std::move(label), std::move(submit));
}

u64 change(Call& c, u32 action) {
    auto result = client().change_menu(c.arg(0), action, c.arg32(1), c.arg32(2), {}, {});
    if (action < 4) return result;
    return result == UINT32_MAX ? fail(1456) : 1;
}
NTSYS(NtUserEnableMenuItem) { return change(c, 2); }
NTSYS(NtUserCheckMenuItem) { return change(c, 3); }

NTSYS(NtUserSetMenuDefaultItem) {
    if (!valid_menu(c.arg(0))) return fail(1401);
    return client().change_menu(c.arg(0), menu_default_action, c.arg32(1), c.flag(2) ? 0x400 : 0, {}, {}) ==
           UINT32_MAX ? fail(1456) : 1;
}

NTSYS(NtUserHiliteMenuItem) {
    auto target = window(c.arg(0));
    if (target.error) return fail(target.error);
    if (!valid_menu(c.arg(1))) return fail(1401);
    if (client().change_menu(c.arg(1), menu_hilite_action, c.arg32(2), c.arg32(3), {}, {}) == UINT32_MAX)
        return fail(1456);
    if (target.window.menu != c.arg(1)) return 1;
    return paint_frame(c, target.window, user_view()->foreground == target.window.hwnd, [](Call&, u64) { return 1; });
}
NTSYS(NtUserRemoveMenu) { return change(c, 4); }
NTSYS(NtUserDeleteMenu) { return change(c, 5); }

NTSYS(NtUserSetMenu) {
    if (c.arg(1) && !valid_menu(c.arg(1))) return fail(1401);
    auto target = window(c.arg(0));
    if (target.error || (target.window.style & 0xc0000000u) == 0x40000000u) return fail(1400);
    WindowRequest req{WindowOp::SetLong};
    req.window.hwnd = target.window.hwnd;
    req.flags = 8;
    req.index = -12;
    req.value = c.arg(1);
    auto reply = client().window(req);
    if (reply.error) return fail(reply.error);
    bars.erase(target.window.hwnd);
    return paint_frame(c, reply.window, user_view()->foreground == reply.window.hwnd, [](Call&, u64) { return 1; });
}
NTSYS(NtUserDrawMenuBar) {
    auto target = window(c.arg(0));
    if (target.error) return fail(target.error);
    bars.erase(target.window.hwnd);
    return paint_frame(c, target.window, user_view()->foreground == target.window.hwnd, [](Call&, u64) { return 1; });
}

void color(cairo_t* cr, int index) {
    auto rgb = session_colors()[index];
    cairo_set_source_rgb(cr, (rgb & 255) / 255., ((rgb >> 8) & 255) / 255., (rgb >> 16) / 255.);
}

// Use the window DC so GDI and the classic frame painter share surface
// coordinates. Never retain a DC (or a GDI object pointer) over a callback.
struct ClassicGraphics {
    u32 dc = 0;
    ClassicGraphics(const Surface& s, u32 dpi, u64 menu, WindowRect bounds, const FrameClip& clip,
                    const std::vector<Item>& items) {
        auto brush = user_view()->menus[u16(menu)].background;
        if (!brush && !std::ranges::any_of(items, [](const Item& item) {
            return !item.custom() && (item.bitmap || item.checked_bitmap || item.unchecked_bitmap);
        })) return;
        dc = acquire_menu_dc(s.hwnd, true, dpi);
        if (!dc) return;
        if (clip) clip_dc(dc, clip);
        clip_dc(dc, bounds.left, bounds.top, bounds.right, bounds.bottom);
        if (brush) menu_brush(dc, brush, bounds);
    }
    ~ClassicGraphics() { if (dc) release_menu_dc(dc); }
};

struct Canvas {
    cairo_t* cr;
    explicit Canvas(Surface& s) {
        auto image = cairo_image_surface_create_for_data(reinterpret_cast<unsigned char*>(s.pixels),
            CAIRO_FORMAT_RGB24, s.width, s.height, s.width * 4);
        cr = cairo_create(image);
        cairo_surface_destroy(image);
    }
    ~Canvas() { cairo_destroy(cr); }
};

struct Popup {
    u64 menu = 0, popup = 0;
    int x, y, width = 0, selected = -1;
    int anchor_x, anchor_y;
    int scroll = 0, band = 0, visible = 0;
    u32 max_height = 0;
    bool dirty = false;
    std::vector<Item> items;
    MenuMeasuredLayout layout;
    u32 menu_flags = 0;
    u32 dpi;
    bool themed;
    int px(int n) const { return frame_px(n, dpi); }
    // Popup content has a fixed one-pixel inset in addition to scaled
    // padding. The separator's actual stroke also stays one device pixel.
    int inset_x() const { return themed ? 1 + px(4) : px(menu_inset); }
    int inset_y() const { return themed ? 1 + px(1) : px(menu_inset); }
    int top() const { return inset_y() + band; }
    WindowRect rect(size_t index) const {
        return translated(layout->rows[index].rect, x + inset_x(), y + top() - scroll);
    }
    int hit(int sx, int sy) const {
        int local = sy - y - top();
        if (local < 0 || local >= visible) return -1;
        return layout->hit(sx - x - inset_x(), local + scroll);
    }
    void reveal() {
        if (selected < 0) return;
        auto r = layout->rows[selected].rect;
        scroll = std::min(r.top, std::max(scroll, r.bottom - visible));
    }
    void arrows(cairo_t* cr) const {
        if (!band) return;
        for (int dir : {-1, 1}) {
            bool enabled = dir < 0 ? scroll > 0 : scroll + visible < layout->height;
            color(cr, enabled ? 7 : 17);
            int mid = dir < 0 ? top() - band / 2 : top() + visible + band / 2;
            int n = std::min(px(3), band / 3);
            cairo_move_to(cr, width / 2 - n, mid - dir * n / 2);
            cairo_line_to(cr, width / 2 + n, mid - dir * n / 2);
            cairo_line_to(cr, width / 2, mid + dir * n);
            cairo_fill(cr);
        }
    }

    void dividers(cairo_t* cr) const {
        for (size_t i = 1; i < items.size(); ++i) {
            if (!(items[i].type & 0x20)) continue; // MFT_MENUBARBREAK only
            int x = inset_x() + layout->rows[i].rect.left - px(menu_column_gap) / 2;
            color(cr, 16); // COLOR_3DSHADOW
            cairo_rectangle(cr, x, top(), 1, visible);
            cairo_fill(cr);
        }
    }

    u64 draw(Call& c, const WindowInfo& owner, bool cues, WindowCompletion done) {
        dirty = false;
        auto s = surface(popup);
        if (!s) return done(c, 0);
        if (!layout->themed) return classic(c, owner, s, cues, std::move(done));
        // UAH draws in client coordinates inside the nonclient outline.
        WindowRect content{inset_x() - 1, top() - 1, width - inset_x() - 1, top() + visible - 1};
        return paint_menu_items(c, owner, s, menu, layout, true, content, {selected, cues, true, scroll},
            [this, owner, s, cues, done = std::move(done)](Call& next, u64 painted) mutable {
                if (!painted && (menu_cancelled() || items != entries(menu, dpi) || window(owner.hwnd).error))
                    return done(next, 0);
                if (!painted) return classic(next, owner, s, cues, std::move(done));
                if (layout->rows.back().first) dividers(Canvas(*s).cr);
                if (band) arrows(Canvas(*s).cr);
                finish_surface(*s, SurfaceUpdate::Menu, s->pixels[s->width / 2] | 0xff000000u);
                return done(next, 0);
            });
    }

    u64 classic(Call& c, const WindowInfo& owner, const std::shared_ptr<Surface>& s, bool cues, WindowCompletion done) const {
        Canvas canvas(*s);
        auto cr = canvas.cr;
        color(cr, 4); // COLOR_MENU
        cairo_paint(cr);
        cairo_save(cr);
        cairo_rectangle(cr, inset_x(), top(), layout->width, visible);
        cairo_clip(cr);
        ClassicGraphics graphics(*s, dpi, menu, {inset_x(), top(), width - inset_x(), top() + visible}, {}, items);
        std::vector<MenuRun> runs;
        const auto& system_colors = session_colors();
        cairo_set_line_width(cr, px(2));
        for (int i = 0; i < int(items.size()); ++i) {
            auto& item = items[i];
            auto [left, y, right, bottom] = translated(layout->rows[i].rect, inset_x(), top() - scroll);
            if (bottom <= top() || y >= top() + visible) continue;
            int h = bottom - y, mid = y + h / 2;
            if (item.separator) {
                color(cr, 16);
                cairo_rectangle(cr, left, mid, right - left, 1);
                cairo_fill(cr);
                color(cr, 20);
                cairo_rectangle(cr, left, mid + 1, right - left, 1);
                cairo_fill(cr);
                continue;
            }
            bool highlight = selected == i || (item.state & 0x80);
            if (highlight) {
                color(cr, 29);
                cairo_rectangle(cr, left, y, right - left, h);
                cairo_fill(cr);
            }
            if (item.custom()) continue;
            int ink = highlight ? 14 : item.enabled ? 7 : 17;
            int top = item.text_top(y, h);
            runs.push_back({item.label.caption, left + px(menu_gutter), top, system_colors[ink],
                            item.enabled, highlight, cues ? item.label.mnemonic : -1});
            if (item.shortcut) runs.push_back({item.label.shortcut, right - px(menu_arrow + item.shortcut),
                                               top, system_colors[ink], item.enabled, highlight});
            color(cr, ink);
            u64 mark = item.checked ? item.checked_bitmap : item.unchecked_bitmap;
            if (!mark && (!item.checked || !(menu_flags & 0x04000000))) mark = item.bitmap;
            bool painted = graphics.dc && mark && menu_bitmap(graphics.dc, mark,
                {left + px(2), y, left + px(menu_gutter - 2), bottom}, system_colors[ink]);
            bool check = !painted && item.checked && !(menu_flags & 0x80000000);
            if (check && item.radio) {
                cairo_arc(cr, left + px(10), mid, px(3), 0, 2 * std::numbers::pi);
                cairo_fill(cr);
            } else if (check) {
                cairo_move_to(cr, left + px(6), mid);
                cairo_line_to(cr, left + px(9), mid + px(3));
                cairo_line_to(cr, left + px(15), mid - px(4));
                cairo_stroke(cr);
            }
            if (item.submenu) {
                cairo_move_to(cr, right - px(11), mid - px(4));
                cairo_line_to(cr, right - px(7), mid);
                cairo_line_to(cr, right - px(11), mid + px(4));
                cairo_fill(cr);
            }
        }
        dividers(cr);
        cairo_restore(cr);
        arrows(cr);
        color(cr, 16);
        cairo_set_line_width(cr, 1);
        cairo_rectangle(cr, .5, .5, width - 1, s->height - 1);
        cairo_stroke(cr);
        int x = inset_x() - themed, y = top() - themed;
        FrameClip clip;
        if (visible < layout->height)
            clip = std::make_shared<std::vector<WindowRect>>(1, WindowRect{x, y, x + layout->width, y + visible});
        return paint_menu_items(c, owner, s, menu, layout, false, {x, y, x + layout->width, y + visible},
            {selected, cues, true, scroll}, [s, dpi = dpi, runs = std::move(runs), done = std::move(done), clip](Call& next, u64) mutable {
                return paint_menu_text(next, s, false, dpi, std::move(runs), 0, std::move(done), clip);
            });
    }
};

using Clock = std::chrono::steady_clock;
struct Tracking {
    WindowInfo owner;
    u64 root;
    u32 flags;
    bool context, cancelled = false, closing = false, refresh = false;
    bool bar_dirty = false, cues = false;
    bool system = false;
    u32 command_point = 0;
    std::optional<PostedMessage> outside_double;
    u32 command = 0;
    u64 command_menu = 0;
    u32 command_pos = 0, char_reply = 0;
    std::optional<PostedMessage> filtered;
    std::optional<WindowRect> exclude;
    int tab = -1;
    BarPtr bar;
    // The first popup alone owns capture. Children never replace its surface.
    std::vector<Popup> levels;
    struct Notice { u32 msg; u64 wp, lp; };
    std::deque<Notice> notices;
    enum Action { Idle, Show, Accept, OpenTab } action = Idle;
    Clock::time_point hover{};

    void notify(u32 msg, u64 wp, u64 lp) {
        if (!(flags & 0x80)) notices.push_back({msg, wp, lp}); // TPM_NONOTIFY
    }
    void selection(u64 menu, int i, const Item& item, bool mouse) {
        u32 state = 0x80 | (mouse ? 0x8000 : 0) | (item.submenu ? 0x10 : 0) |
                    (item.enabled ? 0 : 3) | (item.checked ? 8 : 0);
        if (system) state |= 0x2000; // MF_SYSMENU
        notify(0x11f, (state << 16) | u16(item.submenu ? i : item.id), menu);
    }
    void pop_to(size_t depth) {
        hover = {};
        while (levels.size() > depth) {
            auto& p = levels.back();
            notify(0x125, p.menu, system ? (0x2000u << 16) : 0); // WM_UNINITMENUPOPUP
            if (p.popup) {
                if (levels.size() == 1) {
                    WindowRequest capture{WindowOp::Input};
                    capture.index = 1;
                    if (client().window(capture).value == p.popup) {
                        capture.flags = 1;
                        client().window(capture);
                    }
                }
                window(p.popup, WindowOp::Destroy);
            }
            levels.pop_back();
        }
    }
    void open(u64 menu, int index, int left, int top) {
        hover = {};
        auto& p = levels.emplace_back();
        p.menu = menu;
        p.dpi = owner.dpi;
        p.themed = theme_available();
        p.anchor_x = left;
        p.anchor_y = top;
        notify(0x117, menu, index | (system ? 0x10000 : 0));
        action = Show;
    }
    void choose_tab(int i, bool expand, bool mouse) {
        pop_to(0);
        tab = i;
        bar_dirty = true;
        selection(root, tab, bar->items[tab], mouse);
        action = expand ? OpenTab : Idle;
    }
    void close(u32 id = 0, u64 menu = 0, u32 pos = 0) {
        if (menu && (user_view()->menus[u16(menu)].flags & 0x08000000)) { // MNS_NOTIFYBYPOS
            command_menu = menu;
            command_pos = pos;
        }
        command = id;
        closing = true;
        pop_to(0);
        if (tab >= 0) {
            tab = -1;
            bar_dirty = !window(owner.hwnd).error;
        }
        notify(0x11f, 0xffff0000, 0);
        notify(0x212, context && !system, 0);
    }
};
using Track = std::shared_ptr<Tracking>;
thread_local Track tracking;

struct BarInfo {
    u32 size;
    WindowRect rect;
    u32 pad;
    u64 menu, popup;
    u32 focus, reserved;
};
static_assert(sizeof(BarInfo) == 48);

u64 bar_rect(Call& c, const WindowInfo& w, u32 index, std::function<u64(WindowRect)> done) {
    return with_bar(c, w, [w, index, done = std::move(done)](Call&, BarPtr bar) {
        if (index >= bar->items.size()) return fail(1456);
        return done(bar->rect(w, index));
    });
}

NTSYS(NtUserGetMenuBarInfo) {
    auto ptr = c.arg(3);
    auto& vm = AddressSpace::get();
    if (!vm.readable(ptr, 4) || !vm.writable(ptr, sizeof(BarInfo))) return fail(998);
    if (*gp<u32>(ptr) != sizeof(BarInfo)) return fail(87);
    auto target = window(c.arg(0));
    if (target.error) return fail(target.error);
    auto& w = target.window;
    if (c.arg32(1) != u32(-3) || !has_menu(w) || !valid_menu(w.menu)) return 0;
    auto index = c.arg32(2);
    auto f = frame_insets(w);
    BarInfo info{};
    info.size = sizeof(info);
    info.menu = w.menu;
    info.rect = {w.x + f.left, w.y + f.top - menu_bar_extent(w), w.x + w.width - f.right, w.y + f.top - 1};
    if (tracking && tracking->owner.hwnd == w.hwnd && tracking->root == w.menu) {
        bool selected = !index || index == u32(tracking->tab + 1);
        info.focus = 1 | (selected ? 2 : 0);
        if (index && selected && !tracking->levels.empty()) info.popup = tracking->levels.front().popup;
    }
    auto store = [ptr, info](WindowRect rect) mutable -> u64 {
        if (!AddressSpace::get().writable(ptr, sizeof(info))) return fail(998);
        info.rect = rect;
        *gp<BarInfo>(ptr) = info;
        return 1;
    };
    return index ? bar_rect(c, w, index - 1, store) : store(info.rect);
}

NTSYS(NtUserMenuItemFromPoint) {
    u64 menu = c.arg(1);
    if (!valid_menu(menu)) return UINT32_MAX;
    int x = i32(c.arg32(2)), y = i32(c.arg(2) >> 32);
    if (tracking) {
        for (auto& p : tracking->levels)
            if (p.menu == menu && p.layout) return u32(p.hit(x, y));
    }
    auto target = window(c.arg(0));
    if (target.error || !has_menu(target.window) || target.window.menu != menu) return UINT32_MAX;
    return with_bar(c, target.window, [w = target.window, x, y](Call&, BarPtr bar) -> u64 {
        return u32(bar->hit(w, x, y));
    });
}

NTSYS(NtUserGetMenuItemRect) {
    u64 handle = c.arg(1);
    if (!valid_menu(handle)) return fail(1401);
    auto shared = user_view();
    auto& menu = shared->menus[u16(handle)];
    auto index = c.arg32(2);
    if (index >= menu.count) return fail(1456);
    auto store = [ptr = c.arg(3)](WindowRect rect) -> u64 {
        if (!AddressSpace::get().writable(ptr, sizeof(rect))) return fail(998);
        *gp<WindowRect>(ptr) = rect;
        return 1;
    };
    // A resource submenu may be created as an ordinary menu. Its active
    // popup, not its creation flag, determines the screen layout.
    if (tracking) {
        for (auto& p : tracking->levels) {
            if (p.menu != handle || !p.popup) continue;
            if (index >= p.items.size()) return fail(1456);
            return store(p.rect(index));
        }
    }
    auto target = window(c.arg(0));
    if (target.error || target.window.menu != handle) return fail(1400);
    return bar_rect(c, target.window, index, store);
}

int step_item(const std::vector<Item>& items, int i, int step) {
    int n = items.size();
    if (i < 0 && step < 0) i = 0;
    for (int k = 0; k < n; ++k) {
        i = (i + n + step) % n;
        if (items[i].enabled) return i;
    }
    return -1;
}

bool create_popup(Tracking& t) {
    auto& p = t.levels.back();
    WindowRequest req{WindowOp::Create};
    auto& w = req.window;
    w.class_name = u"#32768";
    w.atom = 32768;
    w.parent = t.owner.hwnd;
    w.dpi = p.dpi;
    w.dpi_context = t.owner.dpi_context;
    w.style = 0x90000000 | (p.themed ? 0x800000 : 0); // one device pixel of nonclient menu border
    w.exstyle = 0x08000088;
    // WindowFromDC must resolve the popup during UAH init. Do not map it
    // or take capture until callbacks have supplied its final dimensions.
    w.width = w.height = 1;
    auto reply = client().window(req);
    if (reply.error) return false;
    p.popup = reply.window.hwnd;
    return true;
}

bool position_popup(Tracking& t, size_t depth, bool initial) {
    auto& p = t.levels[depth];
    auto current = window(p.popup);
    if (current.error) return false;
    p.width = p.layout->width + 2 * p.inset_x();
    int parent = depth ? t.levels[depth - 1].width : 0;
    p.x = p.anchor_x;
    p.y = p.anchor_y;
    auto work = menu_work_area(p.x, p.y, parent, p.dpi);
    int height = p.layout->height + 2 * p.inset_y();
    if (work.bottom > work.top) height = std::min(height, work.bottom - work.top);
    p.max_height = user_view()->menus[u16(p.menu)].max_height;
    if (p.max_height && p.max_height < u32(height)) height = p.max_height;
    int content = std::max(1, height - 2 * p.inset_y());
    p.band = content < p.layout->height ? std::min(p.px(12), content / 4) : 0;
    p.visible = content - 2 * p.band;
    p.scroll = std::clamp(p.scroll, 0, p.layout->height - p.visible);
    p.reveal();
    place_menu(p.x, p.y, p.width, height, t.flags, parent, p.dpi, !depth && t.exclude ? &*t.exclude : nullptr);
    WindowRequest resize{WindowOp::Position};
    resize.window = current.window;
    resize.window.width = p.width;
    resize.window.height = height;
    resize.window.x = p.x;
    resize.window.y = p.y;
    resize.flags = 0x14; // SWP_NOZORDER | SWP_NOACTIVATE
    if (client().window(resize).error) return false;
    p.dirty = true;
    if (!initial) return true;
    if (window(p.popup, WindowOp::Ready).error) return false;
    if (!depth) {
        WindowRequest capture{WindowOp::Input};
        capture.index = 1;
        capture.flags = 1;
        capture.window.hwnd = p.popup;
        capture.value = !t.context; // Only a drop-down tracks its owner's menu bar.
        if (client().window(capture).error) return false;
    }
    return true;
}

void select(Tracking& t, int i, bool mouse) {
    auto& p = t.levels.back();
    if (p.selected == i) return;
    t.hover = {};
    p.selected = i;
    p.dirty = true;
    if (i < 0) return;
    if (!mouse) p.reveal();
    auto& item = p.items[i];
    t.selection(p.menu, i, item, mouse);
    if (mouse && item.enabled && item.submenu)
        t.hover = Clock::now() + std::chrono::milliseconds(400); // SPI_GETMENUSHOWDELAY
}

void keyboard(Tracking& t, u32 key, u32 text) {
    auto unmatched = [&](u64 menu) {
        u32 flags = t.system ? 0x2000 : !t.levels.empty() ? 0x10 : 0;
        if (text >= 32 && text <= 0xffff) t.notify(0x120, text | (flags << 16), menu);
    };
    if (t.system) t.command_point = UINT32_MAX;
    if (!t.cues) {
        t.cues = true;
        t.bar_dirty = !t.context;
        for (auto& level : t.levels) level.dirty = true;
    }
    t.hover = {};
    if (key == 18 || key == 121) return t.close();
    if ((key == 37 || key == 39) && !t.levels.empty()) {
        auto& p = t.levels.back();
        if (p.selected >= 0) {
            if (key == 39 && p.items[p.selected].submenu) {
                t.action = Tracking::Accept;
                return;
            }
            const auto& rows = p.layout->rows;
            size_t first = rows[p.selected].first;
            if (key == 37 && first) first = rows[first - 1].first;
            else if (key == 39) {
                size_t next = first + 1;
                while (next < rows.size() && rows[next].first == first) ++next;
                first = next;
            }
            if (first != rows[p.selected].first) {
                for (size_t i = first; i < rows.size() && rows[i].first == first; ++i)
                    if (p.items[i].enabled) return select(t, int(i), false);
            }
        }
    }
    if (key == 27 || (key == 37 && t.levels.size() > 1)) {
        if (t.levels.empty() || (t.context && t.levels.size() == 1)) return t.close();
        t.pop_to(t.levels.size() - 1);
        return;
    }
    if (!t.context && (key == 37 || key == 39)) {
        int i = step_item(t.bar->items, t.tab, key == 37 ? -1 : 1);
        if (i >= 0) t.choose_tab(i, !t.levels.empty(), false);
        return;
    }
    if (t.levels.empty()) {
        if (key == 13 || key == 38 || key == 40) t.action = Tracking::OpenTab;
        else {
            for (int j = 0; j < int(t.bar->items.size()); ++j) {
                auto& item = t.bar->items[j];
                if (item.enabled && item.matches(text)) return t.choose_tab(j, true, false);
            }
            unmatched(t.root);
        }
        return;
    }
    auto& p = t.levels.back();
    if (key == 38 || key == 40 || key == 35 || key == 36) {
        int i = key == 35 || key == 36 ? -1 : p.selected;
        select(t, step_item(p.items, i, key == 38 || key == 35 ? -1 : 1), false);
    } else if (key == 13 || key == 32) t.action = Tracking::Accept;
    else {
        // A unique mnemonic invokes immediately. Shared mnemonics move
        // the highlight cyclically; Enter confirms the highlighted command.
        int match = -1, n = p.items.size();
        for (int step = 1; step <= n; ++step) {
            int j = (p.selected + step) % n;
            if (!p.items[j].enabled || !p.items[j].matches(text)) continue;
            if (match >= 0) return select(t, match, false);
            match = j;
        }
        if (match >= 0) {
            select(t, match, false);
            t.action = Tracking::Accept;
        } else unmatched(p.menu);
    }
}

void pointer(Tracking& t, const PostedMessage& m, Popup* source) {
    int sx = i16(m.lparam), sy = i16(m.lparam >> 16);
    if (source) {
        sx += source->x + source->themed;
        sy += source->y + source->themed;
    } else {
        auto target = window(m.hwnd);
        if (target.error) return;
        auto f = frame_insets(target.window);
        sx += target.window.x + f.left;
        sy += target.window.y + f.top;
    }
    bool down = m.message == 0x201 || m.message == 0x204;
    for (size_t depth = t.levels.size(); depth; --depth) {
        auto& p = t.levels[depth - 1];
        if (p.band && sx >= p.x && sx < p.x + p.width && sy >= p.y + p.inset_y() &&
            sy < p.y + p.top() + p.visible + p.band && (sy < p.y + p.top() || sy >= p.y + p.top() + p.visible)) {
            t.pop_to(depth);
            select(t, -1, true);
            if (down) {
                int delta = sy < p.y + p.top() ? -1 : 1;
                p.scroll = std::clamp(p.scroll + delta * menu_item_height(p.dpi), 0, p.layout->height - p.visible);
                p.dirty = true;
            }
            return;
        }
        int i = p.hit(sx, sy);
        // Crossing the outer padding must not collapse an open cascade.
        // A gap inside the content, on the other hand, belongs to this popup.
        if (i < 0 && (sx < p.x + p.inset_x() || sx >= p.x + p.width - p.inset_x() ||
                      sy < p.y + p.top() || sy >= p.y + p.top() + p.visible)) continue;
        if (i < 0 || p.items[i].separator) {
            t.pop_to(depth);
            return select(t, -1, true);
        }
        if (depth < t.levels.size()) {
            if (i == p.selected) return; // crossing the trigger into its child
            t.pop_to(depth);
        }
        select(t, i, true);
        if (m.message == 0x202 || ((t.flags & 2) && m.message == 0x205)) {
            t.command_point = u16(sx) | (u32(u16(sy)) << 16);
            t.action = Tracking::Accept;
        }
        return;
    }
    if (!t.context) {
        int j = t.bar->hit(t.owner, sx, sy);
        if (j >= 0 && t.bar->items[j].enabled) {
            if (down && j == t.tab && !t.levels.empty()) return t.close();
            if (down || j != t.tab) t.choose_tab(j, down || !t.levels.empty(), true);
            return;
        }
    }
    if (down) t.close();
    else if (!t.levels.empty()) select(t, -1, true);
}

u64 pump(Call&, Track);

u64 layout_popup(Call& c, Track t, size_t depth, std::vector<Item> items, bool initial) {
    auto& p = t->levels[depth];
    auto flags = user_view()->menus[u16(p.menu)].flags;
    bool measure = p.themed || std::ranges::any_of(items, &Item::custom);
    auto rows = measure ? measure_rows(items) : std::vector<MenuRow>{};
    auto apply = [t, depth, initial, flags, items = std::move(items)](Call& next, std::shared_ptr<MenuLayout> layout) mutable {
        auto& level = t->levels[depth];
        // A measure callback can destroy the owner, end tracking or edit
        // the menu. Never publish rectangles for a different set of rows.
        if (t->cancelled || !valid_menu(level.menu) || window(t->owner.hwnd).error ||
            items != entries(level.menu, level.dpi) || flags != user_view()->menus[u16(level.menu)].flags) {
            t->cancelled = true;
        } else {
            level.items = std::move(items);
            level.layout = arrange(level.items, level.dpi, true, std::move(layout));
            level.menu_flags = flags;
            if (level.selected >= int(level.items.size())) level.selected = -1;
            if (!position_popup(*t, depth, initial)) t->cancelled = true;
            else if (initial && t->system && t->cues) select(*t, step_item(level.items, -1, 1), false);
        }
        t->refresh = true;
        return pump(next, t);
    };
    if (!measure) return apply(c, {});
    return measure_menu_theme(c, t->owner, p.popup, p.menu, std::move(rows), std::move(apply));
}

// A guest callback may mutate a menu, cancel tracking or destroy the owner.
// Drain notifications before executing the next action; never retain an item
// reference across a callback or dispatch another input before revalidation.
u64 pump(Call& c, Track t) {
    auto resume = [t](Call& next, u64) { t->refresh = true; return pump(next, t); };
    for (;;) {
        if (t->refresh) {
            t->refresh = false;
            auto owner = window(t->owner.hwnd);
            if (owner.error) {
                if (!t->closing) t->close();
                t->notices.clear();
                t->command = 0;
                t->outside_double.reset();
            } else if (!t->closing) {
                t->owner = owner.window;
                if (!t->context) {
                    if (t->owner.menu != t->root) t->cancelled = true;
                    else if (!t->cancelled && !t->bar->matches(t->owner, entries(t->root, t->owner.dpi))) {
                        return with_bar(c, t->owner, [t, resume](Call& next, BarPtr bar) {
                            if (bar->items.empty()) t->cancelled = true;
                            t->bar = std::move(bar);
                            t->bar_dirty = true;
                            return resume(next, 0);
                        });
                    }
                    if (t->tab >= int(t->bar->items.size())) t->cancelled = true;
                }
                for (size_t depth = 0; !t->cancelled && depth < t->levels.size(); ++depth) {
                    auto& p = t->levels[depth];
                    if (!p.popup) continue;
                    auto items = entries(p.menu, p.dpi);
                    if (items.empty()) { t->cancelled = true; break; }
                    const auto& menu = user_view()->menus[u16(p.menu)];
                    if (items != p.items || p.menu_flags != menu.flags || p.max_height != menu.max_height)
                        return layout_popup(c, t, depth, std::move(items), false);
                }
            }
        }
        if (!t->closing && (t->cancelled || !valid_menu(t->root))) t->close();
        if (t->bar_dirty) {
            t->bar_dirty = false;
            return paint_frame(c, t->owner, user_view()->foreground == t->owner.hwnd, resume);
        }
        for (auto& level : t->levels)
            if (level.dirty) return level.draw(c, t->owner, t->cues, resume);
        if (!t->notices.empty()) {
            auto n = t->notices.front();
            t->notices.pop_front();
            if (n.msg == 0x120) {
                return call_window_proc(c, t->owner, n.msg, n.wp, n.lp, [t, resume](Call& next, u64 reply) {
                    t->char_reply = reply;
                    return resume(next, 0);
                });
            }
            return call_window_proc(c, t->owner, n.msg, n.wp, n.lp, resume);
        }
        if (t->closing) {
            tracking.reset();
            if (t->outside_double) {
                auto& m = *t->outside_double;
                return call_window_proc(c, t->owner, m.message, m.wparam, m.lparam,
                                        [](Call&, u64) -> u64 { return 0; });
            }
            if (t->system) {
                if (!t->command) return 0;
                return call_window_proc(c, t->owner, 0x112, t->command, t->command_point,
                                        [](Call&, u64) -> u64 { return 0; });
            }
            if (t->flags & 0x100) return t->command;
            if ((t->command || t->command_menu) && !(t->flags & 0x80) && !window(t->owner.hwnd).error) {
                QueueRequest post{QueueOp::Post, u32(t->owner.tid)};
                if (t->command_menu) post.msg = {0x126, 0, t->command_pos, t->command_menu, t->owner.hwnd};
                else post.msg = {0x111, 0, u16(t->command), 0, t->owner.hwnd};
                return ok(client().user_queue(post).status);
            }
            return 1;
        }
        // Resolve MNC_* only after refreshing any rows edited by WM_MENUCHAR.
        if (t->char_reply) {
            u32 mode = t->char_reply >> 16, index = u16(t->char_reply);
            t->char_reply = 0;
            if (mode == 1) t->close();
            if (mode != 2 && mode != 3) continue;
            const auto& rows = t->levels.empty() ? t->bar->items : t->levels.back().items;
            if (index >= rows.size() || !rows[index].enabled) continue;
            if (t->levels.empty()) t->choose_tab(index, mode == 2, false);
            else {
                select(*t, index, false);
                if (mode == 2) t->action = Tracking::Accept;
            }
            continue;
        }
        if (t->hover != Clock::time_point{} && Clock::now() >= t->hover) {
            t->hover = {};
            t->action = Tracking::Accept;
        }
        auto action = t->action;
        t->action = Tracking::Idle;
        if (action == Tracking::Show) {
            auto& level = t->levels.back();
            auto items = entries(level.menu, level.dpi);
            if (items.empty() || !create_popup(*t)) { t->close(); continue; }
            return layout_popup(c, t, t->levels.size() - 1, std::move(items), true);
        }
        if (action == Tracking::OpenTab) {
            auto& item = t->bar->items[t->tab];
            if (!item.enabled) continue;
            if (!item.submenu) t->close(item.id, t->root, t->tab);
            else {
                auto tab = t->bar->rect(t->owner, t->tab);
                t->open(item.submenu, t->tab, tab.left, tab.bottom + 1);
            }
            continue;
        }
        if (action == Tracking::Accept) {
            auto& p = t->levels.back();
            int i = p.selected;
            if (i < 0 || !p.items[i].enabled) continue;
            auto& item = p.items[i];
            if (!item.submenu) t->close(item.id, p.menu, i);
            else t->open(item.submenu, i, p.x + p.width, p.rect(i).top - p.inset_y());
            continue;
        }
        int fd = -1;
        QueueRequest get{QueueOp::Get};
        get.flags = QueueRequest::menu_loop;
        bool filtered = t->filtered.has_value();
        QueueReply result{};
        if (filtered) {
            result.status = st::SUCCESS;
            result.result = 1;
            result.msg = *t->filtered;
            t->filtered.reset();
        } else result = client().user_queue(get, &fd);
        if (!ok(result.status)) { t->close(); continue; }
        if (!result.result) {
            u32 timeout = UINT32_MAX;
            if (t->hover != Clock::time_point{}) {
                auto remaining = std::chrono::ceil<std::chrono::milliseconds>(t->hover - Clock::now());
                timeout = std::max<i64>(0, remaining.count());
            }
            auto status = wait_user_messages(c, 0, 0, timeout, 0, fd);
            if (fd >= 0) close(fd);
            if (status && status != 258) t->close();
            continue;
        }
        auto m = result.msg;
        if (result.internal_message()) return dispatch_sent_message(c, result, resume);
        if (!filtered && messages::has_message_filter() && m.message != 0x12 && m.message != 0x1f &&
            m.message != 0x215 && m.message != 0x0f) {
            return messages::filter_menu_message(c, m, [t, resume, m](Call& next, u64 eaten) {
                if (!eaten) t->filtered = m;
                return resume(next, 0);
            });
        }
        Popup* level = nullptr;
        for (auto& p : t->levels) if (p.popup == m.hwnd) level = &p;
        if (m.message == 0x12) {
            QueueRequest quit{QueueOp::Quit};
            quit.msg = m;
            client().user_queue(quit);
            t->close();
        } else if (t->system && m.hwnd == t->owner.hwnd && m.message == 0xa3) {
            // A fast second press can already be queued before capture.
            // Deliver it only after capture and the modal loop are gone.
            t->outside_double = m;
            t->close();
        } else if (m.message == 0x100 || m.message == 0x104) {
            u32 text = (m.cookie & 1) ? u32(m.lparam >> 32) : 0;
            keyboard(*t, m.wparam, text ? text : (m.wparam >= '0' && m.wparam <= 'Z' ? m.wparam : 0));
        } else if (m.message == 0x102 || m.message == 0x106) keyboard(*t, 0, m.wparam);
        else if (m.message >= 0x200 && m.message <= 0x206) pointer(*t, m, level);
        else if (m.message == 0x20a && !t->levels.empty()) {
            auto& p = t->levels.back();
            if (p.visible < p.layout->height) {
                select(*t, -1, true);
                int delta = i16(m.wparam >> 16) * menu_item_height(p.dpi) / 120;
                p.scroll = std::clamp(p.scroll - delta, 0, p.layout->height - p.visible);
                p.dirty = true;
            }
        } else if (m.message == 0x0f && level) {
            // Consume synthesized WM_PAINT even for a covered parent.
            QueueRequest paint{QueueOp::BeginPaint};
            paint.msg.hwnd = m.hwnd;
            auto damage = client().user_queue(paint);
            if (!ok(damage.status)) t->close();
            else if (damage.result) level->dirty = true;
        } else if (m.message == 0x1f || m.message == 0xa1 ||
                   (m.message == 0x215 && level && level == &t->levels.front())) t->close();
        else if (m.hwnd && !level && !(m.message >= 0x100 && m.message <= 0x109)) {
            auto target = window(m.hwnd);
            if (!target.error && target.window.proc)
                return call_window_proc(c, target.window, m.message, m.wparam, m.lparam, resume);
        }
    }
}

u64 start(Call& c, const WindowInfo& owner, u64 root, int x, int y, u32 flags, int tab = -1,
          bool expand = true, bool cues = false, bool system = false, BarPtr bar = {},
          std::optional<WindowRect> exclude = {}) {
    if (tracking) return fail(1446);
    auto t = std::make_shared<Tracking>();
    tracking = t;
    t->owner = owner;
    t->root = root;
    t->context = tab < 0;
    t->system = system;
    t->cues = cues;
    t->flags = flags;
    t->exclude = exclude;
    t->notify(0x211, t->context && !system, 0);
    t->notify(0x116, root, 0);
    if (t->context) t->open(root, 0, x, y);
    else {
        t->bar = std::move(bar);
        t->choose_tab(tab, expand, false);
    }
    return pump(c, t);
}

NTSYS(NtUserTrackPopupMenuEx) {
    if (!valid_menu(c.arg(0))) return fail(1401);
    auto target = window(c.arg(4));
    if (target.error || target.window.tid != t_self->tid) return fail(1400);
    std::optional<WindowRect> exclude;
    if (auto ptr = c.arg(5)) {
        struct Params { u32 size; WindowRect rect; };
        if (!AddressSpace::get().readable(ptr, sizeof(Params))) return fail(998);
        auto params = *gp<Params>(ptr);
        if (params.size != sizeof(Params)) return fail(87);
        exclude = params.rect;
    }
    return start(c, target.window, c.arg(0), c.arg32(2), c.arg32(3), c.arg32(1), -1, true, false, false, {}, exclude);
}
NTSYS(NtUserEndMenu) {
    if (!tracking) return 0;
    tracking->cancelled = true;
    return 1;
}

constexpr u32 system_commands[] = {0xf120, 0xf010, 0xf000, 0xf020, 0xf030, 0xf060};

bool available(const WindowInfo& w, u32 id) {
    bool iconic = w.style & (1u << 29), zoomed = w.style & 0x01000000;
    switch (id) {
    case 0xf120: return iconic || zoomed;
    case 0xf010: return !zoomed;
    case 0xf000: return !iconic && !zoomed && (w.style & 0x40000);
    case 0xf020: return !iconic && (w.style & 0x20000);
    case 0xf030: return !zoomed && (w.style & 0x10000);
    case 0xf060: return !(w.class_style & 0x200); // CS_NOCLOSE
    default: return false;
    }
}

// Like the window destruction walk, this cache belongs to the owning thread.
struct SystemMenu { u64 handle; u32 style; };
thread_local std::map<u64, SystemMenu> system_menus;

u64 load_system_menu(Call& c, u64 hwnd, WindowCompletion done) {
    auto& vm = AddressSpace::get();
    u64 module = 0;
    for (const auto& s : vm.sections()) {
        if (s->image && upcase(s->nt_path).ends_with(u"\\SYSTEM32\\USER32.DLL") &&
            vm.section_at(s->mapped_base) == s) {
            module = s->mapped_base;
            break;
        }
    }
    if (!module) return fail(126);
    // USER32 RT_MENU 16 wraps the window system popup in a menu bar.
    // Detach it before destroying the wrapper, just like RemoveMenu(pos=0).
    return load_menu_resource(c, module, 16, [hwnd, done = std::move(done)](Call& next, u64 bar) -> u64 {
        if (!valid_menu(bar)) return fail(1814);
        auto target = window(hwnd);
        auto& w = target.window;
        auto found = system_menus.find(hwnd);
        if (target.error || !(w.style & 0x80000) || w.tid != t_self->tid) {
            client().destroy_menu(bar);
            return 0;
        }
        // Text measurement can reenter the owner during LoadMenu.
        if (found != system_menus.end() && valid_menu(found->second.handle)) {
            client().destroy_menu(bar);
            return done(next, found->second.handle);
        }
        auto shared = user_view();
        auto base = reinterpret_cast<const u8*>(shared);
        const auto& root = shared->menus[u16(bar)];
        auto first = reinterpret_cast<const UserMenuItem*>(base + root.items);
        u64 popup = root.count && first->submenu ? reinterpret_cast<const UserMenu*>(base + first->submenu)->handle : 0;
        if (!valid_menu(popup) || client().change_menu(bar, 4, 0, 0x400, {}, {}) == UINT32_MAX) {
            client().destroy_menu(bar);
            return fail(1814);
        }
        client().destroy_menu(bar);
        for (u32 id : system_commands) {
            UserMenuItem item{};
            item.state = available(w, id) ? 0 : 3;
            if (id == 0xf060) item.state |= 0x1000; // MFS_DEFAULT
            client().change_menu(popup, 0, id, 1, item, {}); // MIIM_STATE only
        }
        system_menus[hwnd] = {popup, w.style};
        return done(next, popup);
    });
}

u64 system_menu(Call& c, const WindowInfo& w, WindowCompletion done) {
    if (!(w.style & 0x80000) || w.tid != t_self->tid) return 0;
    auto found = system_menus.find(w.hwnd);
    if (found == system_menus.end() || !valid_menu(found->second.handle))
        return load_system_menu(c, w.hwnd, std::move(done));
    auto& cached = found->second;
    // Preserve application overrides unless the corresponding capability changed.
    if (cached.style != w.style) {
        WindowInfo old;
        old.style = cached.style;
        old.class_style = w.class_style;
        for (u32 id : system_commands) {
            bool enabled = available(w, id);
            if (enabled != available(old, id))
                client().change_menu(cached.handle, 2, id, enabled ? 0 : 3, {}, {});
        }
        cached.style = w.style;
    }
    return done(c, cached.handle);
}

NTSYS(NtUserGetSystemMenu) {
    auto target = window(c.arg(0));
    if (target.error) return fail(1400);
    if (c.flag(1)) {
        forget_system_menu(target.window.hwnd);
        return 0;
    }
    return system_menu(c, target.window, [](Call&, u64 menu) { return menu; });
}
}  // namespace

bool menu_cancelled() { return tracking && tracking->cancelled && !tracking->closing; }

void forget_system_menu(u64 hwnd) {
    bars.erase(hwnd);
    auto node = system_menus.extract(hwnd);
    if (!node.empty() && valid_menu(node.mapped().handle)) client().destroy_menu(node.mapped().handle);
}

bool system_close_enabled(const WindowInfo& w) {
    if (w.class_style & 0x200) return false;
    auto it = system_menus.find(w.hwnd);
    if (it == system_menus.end() || !valid_menu(it->second.handle)) return true;
    auto shared = user_view();
    const auto& menu = shared->menus[u16(it->second.handle)];
    auto items = reinterpret_cast<const UserMenuItem*>(reinterpret_cast<const u8*>(shared) + menu.items);
    for (u32 i = 0; i < menu.count; ++i)
        if (items[i].id == 0xf060) return !(items[i].state & 3);
    return false;
}

u64 open_system_menu(Call& c, const WindowInfo& w, int screen_x, int screen_y, bool keyboard) {
    if (tracking) return 0;
    return system_menu(c, w, [hwnd = w.hwnd, screen_x, screen_y, keyboard](Call& next, u64 menu) -> u64 {
        auto target = window(hwnd);
        if (target.error) return 0;
        return start(next, target.window, menu, screen_x, screen_y, 2, -1, true, keyboard, true);
    });
}

bool valid_menu(u64 handle) {
    auto shared = user_view();
    return handle && shared && shared->menus[u16(handle)].handle == handle;
}

static u64 classic_bar(Call& c, const WindowInfo& w, const std::shared_ptr<Surface>& s, WindowCompletion done,
                       FrameClip clip, WindowRect bounds, bool cues, const Bar& bar) {
    Canvas canvas(*s);
    auto cr = canvas.cr;
    cairo_rectangle(cr, bounds.left, bounds.top, bounds.right - bounds.left, bar.layout->height + 1);
    cairo_clip(cr);
    clip_menu(cr, clip);
    color(cr, 30);
    cairo_paint(cr);
    ClassicGraphics graphics(*s, w.dpi, bar.menu,
        {bounds.left, bounds.top, bounds.right, bounds.top + bar.layout->height}, clip, bar.items);
    bool active = tracking && tracking->owner.hwnd == w.hwnd;
    std::vector<MenuRun> runs;
    const auto& system_colors = session_colors();
    int item_height = menu_item_height(w.dpi);
    for (size_t i = 0; i < bar.items.size(); ++i) {
        const auto& item = bar.items[i];
        auto r = bar.layout->rows[i].rect;
        int x = bounds.left + r.left, y = bounds.top + r.top;
        bool selected = (active && tracking->tab == int(i)) || (item.state & 0x80);
        if (selected) {
            color(cr, 29);
            cairo_rectangle(cr, x, y, r.right - r.left, item_height);
            cairo_fill(cr);
        }
        if (item.custom()) continue;
        if (graphics.dc && item.bitmap && menu_bitmap(graphics.dc, item.bitmap,
            {x, y, x + item_height, y + item_height}, system_colors[7])) x += item_height;
        runs.push_back({item.label.caption, x + frame_px(8, w.dpi), item.text_top(y, item_height),
                        system_colors[!item.enabled ? 17 : selected ? 14 : 7], item.enabled, selected,
                        cues || (active && tracking->cues) ? item.label.mnemonic : -1});
    }
    return paint_menu_items(c, w, s, bar.menu, bar.layout, false, bounds,
        {active ? tracking->tab : -1, cues || (active && tracking->cues), bar.active},
        [s, dpi = w.dpi, runs = std::move(runs), done = std::move(done), clip](Call& next, u64) mutable {
            return paint_menu_text(next, s, true, dpi, std::move(runs), 0, std::move(done), clip);
        }, clip);
}

static u64 draw_bar(Call& c, const WindowInfo& w, std::shared_ptr<Surface> s, WindowCompletion done,
                    FrameClip clip, u32 dc, WindowRect bounds, bool cues, BarPtr bar) {
    if (!bar->layout->themed) return classic_bar(c, w, s, std::move(done), clip, bounds, cues, *bar);
    int tab = -1;
    if (tracking && tracking->owner.hwnd == w.hwnd) {
        tab = tracking->tab;
        cues |= tracking->cues;
    }
    // UxTheme fills the trailing SM_CYMENU strip itself on a borrowed DC.
    int bottom = bounds.top + bar->layout->height;
    if (!dc) {
        Canvas canvas(*s);
        clip_menu(canvas.cr, clip);
        color(canvas.cr, 4);
        cairo_rectangle(canvas.cr, bounds.left, bottom, bounds.right - bounds.left, 1);
        cairo_fill(canvas.cr);
    }
    bounds.bottom = bottom;
    return paint_menu_items(c, w, s, w.menu, bar->layout, true, bounds, {tab, cues, bar->active},
        [w, s, done = std::move(done), clip, dc, bounds, cues, bar](Call& next, u64 painted) mutable {
            if (!painted) {
                bars.erase(w.hwnd);
                if (menu_cancelled() || window(w.hwnd).error || !bar->matches(w, entries(w.menu, w.dpi)))
                    return done(next, 0);
                return classic_bar(next, w, s, std::move(done), clip, bounds, cues, *bar);
            }
            if (!dc) finish_surface(*s, SurfaceUpdate::Frame);
            return done(next, 0);
        }, clip, dc);
}

u64 draw_menu(Call& c, const WindowInfo& w, bool active, std::shared_ptr<Surface> s, WindowCompletion done, FrameClip clip) {
    auto f = frame_insets(w);
    WindowRect bounds{f.left, f.top - menu_bar_extent(w), w.width - f.right, f.top};
    return with_bar(c, w, [w, active, s = std::move(s), done = std::move(done), clip, bounds](Call& next, BarPtr bar) mutable {
        bar->active = active;
        return draw_bar(next, w, std::move(s), std::move(done), clip, 0, bounds, false, std::move(bar));
    });
}

NTSYS(NtUserCalcMenuBar) {
    auto target = window(c.arg(0));
    if (target.error || !has_menu(target.window)) return 0;
    if (i32(c.arg32(1)) < 0 || i32(c.arg32(2)) < 0 || i32(c.arg32(3)) < 0) return fail(87);
    if (c.arg(4) && !AddressSpace::get().readable(c.arg(4), sizeof(WindowRect))) return fail(998);
    return with_bar(c, target.window, [](Call&, BarPtr bar) -> u64 {
        return bar->layout->height;
    });
}

NTSYS(NtUserPaintMenuBar) {
    auto target = window(c.arg(0));
    if (target.error || !has_menu(target.window) || !c.arg(1)) return 0;
    auto s = surface(target.window.hwnd);
    if (!s) return 0;
    if (c.arg32(5) & ~1u) return fail(1004);
    int x = c.arg32(2), inset = c.arg32(3), y = c.arg32(4);
    if (x < 0 || inset < 0 || y < 0) return fail(87);
    auto& w = target.window;
    if (x >= w.width - inset || y >= w.height) return 0;
    return with_bar(c, w, [w, s, x, y, inset, dc = c.arg32(1), cues = !c.flag(5)](Call& next, BarPtr bar) {
        int height = bar->layout->height;
        return draw_bar(next, w, s, [height](Call&, u64) { return height; }, {}, dc,
                        {x, y, w.width - inset, y + height}, cues, std::move(bar));
    });
}

u64 open_menu(Call& c, const WindowInfo& w, u32 key, int x, int y) {
    return with_bar(c, w, [w, x, y, key](Call& next, BarPtr bar) -> u64 {
        int hit = key ? -1 : bar->hit(w, x, y);
        for (size_t i = 0; i < bar->items.size(); ++i) {
            auto& item = bar->items[i];
            bool activate = key == menu_bar_key;
            if (item.enabled && (activate || (key ? item.matches(key) : int(i) == hit)))
                return start(next, w, w.menu, 0, 0, 0, i, !activate, key != 0, false, bar);
        }
        return 0;
    });
}
}  // namespace nt
