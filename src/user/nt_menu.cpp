#include <algorithm>
#include <chrono>
#include <deque>
#include "menu_position.hpp"
#include "menu_layout.hpp"
#include <cairo/cairo.h>
#include <unistd.h>
#include "menu.hpp"
#include "frame.hpp"
#include "frame_geometry.hpp"
#include "kernel_client.hpp"
#include "surface.hpp"
#include "csr.hpp"
#include "user_table.hpp"
#include "user_wait.hpp"
#include "vm.hpp"

namespace nt {
namespace {
u64 fail(u32 error) {
    *gp<u32>(t_self->teb + 0x68) = error;
    return 0;
}

WindowReply window(u64 hwnd, WindowOp op = WindowOp::Lookup) {
    WindowRequest request{op};
    request.window.hwnd = hwnd;
    return client().window(request);
}

struct Item {
    u32 id;
    bool enabled, checked, separator;
    u64 submenu;
    std::u16string label;
    int width() const { return menu_tab_width(label.size()); }
    bool operator==(const Item&) const = default;
    bool matches(u32 key) const {
        for (size_t i = 0; i + 1 < label.size(); ++i) {
            if (label[i] != u'&' || label[++i] == u'&') continue;
            auto upper = [](u32 ch) { return ch >= 'a' && ch <= 'z' ? ch - 32 : ch; };
            return upper(label[i]) == upper(key);
        }
        return false;
    }
};

std::vector<Item> entries(u64 handle) {
    std::vector<Item> result;
    if (!handle) return result;
    auto shared = user_view();
    if (!shared) return result;
    auto& m = shared->menus[u16(handle)];
    if (m.handle != handle) return result;
    result.reserve(m.count);
    auto base = reinterpret_cast<const u8*>(shared);
    auto items = reinterpret_cast<const UserMenuItem*>(base + m.items);
    for (u32 i = 0; i < m.count; ++i) {
        auto& v = items[i];
        bool separator = v.type & 0x800;
        auto sub = v.submenu ? reinterpret_cast<const UserMenu*>(base + v.submenu)->handle : 0;
        auto text = reinterpret_cast<const char16_t*>(base + v.text);
        result.push_back({v.id, !separator && !(v.state & 3), bool(v.state & 8), separator, sub,
                          std::u16string(text, v.length)});
    }
    return result;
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
    auto result = client().change_menu(c.arg(0), c.flag(3), c.arg32(1), flags, v, text);
    return result == UINT32_MAX ? fail(1456) : 1;
}

u64 change(Call& c, u32 action) {
    auto result = client().change_menu(c.arg(0), action, c.arg32(1), c.arg32(2), {}, {});
    if (action < 4) return result;
    return result == UINT32_MAX ? fail(1456) : 1;
}
NTSYS(NtUserEnableMenuItem) { return change(c, 2); }
NTSYS(NtUserCheckMenuItem) { return change(c, 3); }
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
    target.window.menu = req.value;
    paint_frame(target.window);
    return 1;
}
NTSYS(NtUserDrawMenuBar) {
    auto target = window(c.arg(0));
    if (target.error) return fail(target.error);
    paint_frame(target.window);
    return 1;
}

void label(cairo_t* cr, const Item& item, int x, int y) {
    double shade = item.enabled ? .08 : .55;
    cairo_set_source_rgb(cr, shade, shade, shade);
    cairo_set_font_size(cr, 13);
    std::u16string text;
    for (size_t i = 0; i < item.label.size(); ++i) {
        if (item.label[i] == u'&' && ++i == item.label.size()) break;
        text += item.label[i];
    }
    std::replace(text.begin(), text.end(), u'\t', u' ');
    cairo_move_to(cr, x, y + 16);
    cairo_show_text(cr, narrow(text).c_str());
}

constexpr int row = menu_row;
struct Popup {
    u64 menu = 0, popup = 0;
    int x, y, width = menu_popup_min_width, selected = -1;
    std::vector<Item> items;

    int hit(int sx, int sy) const {
        if (sx < x || sx >= x + width || sy < y || sy >= y + row * int(items.size())) return -1;
        return (sy - y) / row;
    }

    void draw() {
        auto s = surface(popup);
        if (!s) return;
        auto image = cairo_image_surface_create_for_data(reinterpret_cast<unsigned char*>(s->pixels),
            CAIRO_FORMAT_RGB24, s->width, s->height, s->width * 4);
        auto cr = cairo_create(image);
        cairo_set_source_rgb(cr, .98, .98, .98);
        cairo_paint(cr);
        for (int i = 0; i < int(items.size()); ++i) {
            auto& item = items[i];
            int y = i * row;
            if (item.separator) {
                cairo_set_source_rgb(cr, .8, .8, .8);
                cairo_rectangle(cr, 24, y + 11, width - 32, 1);
                cairo_fill(cr);
                continue;
            }
            if (selected == i) {
                cairo_set_source_rgb(cr, .76, .87, .99);
                cairo_rectangle(cr, 2, y, width - 4, row);
                cairo_fill(cr);
            }
            label(cr, item, 24, y);
            if (item.checked) {
                cairo_move_to(cr, 6, y + 16);
                cairo_show_text(cr, "✓");
            }
            if (item.submenu) {
                cairo_move_to(cr, width - 16, y + 16);
                cairo_show_text(cr, ">");
            }
        }
        cairo_destroy(cr);
        cairo_surface_destroy(image);
        present(*s, 0, 0, s->width, s->height);
    }
};

using Clock = std::chrono::steady_clock;
struct Tracking {
    WindowInfo owner;
    u64 root;
    u32 flags;
    bool context, cancelled = false, closing = false, refresh = false;
    u32 command = 0;
    int tab = -1, x, y;
    std::vector<Item> tabs;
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
        notify(0x11f, (state << 16) | u16(item.submenu ? i : item.id), menu);
    }
    void pop_to(size_t depth) {
        hover = {};
        while (levels.size() > depth) {
            auto& p = levels.back();
            notify(0x125, p.menu, 0); // WM_UNINITMENUPOPUP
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
        p.x = left;
        p.y = top;
        notify(0x117, menu, index);
        action = Show;
    }
    void choose_tab(int i, bool expand, bool mouse) {
        pop_to(0);
        tab = i;
        paint_frame(owner);
        selection(root, tab, tabs[tab], mouse);
        action = expand ? OpenTab : Idle;
    }
    void close(u32 id = 0) {
        command = id;
        closing = true;
        pop_to(0);
        if (tab >= 0) {
            tab = -1;
            if (!window(owner.hwnd).error) paint_frame(owner);
        }
        notify(0x11f, 0xffff0000, 0);
        notify(0x212, context, 0);
    }
};
using Track = std::shared_ptr<Tracking>;
thread_local Track tracking;

NTSYS(NtUserGetMenuItemRect) {
    u64 handle = c.arg(1);
    if (!valid_menu(handle)) return fail(1401);
    auto shared = user_view();
    auto& menu = shared->menus[u16(handle)];
    auto index = c.arg32(2);
    if (index >= menu.count) return fail(1456);
    auto items = reinterpret_cast<const UserMenuItem*>(reinterpret_cast<const u8*>(shared) + menu.items);
    auto& item = items[index];
    WindowRect rect{};
    // A resource submenu may be created as an ordinary menu. Its active
    // popup, not its creation flag, determines the screen layout.
    if (tracking) {
        for (auto& p : tracking->levels) {
            if (p.menu != handle || !p.popup) continue;
            rect.left = p.x;
            rect.top = p.y + i32(index) * row;
            rect.right = rect.left + p.width;
            rect.bottom = rect.top + row;
            break;
        }
    }
    if (rect.left == rect.right) {
        auto target = window(c.arg(0));
        if (target.error || target.window.menu != handle) return fail(1400);
        auto f = frame_insets(target.window);
        rect.left = target.window.x + f.left + item.x;
        rect.top = target.window.y + f.top - menu_height + item.y;
        rect.right = rect.left + item.width;
        rect.bottom = rect.top + item.height;
    }
    if (!AddressSpace::get().writable(c.arg(3), sizeof(rect))) return fail(998);
    *gp<WindowRect>(c.arg(3)) = rect;
    return 1;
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

bool show(Tracking& t) {
    auto& p = t.levels.back();
    p.items = entries(p.menu);
    if (p.items.empty()) return false;
    for (auto& item : p.items) p.width = std::max(p.width, item.width() + menu_popup_padding);
    int height = row * p.items.size();
    int parent_width = t.levels.size() > 1 ? t.levels[t.levels.size() - 2].width : 0;
    place_menu(p.x, p.y, p.width, height, t.flags, parent_width);
    WindowRequest req{WindowOp::Create};
    auto& w = req.window;
    w.class_name = u"#32768";
    w.atom = 32768;
    w.parent = t.owner.hwnd;
    w.style = 0x90000000;
    w.exstyle = 0x08000088;
    w.x = p.x;
    w.y = p.y;
    w.width = p.width;
    w.height = height;
    auto reply = client().window(req);
    if (reply.error) return false;
    p.popup = reply.window.hwnd;
    window(p.popup, WindowOp::Ready);
    if (!parent_width) {
        WindowRequest capture{WindowOp::Input};
        capture.index = 1;
        capture.flags = 1;
        capture.window.hwnd = p.popup;
        if (client().window(capture).error) return false;
    }
    return true;
}

void select(Tracking& t, int i, bool mouse) {
    auto& p = t.levels.back();
    if (p.selected == i) return;
    t.hover = {};
    p.selected = i;
    p.draw();
    if (i < 0) return;
    auto& item = p.items[i];
    t.selection(p.menu, i, item, mouse);
    if (mouse && item.enabled && item.submenu)
        t.hover = Clock::now() + std::chrono::milliseconds(400); // SPI_GETMENUSHOWDELAY
}

void keyboard(Tracking& t, u32 key) {
    t.hover = {};
    if (key == 18 || key == 121) return t.close();
    if (key == 27 || (key == 37 && t.levels.size() > 1)) {
        if (t.levels.empty() || (t.context && t.levels.size() == 1)) return t.close();
        t.pop_to(t.levels.size() - 1);
        return;
    }
    if (key == 39 && !t.levels.empty()) {
        auto& p = t.levels.back();
        if (p.selected >= 0 && p.items[p.selected].submenu) {
            t.action = Tracking::Accept;
            return;
        }
    }
    if (!t.context && (key == 37 || key == 39)) {
        int i = step_item(t.tabs, t.tab, key == 37 ? -1 : 1);
        if (i >= 0) t.choose_tab(i, !t.levels.empty(), false);
        return;
    }
    if (t.levels.empty()) {
        if (key == 13 || key == 38 || key == 40) t.action = Tracking::OpenTab;
        else for (int j = 0; j < int(t.tabs.size()); ++j) {
            if (t.tabs[j].enabled && t.tabs[j].matches(key)) return t.choose_tab(j, true, false);
        }
        return;
    }
    auto& p = t.levels.back();
    if (key == 38 || key == 40 || key == 35 || key == 36) {
        int i = key == 35 || key == 36 ? -1 : p.selected;
        select(t, step_item(p.items, i, key == 38 || key == 35 ? -1 : 1), false);
    } else if (key == 13 || key == 32) t.action = Tracking::Accept;
    else for (int j = 0; j < int(p.items.size()); ++j) {
        if (!p.items[j].enabled || !p.items[j].matches(key)) continue;
        select(t, j, false);
        t.action = Tracking::Accept;
        break;
    }
}

void pointer(Tracking& t, const PostedMessage& m, Popup* source) {
    int sx = i16(m.lparam), sy = i16(m.lparam >> 16);
    if (source) {
        sx += source->x;
        sy += source->y;
    } else {
        auto target = window(m.hwnd);
        if (target.error) return;
        auto f = frame_insets(target.window);
        sx += target.window.x + f.left;
        sy += target.window.y + f.top;
    }
    bool down = m.message == 0x201 || m.message == 0x204;
    if (!t.context && sy >= t.y - menu_height && sy < t.y) {
        int left = t.x;
        for (int j = 0; j < int(t.tabs.size()); ++j) {
            auto& item = t.tabs[j];
            if (sx >= left && sx < left + item.width() && item.enabled) {
                if (down && j == t.tab && !t.levels.empty()) return t.close();
                if (down || j != t.tab) t.choose_tab(j, down || !t.levels.empty(), true);
                return;
            }
            left += item.width();
        }
    }
    for (size_t depth = t.levels.size(); depth; --depth) {
        auto& p = t.levels[depth - 1];
        int i = p.hit(sx, sy);
        if (i < 0) continue;
        if (depth < t.levels.size()) {
            if (i == p.selected) return; // crossing the trigger into its child
            t.pop_to(depth);
        }
        select(t, i, true);
        if (m.message == 0x202 || ((t.flags & 2) && m.message == 0x205)) t.action = Tracking::Accept;
        return;
    }
    if (down) t.close();
    else if (!t.levels.empty()) select(t, -1, true);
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
            } else if (!t->closing) {
                t->owner = owner.window;
                if (!t->context) t->tabs = entries(t->root);
                if (t->tab >= int(t->tabs.size())) t->cancelled = true;
                for (auto& p : t->levels) {
                    if (!p.popup) continue;
                    auto items = entries(p.menu);
                    if (items == p.items) continue;
                    p.items = std::move(items);
                    if (p.selected >= int(p.items.size())) p.selected = -1;
                    p.draw();
                }
            }
        }
        if (!t->closing && (t->cancelled || !valid_menu(t->root))) t->close();
        if (!t->notices.empty()) {
            auto n = t->notices.front();
            t->notices.pop_front();
            return call_window_proc(c, t->owner, n.msg, n.wp, n.lp, resume);
        }
        if (t->closing) {
            tracking.reset();
            if (t->flags & 0x100) return t->command;
            if (t->command && !(t->flags & 0x80)) {
                QueueRequest post{QueueOp::Post, u32(t->owner.tid)};
                post.msg = {0x111, 0, u16(t->command), 0, t->owner.hwnd};
                return ok(client().user_queue(post).status);
            }
            return 1;
        }
        if (t->hover != Clock::time_point{} && Clock::now() >= t->hover) {
            t->hover = {};
            t->action = Tracking::Accept;
        }
        auto action = t->action;
        t->action = Tracking::Idle;
        if (action == Tracking::Show) {
            if (!show(*t)) t->close();
            continue;
        }
        if (action == Tracking::OpenTab) {
            auto& item = t->tabs[t->tab];
            if (!item.enabled) continue;
            if (!item.submenu) t->close(item.id);
            else {
                int left = t->x;
                for (int i = 0; i < t->tab; ++i) left += t->tabs[i].width();
                t->open(item.submenu, t->tab, left, t->y);
            }
            continue;
        }
        if (action == Tracking::Accept) {
            auto& p = t->levels.back();
            int i = p.selected;
            if (i < 0 || !p.items[i].enabled) continue;
            auto& item = p.items[i];
            if (!item.submenu) t->close(item.id);
            else t->open(item.submenu, i, p.x + p.width, p.y + row * i);
            continue;
        }
        int fd = -1;
        auto result = client().user_queue({QueueOp::Get}, &fd);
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
        if (result.result == 2) return dispatch_sent_message(c, m, resume);
        Popup* level = nullptr;
        for (auto& p : t->levels) if (p.popup == m.hwnd) level = &p;
        if (m.message == 0x12) {
            QueueRequest quit{QueueOp::Quit};
            quit.msg = m;
            client().user_queue(quit);
            t->close();
        } else if (m.message == 0x100 || m.message == 0x104) keyboard(*t, m.wparam);
        else if (m.message >= 0x200 && m.message <= 0x206) pointer(*t, m, level);
        else if (m.message == 0x0f && level) {
            // Consume synthesized WM_PAINT even for a covered parent.
            QueueRequest paint{QueueOp::BeginPaint};
            paint.msg.hwnd = m.hwnd;
            auto damage = client().user_queue(paint);
            if (!ok(damage.status)) t->close();
            else if (damage.result) level->draw();
        } else if (m.message == 0x1f || m.message == 0xa1 ||
                   (m.message == 0x215 && level && level == &t->levels.front())) t->close();
        else if (m.hwnd && !level && !(m.message >= 0x100 && m.message <= 0x109)) {
            auto target = window(m.hwnd);
            if (!target.error && target.window.proc)
                return call_window_proc(c, target.window, m.message, m.wparam, m.lparam, resume);
        }
    }
}

u64 start(Call& c, const WindowInfo& owner, u64 root, int x, int y, u32 flags, int tab = -1, bool expand = true) {
    if (tracking) return fail(1446);
    auto t = std::make_shared<Tracking>();
    tracking = t;
    t->owner = owner;
    t->root = root;
    t->context = tab < 0;
    t->flags = flags;
    t->x = x;
    t->y = y;
    t->notify(0x211, t->context, 0);
    t->notify(0x116, root, 0);
    if (t->context) t->open(root, 0, x, y);
    else {
        t->tabs = entries(root);
        t->choose_tab(tab, expand, false);
    }
    return pump(c, t);
}

NTSYS(NtUserTrackPopupMenuEx) {
    if (!valid_menu(c.arg(0))) return fail(1401);
    auto target = window(c.arg(4));
    if (target.error || target.window.tid != t_self->tid) return fail(1400);
    return start(c, target.window, c.arg(0), c.arg32(2), c.arg32(3), c.arg32(1));
}
NTSYS(NtUserEndMenu) {
    if (!tracking) return 0;
    tracking->cancelled = true;
    return 1;
}
}  // namespace

bool valid_menu(u64 handle) {
    auto shared = user_view();
    return handle && shared && shared->menus[u16(handle)].handle == handle;
}

void draw_menu(cairo_t* cr, const WindowInfo& w) {
    auto f = frame_insets(w);
    int x = f.left, y = f.top - menu_height;
    cairo_save(cr);
    cairo_rectangle(cr, x, y, w.width - f.left - f.right, menu_height);
    cairo_clip(cr);
    cairo_set_source_rgb(cr, .96, .96, .96);
    cairo_paint(cr);
    int index = 0;
    for (auto& item : entries(w.menu)) {
        if (tracking && tracking->owner.hwnd == w.hwnd && tracking->tab == index) {
            cairo_set_source_rgb(cr, .76, .87, .99);
            cairo_rectangle(cr, x, y, item.width(), menu_height);
            cairo_fill(cr);
        }
        ++index;
        label(cr, item, x + 8, y);
        x += item.width();
    }
    cairo_restore(cr);
}

u64 open_menu(Call& c, const WindowInfo& w, int x, u32 key) {
    auto f = frame_insets(w);
    int left = w.x + f.left;
    u32 index = 0;
    for (auto& item : entries(w.menu)) {
        bool bar = key == menu_bar_key;
        if (item.enabled && (bar || (key ? item.matches(key) : x >= left && x < left + item.width())))
            return start(c, w, w.menu, w.x + f.left, w.y + f.top, 0, index, !bar);
        left += item.width();
        ++index;
    }
    return 0;
}
}  // namespace nt
