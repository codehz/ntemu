#include <algorithm>
#include <cairo/cairo.h>
#include <unistd.h>
#include "menu.hpp"
#include "frame.hpp"
#include "frame_geometry.hpp"
#include "kernel_client.hpp"
#include "surface.hpp"
#include "user_table.hpp"
#include "user_wait.hpp"
#include "vm.hpp"

namespace nt {
const UserShared* menu_view();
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
    int width() const { return 20 + int(label.size()) * 9; }
};

std::vector<Item> entries(u64 handle) {
    std::vector<Item> result;
    if (!handle) return result;
    auto shared = menu_view();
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
    auto text = item.label;
    std::erase(text, u'&');
    std::replace(text.begin(), text.end(), u'\t', u' ');
    cairo_move_to(cr, x, y + 16);
    cairo_show_text(cr, narrow(text).c_str());
}

constexpr int row = 24;
struct Popup {
    u64 menu = 0, popup = 0;
    u32 index = 0;
    int x, y, width = 180, selected = -1;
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

// Only the first popup grabs the pointer. Keep its window alive while
// descendants are open and route captured coordinates through the chain.
struct Tracking : Popup {
    WindowInfo owner;
    u64 root;
    u32 flags;
    std::vector<Popup> parents;
    struct Tab { int left, right; u64 submenu; };
    std::vector<Tab> tabs;
    bool cancelled = false;

    Popup& first() { return parents.empty() ? *this : parents.front(); }

    Popup* find(u64 hwnd) {
        if (popup == hwnd) return this;
        for (auto& parent : parents) if (parent.popup == hwnd) return &parent;
        return nullptr;
    }

    void back() {
        if (popup) window(popup, WindowOp::Destroy);
        static_cast<Popup&>(*this) = std::move(parents.back());
        parents.pop_back();
    }
};
thread_local std::shared_ptr<Tracking> tracking;
using Track = std::shared_ptr<Tracking>;

void close_popup(Tracking& t) {
    while (!t.parents.empty()) t.back();
    if (!t.popup) return;
    WindowRequest capture{WindowOp::Input};
    capture.index = 1;
    if (client().window(capture).value == t.popup) {
        capture.flags = 1;
        client().window(capture);
    }
    window(t.popup, WindowOp::Destroy);
    t.popup = 0;
}

u64 finish(Call& c, Track t, u32 id = 0) {
    close_popup(*t);
    tracking.reset();
    auto done = [t, id](Call&, u64) -> u64 {
        if (t->flags & 0x100) return id; // TPM_RETURNCMD
        if (id && !(t->flags & 0x80)) {
            QueueRequest post{QueueOp::Post, u32(t->owner.tid)};
            post.msg = {0x111, 0, u16(id), 0, t->owner.hwnd};
            return ok(client().user_queue(post).status);
        }
        return 1;
    };
    if ((t->flags & 0x80) || window(t->owner.hwnd).error) return done(c, 0);
    return call_window_proc(c, t->owner, 0x212, t->root == t->menu, 0, done);
}

u64 show(Call& c, Track t);
u64 pump(Call& c, Track t) {
    while (!t->cancelled && valid_menu(t->menu) && !window(t->owner.hwnd).error) {
        int fd = -1;
        auto result = client().user_queue({QueueOp::Get}, &fd);
        if (!ok(result.status)) break;
        if (!result.result) {
            auto status = wait_user_messages(c, 0, 0, UINT32_MAX, 0, fd);
            if (fd >= 0) close(fd);
            if (status) break;
            continue;
        }
        auto m = result.msg;
        auto resume = [t](Call& next, u64) { return pump(next, t); };
        if (result.result == 2) return dispatch_sent_message(c, m, resume);
        int n = t->items.size(), i = t->selected;
        bool accept = false;
        if (m.message == 0x12) {
            QueueRequest quit{QueueOp::Quit};
            quit.msg = m;
            client().user_queue(quit);
            break;
        } else if (m.message == 0x100 || m.message == 0x104) {
            if ((m.wparam == 27 || m.wparam == 37) && !t->parents.empty()) {
                t->back();
                continue;
            }
            if (m.wparam == 27 || m.wparam == 18) break;
            if (m.wparam == 38 || m.wparam == 40) {
                int step = m.wparam == 38 ? -1 : 1;
                if (i < 0 && step < 0) i = 0;
                for (int k = 0; k < n; ++k) {
                    i = (i + n + step) % n;
                    if (t->items[i].enabled) break;
                }
            } else if (m.wparam == 13 || (m.wparam == 39 && i >= 0 && t->items[i].submenu)) accept = true;
            else {
                for (int j = 0; j < n; ++j) {
                    auto& text = t->items[j].label;
                    auto at = text.find(u'&');
                    if (at != text.npos && at + 1 < text.size() && (text[at + 1] & ~32u) == m.wparam) {
                        i = j;
                        accept = true;
                        break;
                    }
                }
            }
        } else if (m.message >= 0x200 && m.message <= 0x206) {
            auto source = t->find(m.hwnd);
            int sx = i16(m.lparam), sy = i16(m.lparam >> 16);
            if (source) {
                sx += source->x;
                sy += source->y;
            } else {
                auto target = window(m.hwnd);
                if (target.error) continue;
                auto f = frame_insets(target.window);
                sx += target.window.x + f.left;
                sy += target.window.y + f.top;
            }
            if (!t->tabs.empty() && m.message == 0x200) {
                int bar_y = t->owner.y + frame_insets(t->owner).top;
                if (sy >= bar_y - menu_height && sy < bar_y) {
                    for (u32 j = 0; j < t->tabs.size(); ++j) {
                        auto tab = t->tabs[j];
                        if (sx < tab.left || sx >= tab.right || !tab.submenu || tab.submenu == t->first().menu) continue;
                        close_popup(*t);
                        t->menu = tab.submenu;
                        t->index = j;
                        t->x = tab.left;
                        t->y = bar_y;
                        t->selected = -1;
                        return show(c, t);
                    }
                }
            }
            i = t->hit(sx, sy);
            if (i < 0) {
                bool on_trigger = false;
                for (size_t depth = t->parents.size(); depth; --depth) {
                    auto& parent = t->parents[depth - 1];
                    int hit = parent.hit(sx, sy);
                    if (hit < 0) continue;
                    // Crossing the highlighted row on the way into its
                    // submenu must not tear down the submenu.
                    on_trigger = hit == parent.selected;
                    if (!on_trigger) {
                        while (t->parents.size() >= depth) t->back();
                        i = hit;
                    }
                    break;
                }
                if (on_trigger) continue;
            }
            if (i < 0 && (m.message == 0x201 || m.message == 0x204)) break;
            accept = m.message == 0x202 || ((t->flags & 2) && m.message == 0x205);
        } else if (auto level = t->find(m.hwnd); m.message == 0x0f && level) {
            // WM_PAINT is synthesized until the update region is consumed.
            // A Validate request without RDW_VALIDATE leaves it intact.
            QueueRequest paint{QueueOp::BeginPaint};
            paint.msg.hwnd = m.hwnd;
            auto damage = client().user_queue(paint);
            if (!ok(damage.status)) break;
            if (damage.result) level->draw();
            continue;
        } else if (m.message == 0x1f || m.message == 0xa1 || (m.message == 0x215 && m.hwnd == t->first().popup)) break;
        else if (m.hwnd && !level && !(m.message >= 0x100 && m.message <= 0x109)) {
            auto target = window(m.hwnd);
            if (!target.error && target.window.proc)
                return call_window_proc(c, target.window, m.message, m.wparam, m.lparam, resume);
            continue;
        } else continue;
        if (i != t->selected) {
            t->selected = i;
            t->draw();
        }
        if (!accept || i < 0 || !t->items[i].enabled) continue;
        t->items = entries(t->menu);
        if (i >= int(t->items.size()) || !t->items[i].enabled) break;
        auto& item = t->items[i];
        if (!item.submenu) return finish(c, t, item.id);
        auto submenu = item.submenu;
        t->parents.push_back(std::move(static_cast<Popup&>(*t)));
        auto& parent = t->parents.back();
        t->popup = 0;
        t->x = parent.x + parent.width;
        t->y = parent.y + row * i;
        t->menu = submenu;
        t->index = i;
        t->selected = -1;
        return show(c, t);
    }
    return finish(c, t);
}

u64 show(Call& c, Track t) {
    auto display = [t](Call& next, u64) {
        t->items = entries(t->menu);
        if (t->cancelled || t->items.empty() || window(t->owner.hwnd).error) return finish(next, t);
        t->width = 180;
        for (auto& i : t->items) t->width = std::max(t->width, i.width() + 32);
        WindowRequest req{WindowOp::Create};
        auto& w = req.window;
        w.class_name = u"#32768";
        w.atom = 32768;
        w.parent = t->owner.hwnd;
        w.style = 0x90000000;
        w.exstyle = 0x08000088;
        w.x = t->x;
        w.y = t->y;
        w.width = t->width;
        w.height = row * t->items.size();
        auto reply = client().window(req);
        if (reply.error) return finish(next, t);
        t->popup = reply.window.hwnd;
        t->width = w.width;
        window(t->popup, WindowOp::Ready);
        if (t->parents.empty()) {
            WindowRequest capture{WindowOp::Input};
            capture.index = 1;
            capture.flags = 1;
            capture.window.hwnd = t->popup;
            client().window(capture);
        }
        return pump(next, t);
    };
    if (t->cancelled || window(t->owner.hwnd).error) return finish(c, t);
    if (t->flags & 0x80) return display(c, 0);
    return call_window_proc(c, t->owner, 0x117, t->menu, t->index, display);
}

u64 start(Call& c, const WindowInfo& owner, u64 root, u64 menu, u32 index, int x, int y, u32 flags) {
    if (tracking) return fail(1446);
    auto t = std::make_shared<Tracking>();
    tracking = t;
    t->owner = owner;
    t->root = root;
    t->menu = menu;
    t->index = index;
    t->flags = flags;
    t->x = x;
    t->y = y;
    if (root != menu) {
        int left = owner.x + frame_insets(owner).left;
        for (const auto& item : entries(root)) {
            int right = left + item.width();
            t->tabs.push_back({left, right, item.enabled ? item.submenu : 0});
            left = right;
        }
    }
    if (flags & 0x80) return show(c, t);
    return call_window_proc(c, owner, 0x211, root == menu, 0, [t](Call& next, u64) {
        return call_window_proc(next, t->owner, 0x116, t->root, 0,
                                [t](Call& call, u64) { return show(call, t); });
    });
}

NTSYS(NtUserTrackPopupMenuEx) {
    if (!valid_menu(c.arg(0))) return fail(1401);
    auto target = window(c.arg(4));
    if (target.error || target.window.tid != t_self->tid) return fail(1400);
    return start(c, target.window, c.arg(0), c.arg(0), 0, c.arg32(2), c.arg32(3), c.arg32(1));
}
NTSYS(NtUserEndMenu) {
    if (!tracking) return 0;
    tracking->cancelled = true;
    return 1;
}
}  // namespace

bool valid_menu(u64 handle) {
    auto shared = menu_view();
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
    for (auto& item : entries(w.menu)) {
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
        auto at = item.label.find(u'&');
        bool mnemonic = at != item.label.npos && at + 1 < item.label.size() &&
                        (item.label[at + 1] & ~32u) == (key & ~32u);
        if (item.enabled && (key ? mnemonic : x >= left && x < left + item.width())) {
            if (item.submenu) return start(c, w, w.menu, item.submenu, index, left, w.y + f.top, 0);
            return call_window_proc(c, w, 0x111, item.id, 0, [](Call&, u64) { return 0; });
        }
        left += item.width();
        ++index;
    }
    return 0;
}
}  // namespace nt
