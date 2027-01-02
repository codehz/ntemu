#include "window_store.hpp"
#include "user_table.hpp"
#include "frame_geometry.hpp"
#include "dpi.hpp"
#include <algorithm>
#include <cstring>
#include <set>

namespace nt::server {
namespace {
constexpr u64 message = ~2ull;
constexpr u32 invalid_window = 1400, denied = 5, invalid_parameter = 87, invalid_index = 1413;
constexpr u32 child = 0x40000000, popup = 0x80000000;
constexpr u32 layered = 0x80000;
constexpr u32 minimized = 1u << 29, maximized = 1u << 24;

WindowReply failure(u32 error) {
    WindowReply reply;
    reply.error = error;
    return reply;
}
}  // namespace

void WindowStore::Node::Placement::remember(const WindowInfo& w) {
    x = w.x;
    y = w.y;
    width = w.width;
    height = w.height;
    dpi = w.dpi;
}

void WindowStore::Node::Placement::update(const WindowInfo& w, u32 old_style, const WindowPlacement* requested) {
    if (!(w.style & minimized)) restore_maximized = false;
    else if (requested && requested->show == 2) restore_maximized = requested->flags & wpf_restore_maximized;
    else if (!(old_style & minimized)) restore_maximized = old_style & maximized;

    if (requested) {
        if (requested->flags & wpf_set_min_position) {
            min_x = requested->min_x;
            min_y = requested->min_y;
        }
        max_x = requested->max_x;
        max_y = requested->max_y;
    }
    if (!(w.style & (minimized | maximized))) {
        // Commit the final rectangle, including any guest min/max constraints.
        remember(w);
    } else if (requested) {
        const auto& r = requested->normal;
        x = r.left;
        y = r.top;
        width = i32(u32(r.right) - u32(x));
        height = i32(u32(r.bottom) - u32(y));
        dpi = w.dpi;
    }
}

WindowPlacement WindowStore::Node::Placement::snapshot(const WindowInfo& w) const {
    // As for WM_DPICHANGED, keep the origin and scale the size. Always
    // project from the last normal DPI, not from a rounded intermediate size.
    auto right = i32(i64(x) + monitor_edge(width, dpi, w.dpi));
    auto bottom = i32(i64(y) + monitor_edge(height, dpi, w.dpi));
    u32 show = w.style & minimized ? 2 : w.style & maximized ? 3 : 1;
    return {sizeof(WindowPlacement), restore_maximized ? wpf_restore_maximized : 0, show,
            min_x, min_y, max_x, max_y, {x, y, right, bottom}};
}

WindowPlacement WindowStore::placement(const WindowInfo& w) const {
    return nodes_.at(w.hwnd).placement.snapshot(w);
}

void WindowStore::update_descendants(UserTable& table, const Node& node, WindowChanges* hiding) {
    // Shared WND rectangles are screen-relative. Update ancestors first.
    std::vector<u64> pending(node.children.begin(), node.children.end());
    while (!pending.empty()) {
        auto& descendant = nodes_.at(pending.back());
        pending.pop_back();
        table.update_window(descendant.info);
        if (hiding && table.dirty(descendant.info.hwnd))
            hiding->cancel_paint.push_back({descendant.info.hwnd, descendant.info.tid});
        pending.insert(pending.end(), descendant.children.begin(), descendant.children.end());
    }
}

void WindowStore::refresh_menu_rows(UserTable& table, u64 menu) {
    for (auto& [hwnd, node] : nodes_) {
        (void)hwnd;
        if (node.info.menu != menu || !has_menu(node.info)) continue;
        u32 rows = table.menu_rows(menu, node.info);
        if (rows == node.info.menu_rows) continue;
        node.info.menu_rows = rows;
        table.update_window(node.info);
        update_descendants(table, node);
    }
}

WindowStore::Order& WindowStore::siblings(u64 parent) {
    if (!parent) return roots_;
    if (parent == message) return messages_;
    return nodes_.at(parent).children;
}

// Walk parents before children and siblings from the top of the Z order.
// Unclipped dialog controls can overlap: a later Edit paints over the end
// of an earlier Static. Only WS_EX_COMPOSITED reverses the traversal.
bool WindowStore::paints_before(u64 hwnd, u64 other) const {
    auto depth = [&](u64 h) {
        unsigned n = 0;
        while (auto w = get(h)) {
            h = w->parent;
            ++n;
        }
        return n;
    };
    unsigned a = depth(hwnd), b = depth(other);
    if (!a || !b) return false;
    bool shallower = a < b;
    while (a > b) hwnd = get(hwnd)->parent, --a;
    while (b > a) other = get(other)->parent, --b;
    if (hwnd == other) return shallower;
    while (a > 1) {
        auto parent = get(hwnd)->parent;
        if (parent == get(other)->parent) {
            const auto& p = nodes_.at(parent);
            if (p.info.exstyle & 0x02000000) std::swap(hwnd, other);
            else if ((get(hwnd)->exstyle ^ get(other)->exstyle) & 0x20)
                return !(get(hwnd)->exstyle & 0x20); // WS_EX_TRANSPARENT paints last
            Order::const_iterator it = nodes_.at(hwnd).position;
            return std::find(it, p.children.end(), other) != p.children.end();
        }
        hwnd = parent;
        other = get(other)->parent;
        --a;
    }
    return false;
}

// Postorder without consuming host stack for client-controlled tree depth.
void WindowStore::destroy(UserTable& table, u64 hwnd, WindowChanges* changes) {
    std::vector<u64> path{hwnd};
    while (!path.empty()) {
        auto it = nodes_.find(path.back());
        auto& node = it->second;
        if (!node.children.empty()) path.push_back(node.children.front());
        else if (!node.owned.empty()) path.push_back(node.owned.front());
        else {
            const auto& w = node.info;
            siblings(w.parent).erase(node.position);
            if (w.owner) nodes_.at(w.owner).owned.erase(node.owner_position);
            if (has_menu(w)) table.destroy_menu(w.pid, w.menu);
            table.destroy_window(w.pid, w.hwnd);
            if (changes) changes->destroyed.push_back({w.hwnd, w.tid});
            for (const auto& prop : node.properties) atoms.release_property(prop.first);
            if (!node.properties.empty()) table.invalidate_properties();
            nodes_.erase(it);
            path.pop_back();
        }
    }
}

void WindowStore::release_thread(UserTable& table, u64 tid) {
    for (auto it = nodes_.begin(); it != nodes_.end();) {
        if (it->second.info.tid != tid) {
            ++it;
            continue;
        }
        // Destruction can also invalidate the next iterator.
        auto hwnd = it->first;
        destroy(table, hwnd);
        it = nodes_.upper_bound(hwnd);
    }
}

const WindowInfo* WindowStore::get(u64 hwnd) const {
    auto it = nodes_.find(hwnd);
    return it == nodes_.end() ? nullptr : &it->second.info;
}

u64 WindowStore::queue_drop(u64 hwnd, std::u16string uris) {
    auto& drops = nodes_.at(hwnd).drops;
    if (drops.size() >= 16) return 0;
    drops.emplace(++next_drop_, std::move(uris));
    return next_drop_;
}

void WindowStore::set_drop_target(u64 hwnd, bool registered) {
    auto& node = nodes_.at(hwnd);
    node.registered_drop_target = registered;
    if (!registered) node.drops.clear();
}

const WindowInfo* WindowStore::drop_target(u64 hwnd) const {
    // A registered ancestor can own the entire application client area.
    while (auto* w = get(hwnd)) {
        if ((w->style & 0x18000000) != 0x10000000) break;
        if (nodes_.at(hwnd).registered_drop_target) return w;
        hwnd = w->parent;
    }
    return nullptr;
}

// Parent-first publication keeps screen-relative shared client rectangles coherent.
std::vector<u64> WindowStore::set_dpi(UserTable& table, u64 hwnd, u32 dpi, u32 monitor) {
    std::vector<u64> order{hwnd};
    for (size_t i = 0; i < order.size(); ++i) {
        auto& node = nodes_.at(order[i]);
        auto& w = node.info;
        table.set_dpi(w.hwnd, dpi, monitor);
        if (w.dpi != dpi) {
            w.dpi = dpi;
            // A normal window may decline WM_DPICHANGED's suggested size.
            if (!(w.style & (minimized | maximized))) node.placement.remember(w);
            if (has_menu(w)) w.menu_rows = table.menu_rows(w.menu, w);
            table.update_window(w);
        }
        order.insert(order.end(), node.children.begin(), node.children.end());
    }
    return order;
}

// Win11 InvalidateRect accepts the request but creates no update region
// below a hidden or minimized ancestor. An owned popup is a separate root.
u64 WindowStore::paint_root(const WindowInfo& w) const {
    auto current = &w;
    while (current && (current->style & 0x10000000)) {
        if (!current->parent) return current->hwnd;
        current = get(current->parent);
        if (current && (current->style & minimized)) break;
    }
    return 0;
}

bool WindowStore::dirty_tree(const UserTable& table, u64 hwnd) const {
    const auto& node = nodes_.at(hwnd);
    if (!(node.info.style & 0x10000000)) return false;
    if (table.dirty(hwnd)) return true;
    for (auto child : node.children) if (dirty_tree(table, child)) return true;
    return false;
}

bool WindowStore::on_desktop(u64 hwnd, const std::shared_ptr<Object>& desktop) const {
    auto it = nodes_.find(hwnd);
    return it != nodes_.end() && it->second.desktop == desktop;
}

bool WindowStore::owns_windows(u64 tid) const {
    return std::any_of(nodes_.begin(), nodes_.end(), [tid](const auto& entry) {
        return entry.second.info.tid == tid;
    });
}

WindowReply WindowStore::request(const WindowRequest& req, UserTable& table, u64 pid, u64 tid,
                                 const std::shared_ptr<Object>& desktop, WindowChanges* changes) {
    using enum WindowOp;
    const auto& in = req.window;
    WindowReply reply;
    auto lookup = [&](u64 handle) -> Node* {
        auto it = nodes_.find(handle);
        if (it == nodes_.end() || it->second.desktop != desktop) return nullptr;
        return &it->second;
    };
    auto valid_parent = [&](u64 handle) {
        return !handle || handle == message || lookup(handle);
    };

    if (req.op == Create) {
        if (req.flags > 4096 || in.shaped || in.layer_flags || in.alpha != 255 || in.color_key)
            return failure(invalid_parameter);
        auto& w = reply.window;
        w = in;
        w.pid = pid;
        w.tid = tid;
        w.hwnd = 0;
        w.width = std::max(0, w.width);
        w.height = std::max(0, w.height);
        if ((w.style & (child | popup)) == child) {
            if (!w.parent) return failure(1406); // ERROR_TLW_WITH_WSCHILD
            w.owner = 0;
        } else if (w.parent && w.parent != message) {
            w.owner = w.parent;
            w.parent = 0;
        }
        if (!valid_parent(w.parent) || (w.owner && !lookup(w.owner))) return failure(invalid_window);
        // Child windows paint directly into their parent's backing store.
        if (w.parent && w.parent != message) {
            const auto& parent = lookup(w.parent)->info;
            w.dpi = parent.dpi;
            w.dpi_context = parent.dpi_context;
        }
        w.menu_rows = has_menu(w) ? table.menu_rows(w.menu, w) : 1;
        w.hwnd = table.create_window(w, req.flags, req.value);
        if (!w.hwnd) return failure(1158); // ERROR_NO_MORE_USER_HANDLES
        auto& node = nodes_[w.hwnd];
        node.info = w;
        node.placement.remember(w);
        node.desktop = desktop;
        node.extra.resize(req.flags);
        auto& order = siblings(w.parent);
        // Ordinary WS_CHILD windows start at the bottom. USER32 walks
        // these same links forward from WS_GROUP to find radio peers.
        bool append = (w.style & (child | popup | 0x20000000u)) == child;
        node.position = order.insert(append ? order.end() : order.begin(), w.hwnd);
        if (node.position != order.begin()) table.reorder_window(w.hwnd, *std::prev(node.position));
        if (w.owner) {
            auto& owned = nodes_.at(w.owner).owned;
            node.owner_position = owned.insert(owned.begin(), w.hwnd);
        }
        reply.value = w.hwnd;
        if (changes) changes->created = true;
        return reply;
    }

    if (req.op == Enumerate || req.op == Children || req.op == Find) {
        const u64 parent = req.op == Children ? in.hwnd : in.parent;
        if (!valid_parent(parent)) return failure(invalid_window);
        auto& order = siblings(parent);
        if (req.op == Find) {
            auto start = order.begin();
            if (req.value) {
                auto* after = lookup(req.value);
                if (!after || after->info.parent != parent) return failure(invalid_window);
                start = std::next(after->position);
            }
            const auto name = upcase(in.class_name), title = upcase(in.title);
            for (; start != order.end(); ++start) {
                const auto* node = lookup(*start);
                if (!node) continue;
                const auto& w = node->info;
                if (in.atom && in.atom != w.atom) continue;
                if (!name.empty() && name != upcase(w.class_name)) continue;
                if (((req.flags & 1) || !title.empty()) && title != upcase(w.title)) continue;
                reply.value = w.hwnd;
                reply.window = w;
                break;
            }
            return reply;
        }
        const bool recursive = req.op == Enumerate && (req.flags & 1);
        auto append = [&](const Order& list) {
            std::vector<u64> pending(list.rbegin(), list.rend());
            while (!pending.empty()) {
                auto* node = lookup(pending.back());
                pending.pop_back();
                if (!node) continue;
                if (req.op == Children || !in.tid || in.tid == node->info.tid)
                    reply.handles.push_back(node->info.hwnd);
                if (recursive) pending.insert(pending.end(), node->children.rbegin(), node->children.rend());
            }
        };
        append(order);
        if (req.op == Children && req.flags && parent && parent != message)
            append(nodes_.at(parent).owned);
        if (!parent && req.op == Enumerate && (req.flags & 2)) append(messages_);
        return reply;
    }

    auto* node = lookup(in.hwnd);
    if (!node) return failure(invalid_window);
    auto& w = node->info;
    if (req.op == GetCallProc) {
        if (pid != w.pid) return failure(denied);
        if (!req.value || req.value != w.proc || req.flags != 0x21) return failure(invalid_parameter);
        reply.value = table.get_call_proc(w);
        if (!reply.value) return failure(1158); // ERROR_NO_MORE_USER_HANDLES
        return reply;
    }
    if (req.op == GetPlacement) {
        reply.window = w;
        reply.placement = node->placement.snapshot(w);
        return reply;
    }
    if (req.op == TakeHostDrop) {
        if (pid != w.pid || tid != w.tid) return failure(denied);
        auto drop = node->drops.extract(req.value);
        if (!drop.empty() && drop_target(w.hwnd) == &w) reply.window.title = std::move(drop.mapped());
        return reply;
    }
    if (req.op == MenuRows) {
        // The client reports measured themed widths. Accept only a report
        // for the live menu at the live geometry, and let the server's
        // canonical estimate override it on the next resize or edit.
        if (pid != w.pid || tid != w.tid || !has_menu(w) || in.menu != w.menu ||
            in.width != w.width || in.dpi != w.dpi || !in.menu_rows || in.menu_rows > 128)
            return failure(invalid_parameter);
        if (in.menu_rows == w.menu_rows) return reply;
        w.menu_rows = in.menu_rows;
        table.update_window(w);
        update_descendants(table, *node);
        if (changes) changes->appearance = true;
        reply.window = w;
        return reply;
    }
    if (req.op == SetDarkCaption) {
        if (pid != w.pid) return failure(denied);
        bool dark = req.value != 0;
        if (w.dark_caption != dark) {
            w.dark_caption = dark;
            reply.window = w;
        }
        return reply;
    }
    if (req.op == SetIcon || req.op == SetHelpId) {
        if (pid != w.pid) return failure(denied);
        if (req.op == SetIcon) {
            if (!table.set_icon(w.hwnd, req.index == 1, req.value, reply.value)) return failure(1402);
        } else {
            table.set_help_id(w.hwnd, req.value);
            reply.value = 1;
        }
        return reply;
    }
    if (req.op == SetDialog) {
        if (pid != w.pid || tid != w.tid || node->extra.size() < 30) return failure(denied);
        table.set_dialog(w.hwnd, req.value);
        reply.value = 1;
        return reply;
    }
    if (req.op == Destroy) {
        if (pid != w.pid || tid != w.tid) return failure(denied);
        destroy(table, w.hwnd, changes);
        reply.value = 1;
        return reply;
    }
    if (req.op == GetProp || req.op == SetProp || req.op == RemoveProp) {
        if (in.atom > 0xffff) return failure(invalid_parameter);
        u16 key = in.atom;
        auto& props = node->properties;
        if (!key) {
            auto status = atoms.resolve(req.name, key, req.op == SetProp ? AtomTable::Property : AtomTable::Find);
            if (status == st::OBJECT_NAME_NOT_FOUND) return reply;
            if (!ok(status)) return failure(status == st::NO_MEMORY ? 8 : invalid_parameter);
        }
        if (req.op == SetProp) {
            if (!props.contains(key)) atoms.retain_property(key);
            props.insert_or_assign(key, req.value);
            table.invalidate_properties();
            reply.value = 1;
        } else if (auto it = props.find(key); it != props.end()) {
            reply.value = it->second;
            if (req.op == RemoveProp) {
                atoms.release_property(key);
                props.erase(it);
                table.invalidate_properties();
            }
        }
        return reply;
    }

    if (req.op == SetScroll) {
        if (pid != w.pid || tid != w.tid) return failure(denied);
        if (req.index < 0 || req.index > 1) return failure(invalid_parameter);
        table.set_scroll(w.hwnd, req.index, {in.x, in.y, u32(req.value), i32(req.value >> 32)}, req.flags);
        return reply;
    }

    // Reparenting can connect otherwise independent parent and owner chains.
    auto relink = [&](u64 target, bool owner) -> u32 {
        if (owner ? (target && !lookup(target)) : !valid_parent(target)) return invalid_window;
        std::vector<u64> pending{target};
        std::set<u64> seen;
        while (!pending.empty()) {
            auto id = pending.back();
            pending.pop_back();
            if (!id || id == message) continue;
            if (id == w.hwnd) return invalid_parameter;
            if (!seen.insert(id).second) continue;
            const auto& ancestor = nodes_.at(id).info;
            pending.push_back(ancestor.parent);
            pending.push_back(ancestor.owner);
        }
        if (owner) {
            if (w.owner) nodes_.at(w.owner).owned.erase(node->owner_position);
            w.owner = target;
            if (target) {
                auto& owned = nodes_.at(target).owned;
                node->owner_position = owned.insert(owned.begin(), w.hwnd);
            }
        } else {
            siblings(w.parent).erase(node->position);
            w.parent = target;
            auto& order = siblings(target);
            node->position = order.insert(order.begin(), w.hwnd);
        }
        return 0;
    };

    const bool position = req.op == Position || req.op == SetPlacement;
    const auto old_style = w.style, old_exstyle = w.exstyle;
    const auto old_parent = w.parent, old_owner = w.owner;
    const auto x = w.x, y = w.y, width = w.width, height = w.height;
    if (req.op == SetLayered || req.op == SetRegion) {
        if (pid != w.pid) return failure(denied);
        if (req.op == SetLayered) {
            if (!(w.exstyle & layered) || !in.layer_flags || (in.layer_flags & ~3u) || in.alpha > 255)
                return failure(invalid_parameter);
            w.layer_flags = in.layer_flags;
            w.color_key = in.layer_flags & 1 ? in.color_key : 0;
            w.alpha = in.layer_flags & 2 ? in.alpha : 255;
        } else {
            if (in.region.size() > kMaxWindowRects || (!in.shaped && !in.region.empty()))
                return failure(invalid_parameter);
            w.shaped = in.shaped;
            w.region = in.region;
        }
        reply.value = 1;
    } else if (position) {
        if (!(req.flags & 4) && req.value != w.hwnd) { // SWP_NOZORDER
            auto& order = siblings(w.parent);
            auto before = order.begin();
            if (req.value == 1) before = order.end(); // HWND_BOTTOM
            else if (req.value && req.value != ~0ull && req.value != ~1ull) {
                auto* after = lookup(req.value);
                if (!after || after->info.parent != w.parent) return failure(invalid_window);
                before = std::next(after->position);
            }
            order.splice(before, order, node->position);
            table.reorder_window(w.hwnd, node->position == order.begin() ? 0 : *std::prev(node->position));
        }
        w.x = in.x;
        w.y = in.y;
        w.width = std::max(0, in.width);
        w.height = std::max(0, in.height);
        w.style = in.style;
        w.exstyle = in.exstyle;
        // A resize reflows the bar; a move-only change keeps the measured
        // row count the client last reported.
        if (has_menu(w) && (in.width != width || in.style != old_style || in.exstyle != old_exstyle))
            w.menu_rows = table.menu_rows(w.menu, w);
        node->placement.update(w, old_style, req.op == SetPlacement ? &req.placement : nullptr);
        reply.value = 1;
    } else if (req.op == SetParent) {
        reply.value = w.parent;
        if (auto error = relink(in.parent, false)) return failure(error);
    } else if (req.op == SetText) {
        w.title = in.title;
        reply.value = 1;
    } else if (req.op == GetLong || req.op == SetLong) {
        const bool set = req.op == SetLong;
        if (req.flags != 4 && req.flags != 8) return failure(invalid_parameter);
        if (pid != w.pid && (set || req.index == -4)) return failure(denied);
        const u64 value = req.flags == 4 ? u32(req.value) : req.value;
        auto access = [&](auto& field) {
            reply.value = field;
            if (set) field = value;
        };
        switch (req.index) {
        case -2:
            if (!set || req.flags != 8) return failure(invalid_index);
            reply.value = table.exchange_theme_data(w.hwnd, value);
            return reply;
        case -4:
            if (set && (u32(value) >> 16) == 0xffff) {
                auto proc = table.resolve_call_proc(w.hwnd, u16(value));
                if (!proc) return failure(invalid_parameter);
                reply.value = w.proc;
                w.proc = proc;
            } else {
                access(w.proc);
            }
            break;
        case -6: access(w.instance); break;
        case -8:
            reply.value = w.parent ? w.parent : w.owner;
            if (set) {
                if (auto error = relink(value, !w.parent)) return failure(error);
            }
            break;
        case -12: access(w.menu); break;
        case -16: access(w.style); break;
        case -20:
            access(w.exstyle);
            if (set && !(w.exstyle & layered)) {
                w.layer_flags = w.color_key = 0;
                w.alpha = 255;
            }
            break;
        case -21: access(w.userdata); break;
        default:
            if (req.index < 0 || size_t(req.index) + req.flags > node->extra.size())
                return failure(invalid_index);
            auto* bytes = node->extra.data() + req.index;
            std::memcpy(&reply.value, bytes, req.flags);
            if (set) std::memcpy(bytes, &value, req.flags);
            break;
        }
        if (req.flags == 4) reply.value = u32(reply.value);
        if (!set) return reply;
        if (req.index == -16 || req.index == -20) w.exstyle = window_edge_style(w.style, w.exstyle);
        // GWLP_ID (-12) also replaces the menu bar, so its line count moves
        // with the new handle. A style switch can reveal or hide it.
        if (req.index == -12 || req.index == -16 || req.index == -20)
            w.menu_rows = table.menu_rows(has_menu(w) ? w.menu : 0, w);
    } else if (req.op != Lookup) {
        return failure(invalid_parameter);
    }
    if (req.op != Lookup) table.update_window(w);
    if (position || req.op == SetParent ||
        (req.op == SetLong && (req.index == -16 || req.index == -20 || req.index == -12))) {
        // Hiding a subtree discards outstanding damage on every owning
        // thread. Showing it again repaints from the exposed ancestor.
        bool hidden = (old_parent != w.parent || ((old_style ^ w.style) & 0x10000000)) && !paint_root(w);
        bool iconic = !(old_style & minimized) && (w.style & minimized);
        if (hidden && changes && table.dirty(w.hwnd)) changes->cancel_paint.push_back({w.hwnd, w.tid});
        update_descendants(table, *node, hidden || iconic ? changes : nullptr);
    }
    if (changes) {
        auto& c = *changes;
        c.position = position;
        c.stack = c.position && !(req.flags & 4);
        c.style = old_style != w.style || old_exstyle != w.exstyle;
        c.visibility = (old_style ^ w.style) & 0x10000000;
        c.parent = old_parent != w.parent || old_owner != w.owner;
        c.was_disabled = old_style & 0x08000000;
        c.appearance = req.op == SetText || req.op == SetLayered || req.op == SetRegion ||
                       (req.op == SetLong && req.index == -12);
        if (old_parent && (old_style & 0x10000000) &&
            (old_parent != w.parent || c.visibility || x != w.x || y != w.y ||
             width > w.width || height > w.height) && !(c.position && (req.flags & 8))) {
            c.exposed.parent = old_parent;
            c.exposed.x = x;
            c.exposed.y = y;
            c.exposed.width = width;
            c.exposed.height = height;
        }
    }
    reply.window = w;
    if (req.op == Lookup && (req.flags & 2)) {
        auto rect = table.screen_rect(w.hwnd);
        reply.window.x = rect.left;
        reply.window.y = rect.top;
    }
    return reply;
}

}  // namespace nt::server
