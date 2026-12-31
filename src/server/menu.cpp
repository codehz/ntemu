#include <algorithm>
#include "user_table.hpp"
#include "frame_geometry.hpp"
#include "menu_layout.hpp"

namespace nt::server {
// Each nonempty menu owns one block. Only offsets, never server pointers,
// enter the shared desktop. The parent link keeps command searches acyclic.
u32 UserTable::change_menu(u64 pid, u64 handle, u32 action, u32 pos, u32 flags,
                           const UserMenuItem& v, const std::u16string& text, u64& reflow) {
    auto valid = [&](u64 h) {
        return h && view_->entries[u16(h)].owner == pid && offset(h, UserShared::menu_type);
    };
    if (!valid(handle) || text.size() >= 256 || v.caption_width > 65535 ||
        v.shortcut_width > 65535 || v.text_height > 65535)
        return UINT32_MAX;
    auto base = reinterpret_cast<u8*>(view_);
    auto menu = [&](u64 at) { return reinterpret_cast<UserMenu*>(base + at); };
    auto m = &view_->menus[u16(handle)];
    if (action == menu_info_action) {
        auto apply = [&](auto&& self, UserMenu* target) -> void {
            if (flags & 1) target->max_height = v.state;
            if (flags & 2) target->background = v.bitmap;
            if (flags & 4) target->context_help_id = v.id;
            if (flags & 8) target->data = v.data;
            if (flags & 16) target->flags = (target->flags & ~menu_style_mask) | (v.type & menu_style_mask);
            if (!(flags & 0x80000000)) return; // MIM_APPLYTOSUBMENUS
            auto items = reinterpret_cast<UserMenuItem*>(base + target->items);
            for (u32 i = 0; i < target->count; ++i)
                if (items[i].submenu) self(self, menu(items[i].submenu));
        };
        apply(apply, m);
        return 1;
    }
    if (action == menu_default_action) {
        auto items = reinterpret_cast<UserMenuItem*>(base + m->items);
        u32 index = pos;
        if (pos != UINT32_MAX) {
            if (!(flags & 0x400)) {
                index = 0;
                while (index < m->count && items[index].id != pos) ++index;
            }
            if (index >= m->count) return UINT32_MAX;
        }
        for (u32 i = 0; i < m->count; ++i)
            items[i].state = (items[i].state & ~0x1000u) | (i == index ? 0x1000 : 0);
        return 1;
    }
    if (action > 5 && action != menu_hilite_action) return UINT32_MAX;
    bool insert = action == 1;
    if (!(flags & 0x400) && pos != UINT32_MAX) {
        // A popup ID is only a fallback: a later command can have the
        // same ID (notably zero for resource menus).
        UserMenu* popup = nullptr;
        u32 popup_pos = 0;
        auto find = [&](auto&& self, UserMenu* root) -> bool {
            auto items = reinterpret_cast<UserMenuItem*>(base + root->items);
            for (u32 i = 0; i < root->count; ++i) {
                if (items[i].submenu && self(self, menu(items[i].submenu))) return true;
                if (items[i].id != pos) continue;
                if (items[i].submenu) {
                    popup = root;
                    popup_pos = i;
                    continue;
                }
                m = root;
                pos = i;
                return true;
            }
            return false;
        };
        if (!find(find, m)) {
            if (popup) {
                m = popup;
                pos = popup_pos;
            } else if (insert) {
                // A missing command anchors an insertion at the end of the requested menu.
                pos = m->count;
            } else return UINT32_MAX;
        }
    }
    if (insert) {
        if (m->count == 128) return UINT32_MAX;
        pos = std::min(pos, m->count);
    } else if (pos >= m->count) return UINT32_MAX;
    // Reject invalid links before claiming a shared block for an empty menu.
    if (action <= 1 && (flags & 4) && v.submenu) {
        if (!valid(v.submenu)) return UINT32_MAX;
        auto& child = view_->menus[u16(v.submenu)];
        if (menu_parents_.contains(child.handle) &&
            (insert || child.self != reinterpret_cast<UserMenuItem*>(base + m->items)[pos].submenu))
            return UINT32_MAX;
        for (auto p = m->handle;;) {
            if (p == child.handle) return UINT32_MAX;
            auto parent = menu_parents_.find(p);
            if (parent == menu_parents_.end()) break;
            p = parent->second;
        }
    }
    if (!m->items) {
        auto slot = std::find(std::begin(used_blocks_), std::end(used_blocks_), false);
        if (slot == std::end(used_blocks_)) return UINT32_MAX;
        *slot = true;
        m->items = offsetof(UserShared, menu_blocks) + (slot - used_blocks_) * sizeof(MenuBlock);
    }
    auto& block = *reinterpret_cast<MenuBlock*>(base + m->items);
    auto items = block.items;
    auto& item = items[pos];
    if (action == menu_hilite_action) {
        item.state = (item.state & ~0x80u) | (flags & 0x80);
        return 1;
    }
    if (action == 2 || action == 3) {
        u32 mask = action == 2 ? 3 : 8;
        u32 old = item.state & mask;
        item.state = (item.state & ~mask) | (flags & mask);
        return old;
    }
    // Canonical classic extents only. UAH dimensions belong to the owner and its DPI.
    auto old_rows = menu_row_count(items, m->count);
    // Any edit that can move a tab (insert, delete, type change or a new
    // caption) may change the wrapped row count even when the explicit
    // break count is unchanged; refresh from the owner window then.
    bool may_reflow = action == 1 || action == 4 || action == 5 || (flags & 0x150);
    auto layout = [&] {
        bool popup = m->flags & 1;
        if (may_reflow || menu_row_count(items, m->count) != old_rows) reflow = m->handle;
        int x = popup ? menu_inset : 0, y = popup ? menu_inset : 0;
        for (u32 first = 0; first < m->count;) {
            // A break flag on the first item of a column or line is its start.
            u32 end = first + 1;
            while (end < m->count && !(items[end].type & menu_break_mask)) ++end;
            auto column_width = [&] {
                MenuColumns columns;
                for (u32 i = first; i < end; ++i) columns.include(items[i].caption_width, items[i].shortcut_width);
                return columns.width();
            };
            int width = popup ? column_width() : 0;
            for (u32 i = first; i < end; ++i) {
                auto& entry = items[i];
                entry.x = x;
                entry.y = y;
                entry.width = popup ? width : menu_tab_width(entry.caption_width);
                entry.height = popup ? menu_row_height(entry.type & 0x800) : menu_item_height(96);
                if (popup) y += entry.height;
                else x += entry.width;
            }
            if (popup) {
                x += width + menu_column_gap;
                y = menu_inset;
            } else {
                x = 0;
                y += menu_item_height(96);
            }
            first = end;
        }
    };
    if (action == 4 || action == 5) {
        if (item.submenu) {
            auto child = menu(item.submenu);
            menu_parents_.erase(child->handle);
            if (action == 5) destroy_menu(pid, child->handle);
        }
        std::move(items + pos + 1, items + m->count, items + pos);
        for (u32 i = pos; i + 1 < m->count; ++i) {
            std::copy_n(block.labels[i + 1], 256, block.labels[i]);
            if (items[i].text) items[i].text -= sizeof(block.labels[i]);
        }
        --m->count;
        layout();
        return 1;
    }
    if (insert) {
        for (u32 i = m->count; i > pos; --i) {
            items[i] = items[i - 1];
            std::copy_n(block.labels[i - 1], 256, block.labels[i]);
            if (items[i].text) items[i].text += sizeof(block.labels[i]);
        }
        item = {};
    }
    if (flags & 1) {
        if (v.state & 0x1000)
            for (u32 i = 0; i < m->count + insert; ++i) items[i].state &= ~0x1000u;
        item.state = v.state;
    }
    if (flags & 2) item.id = v.id;
    if (flags & 4) {
        if (item.submenu) menu_parents_.erase(menu(item.submenu)->handle);
        item.submenu = v.submenu ? view_->menus[u16(v.submenu)].self : 0;
        if (item.submenu) menu_parents_[v.submenu] = m->handle;
    }
    if (flags & 8) {
        item.checked = v.checked;
        item.unchecked = v.unchecked;
    }
    if (flags & 0x110) item.type = v.type;
    if (flags & 0x20) item.data = v.data;
    if (flags & 0x50) {
        auto label = block.labels[pos];
        std::copy(text.begin(), text.end(), label);
        label[text.size()] = 0;
        item.text = reinterpret_cast<u8*>(label) - base;
        item.length = text.size();
        item.caption_width = v.caption_width;
        item.shortcut_width = v.shortcut_width;
        item.text_height = v.text_height;
    }
    if (flags & 0x80) item.bitmap = v.bitmap;
    if (insert) ++m->count;
    if (insert || (flags & 0x150)) layout();
    return 1;
}

u32 UserTable::menu_rows(u64 handle, const WindowInfo& w) const {
    if (!handle || !has_menu(w) || !offset(handle, UserShared::menu_type)) return 1;
    auto& m = view_->menus[static_cast<u16>(handle)];
    if (!m.items || !m.count) return 1;
    auto items = reinterpret_cast<const UserMenuItem*>(reinterpret_cast<const u8*>(view_) + m.items);
    // Base insets only: the menu top is the value being derived.
    auto frame = frame_insets(w.style, w.exstyle, w.dpi);
    int available = w.width - frame.left - frame.right;
    u32 rows = 1;
    int x = 0;
    for (u32 i = 0; i < m.count; ++i) {
        int width = frame_px(menu_tab_width(items[i].caption_width), w.dpi);
        if (i && menu_new_line(x, width, available, items[i].type)) {
            ++rows;
            x = 0;
        }
        x += width;
    }
    return rows;
}
}  // namespace nt::server
