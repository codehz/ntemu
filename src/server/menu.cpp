#include <algorithm>
#include "user_table.hpp"

namespace nt::server {
// Each nonempty menu owns one block. Only offsets, never server pointers,
// enter the shared desktop. The parent link keeps command searches acyclic.
u32 UserTable::change_menu(u64 pid, u64 handle, u32 action, u32 pos, u32 flags,
                           const UserMenuItem& v, const std::u16string& text) {
    auto valid = [&](u64 h) {
        return h && view_->entries[u16(h)].owner == pid && offset(h, UserShared::menu_type);
    };
    if (!valid(handle) || text.size() >= 256) return UINT32_MAX;
    auto base = reinterpret_cast<u8*>(view_);
    auto menu = [&](u64 at) { return reinterpret_cast<UserMenu*>(base + at); };
    auto m = &view_->menus[u16(handle)];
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
            if (!popup) return UINT32_MAX;
            m = popup;
            pos = popup_pos;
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
        if (child.parent && (insert || child.self != reinterpret_cast<UserMenuItem*>(base + m->items)[pos].submenu))
            return UINT32_MAX;
        for (auto p = m; p; p = p->parent ? menu(p->parent) : nullptr)
            if (p == &child) return UINT32_MAX;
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
    if (action == 2 || action == 3) {
        u32 mask = action == 2 ? 3 : 8;
        u32 old = item.state & mask;
        item.state = (item.state & ~mask) | (flags & mask);
        return old;
    }
    if (action == 4 || action == 5) {
        if (item.submenu) {
            auto child = menu(item.submenu);
            child->parent = 0;
            if (action == 5) destroy_menu(pid, child->handle);
        }
        std::move(items + pos + 1, items + m->count, items + pos);
        for (u32 i = pos; i + 1 < m->count; ++i) {
            std::copy_n(block.labels[i + 1], 256, block.labels[i]);
            if (items[i].text) items[i].text -= sizeof(block.labels[i]);
        }
        --m->count;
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
    if (flags & 1) item.state = v.state;
    if (flags & 2) item.id = v.id;
    if (flags & 4) {
        if (item.submenu) menu(item.submenu)->parent = 0;
        item.submenu = v.submenu ? view_->menus[u16(v.submenu)].self : 0;
        if (item.submenu) menu(item.submenu)->parent = m->self;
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
    }
    if (flags & 0x80) item.bitmap = v.bitmap;
    if (insert) ++m->count;
    return 1;
}
}  // namespace nt::server
