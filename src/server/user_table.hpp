#pragma once
#include <unordered_map>
#include <memory>
#include "abi/user_shared.hpp"
#include "cursor.hpp"

namespace nt {
struct WindowInfo;
namespace server {
struct CursorBitmap {
    int fd = -1;
    u32 width{}, height{}, x{}, y{};
    u64 serial{};
    bool owned_frame{};
    ~CursorBitmap();
};

struct CursorAnimation {
    struct Step {
        u64 end; // Exclusive cumulative deadline, in jiffies.
        std::shared_ptr<const CursorBitmap> image;
    };
    std::vector<u64> frames;
    std::vector<Step> steps;
    u64 serial{};
};

// The server loop serializes mutations. Only the initial mapping can write.
class UserTable {
public:
    UserTable();
    ~UserTable();
    UserTable(const UserTable&) = delete;
    UserTable& operator=(const UserTable&) = delete;
    int fd() const { return fd_; }
    ColorMode color_mode() const { return view_->color_mode; }
    bool system_dark() const { return view_->system_dark; }
    FrameMode frame_mode() const { return view_->frame_mode; }
    void set_frame_mode(FrameMode mode) { view_->frame_mode = mode; }
    void set_colors(ColorMode mode, bool system_dark, u32 accent = UINT32_MAX);
    bool publish_glyphs(u32 bank, const u8* data) {
        if (bank >= std::size(view_->caption_glyphs)) return false;
        // Immutable for the publisher lifetime, including Classic intervals.
        if (view_->glyph_banks & (1u << bank)) return false;
        auto& dest = view_->caption_glyphs[bank];
        __builtin_memcpy(&dest, data, sizeof(dest));
        for (const auto& strip : dest.glyph)
            if (!strip.width || strip.width > 24 || !strip.height || strip.height > 20) return false;
        __atomic_fetch_or(&view_->glyph_banks, 1u << bank, __ATOMIC_RELEASE);
        return true;
    }
    void clear_glyphs() { __atomic_store_n(&view_->glyph_banks, 0, __ATOMIC_RELEASE); }
    void set_theme_image(unsigned slot, u32 handle, u32 width = 0, ThemeSizeRule rule = {}) {
        if (UserShared::arrow_slot(slot)) view_->arrow_rules[slot - UserShared::arrow_start] = rule;
        view_->theme_widths[slot] = width;
        __atomic_store_n(&view_->theme_images[slot], handle, __ATOMIC_RELEASE);
    }
    void set_theme_hook(bool active) {
        if (active) view_->flags |= 0x10;
        else view_->flags &= ~u64(0x10);
    }
    void set_monitor(u32 index, i32 x, i32 y, i32 width, i32 height, u32 dpi);
    void set_dpi(u64 hwnd, u32 dpi, u32 monitor);
    void invalidate_keys() {
        // UINT32_MAX is the TEB sentinel for a client with no key cache.
        if (++view_->key_state_serial == UINT32_MAX) view_->key_state_serial = 0;
        if (++view_->async_key_state_serial == UINT32_MAX) view_->async_key_state_serial = 0;
    }
    void record_input(u32 tick, bool keyboard) {
        view_->last_input_tick = tick;
        if (keyboard) invalidate_keys();
    }
    bool within_double_click(u32 elapsed, i64 dx, i64 dy) const {
        return elapsed < view_->double_click_time &&
               2 * std::abs(dx) < view_->metrics[36] && 2 * std::abs(dy) < view_->metrics[37];
    }
    u64 exchange_theme_data(u64 hwnd, u64 value) {
        // Process-local UxTheme state, never copied to the foreign WND.
        auto& slot = view_->windows[u16(hwnd)].theme_data;
        u64 previous = slot;
        slot = value;
        return previous;
    }
    void set_help_id(u64 hwnd, u32 id) {
        view_->windows[u16(hwnd)].context_help_id = view_->foreign[u16(hwnd)].context_help_id = id;
    }
    bool set_icon(u64 hwnd, bool large, u64 icon, u64& previous) {
        if (icon && !offset(icon, UserShared::cursor_type)) return false;
        auto field = large ? &UserWindow::large_icon : &UserWindow::small_icon;
        auto& w = view_->windows[u16(hwnd)];
        previous = w.*field;
        w.*field = view_->foreign[u16(hwnd)].*field = icon;
        return true;
    }
    // USER32!GetCapture skips NtUserGetThreadState when this field is zero.
    void set_capture(u64 hwnd) { view_->capture = static_cast<u32>(hwnd); }
    void set_foreground(u64 hwnd) { __atomic_store_n(&view_->foreground, hwnd, __ATOMIC_RELEASE); }
    void set_dirty(u64 hwnd, bool dirty) {
        auto index = u16(hwnd);
        if (view_->windows[index].handle != hwnd) return;
        // USER32 checks WND+0x88 before entering GetUpdateRect / UpdateWindow.
        view_->windows[index].update_region = view_->foreign[index].update_region = dirty;
    }
    bool dirty(u64 hwnd) const {
        const auto& w = view_->windows[u16(hwnd)];
        return w.handle == hwnd && w.update_region;
    }
    u32 create_menu(u64 pid, bool popup);
    u32 change_menu(u64 pid, u64 handle, u32 action, u32 pos, u32 flags, const UserMenuItem& value,
                    const std::u16string& text);
    // USER32 requests zero dimensions for shared system images, even for
    // LoadImage at an explicit size. Cache by resource type and ordinal.
    u32 system_icon(u32 type, u32 id) {
        if (type == 1) {
            // IDC_ARROW..UPARROW, SIZE..NO, HAND..HELP, PIN, PERSON.
            if (!((id >= 32512 && id <= 32516) || (id >= 32640 && id <= 32648) ||
                  (id >= 32649 && id <= 32651) || id == 32671 || id == 32672)) return 0;
        } else if (type != 3 || id < 32512 || id > 32518) {
            return 0;
        }
        for (auto& icon : view_->icons) {
            if (icon.type == type && icon.id == id) return static_cast<u32>(icon.handle);
            if (icon.handle) continue;
            u32 handle = allocate();
            if (!handle) return 0;
            icon = {handle, type, id};
            auto& entry = view_->entries[u16(handle)];
            entry.owner = 0;
            entry.offset = offsetof(UserShared, icons) + (&icon - view_->icons) * sizeof(icon);
            __atomic_store_n(&entry.state, (handle & 0xffff0000u) | UserShared::cursor_type, __ATOMIC_RELEASE);
            return handle;
        }
        return 0;
    }
    u32 cursor_shape(u64 handle) const {
        for (auto& icon : view_->icons) {
            if (!icon.handle) break;
            if (icon.handle == handle && icon.type == 1) return icon.id;
        }
        return 0;
    }
    u32 create_event_hook(u64 tid);
    void release_event_hook(u32 handle) { release(u16(handle)); }
    void set_event_mask(u32 mask) { __atomic_store_n(&view_->win_event_mask, mask, __ATOMIC_RELEASE); }
    u32 create_cursor(u64 pid);
    bool publish_cursor(u64 pid, u64 handle, const std::shared_ptr<CursorBitmap>& image);
    std::shared_ptr<const CursorBitmap> cursor_bitmap(u64 handle) const {
        auto it = cursors_.find(handle);
        return it == cursors_.end() ? nullptr : it->second;
    }
    bool publish_animation(u64 pid, u64 handle, CursorSequence sequence);
    std::shared_ptr<const CursorAnimation> cursor_animation(u64 handle) const {
        auto it = animations_.find(handle);
        return it == animations_.end() ? nullptr : it->second;
    }
    bool destroy_cursor(u64 pid, u64 handle);
    bool destroy_menu(u64 pid, u64 handle);
    u32 create_window(const WindowInfo& info, u32 extra, u64 client_extra);
    u32 get_call_proc(const WindowInfo& window);
    u64 resolve_call_proc(u64 hwnd, u16 index) const;
    void set_dialog(u64 hwnd, u64 pointer) {
        auto& w = view_->windows[u16(hwnd)];
        if (pointer) w.state |= 0x10000;
        else w.state &= ~0x10000u;
    }
    void update_window(const WindowInfo& info);
    void invalidate_properties() { __atomic_add_fetch(&view_->property_serial, 1, __ATOMIC_RELEASE); }
    void set_scroll(u64 hwnd, int axis, UserScroll::Axis state, u32 disabled = 0) {
        auto index = u16(hwnd);
        auto& w = view_->windows[index];
        auto& scroll = view_->scrolls[index];
        if (!w.scroll) scroll = {0, {{0, 100, 0, 0}, {0, 100, 0, 0}}};
        scroll.axes[axis] = state;
        unsigned shift = axis * 2;
        scroll.flags = (scroll.flags & ~(3u << shift)) | ((disabled & 3) << shift);
        w.scroll = offsetof(UserShared, scrolls) + index * sizeof(UserScroll);
        view_->foreign[index].scroll = w.scroll;
    }
    void reorder_window(u64 hwnd, u64 previous);
    UserWindow::Rect screen_rect(u64 hwnd);
    bool destroy_window(u64 pid, u64 hwnd);
    void release_process(u64 pid);

private:
    u32 allocate();
    u64 offset(u64 handle, u32 type) const;
    UserWindow& window_at(u64 offset);
    void set_link(UserWindow& window, u64 UserWindow::*field, u64 value);
    void unlink_window(UserWindow& window);
    void populate(UserWindow& window, const WindowInfo& info);
    void release(u16 index);
    int fd_ = -1;
    UserShared* view_ = nullptr;
    bool used_blocks_[512]{};
    std::unordered_map<u64, u64> menu_parents_; // submenu handle -> parent; never alias dwMenuData
    std::unordered_map<u64, u16> callproc_heads_; // HWND -> saved procedures, including replaced ones
    std::unordered_map<u64, std::shared_ptr<CursorBitmap>> cursors_;
    std::unordered_map<u64, std::shared_ptr<const CursorAnimation>> animations_;
    u64 next_cursor_ = 1;
    u32 next_ = 1;
    u16 free_ = 0;
};

}  // namespace server
}  // namespace nt
