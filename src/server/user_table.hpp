#pragma once
#include <unordered_map>
#include "nt.hpp"
#include "system_colors.hpp"
#include "window.hpp"
#include "theme_image.hpp"
#include "gdi/gdi_font.hpp"

namespace nt {

// Win11 x64 user32!IsMenu indexes aheList by LOWORD(handle) * HeEntrySize.
// The aligned state word publishes bType, bFlags, wUniq together (little endian).
struct UserEntry {
    u64 offset, owner, desktop;
    u32 state;
    u32 reserved;
};
static_assert(offsetof(UserEntry, state) == 0x18 && sizeof(UserEntry) == 0x20);

// x64 USER32 reads items directly, rebasing desktop offsets via MENU.self.
struct UserMenuItem {
    u32 type, state, id, pad;
    u64 submenu, checked, unchecked, text;
    u32 length, unknown34;
    u64 data;
    i32 x, y, width, height; // NtUserGetMenuItemRect uses extents, not right/bottom.
    u32 unknown50, text_height;
    u32 caption_width, shortcut_width;
    u64 bitmap, unknown68;
};
static_assert(sizeof(UserMenuItem) == 0x70 && offsetof(UserMenuItem, x) == 0x40 &&
              offsetof(UserMenuItem, bitmap) == 0x60);

struct MenuBlock {
    UserMenuItem items[128];
    char16_t labels[128][256];
};

struct UserMenu {
    u64 handle;
    u64 self, data, background, items;
    u32 flags, count, context_help_id, max_height;
    u8 unknown38[0xc8];
};
static_assert(sizeof(UserMenu) == 0x100 && offsetof(UserMenu, count) == 0x2c &&
              offsetof(UserMenu, context_help_id) == 0x30);

struct WindowInfo;

// Win11 x64 tagWND subset. USER32 converts desktop pointers by adding
// (mapped WND - WND.self), so all desktop links use section offsets.
struct UserWindow {
    u64 handle, self;
    u32 state, state2, exstyle, style;
    u64 instance;
    u16 reserved28, fnid;
    u32 reserved2c;
    u64 parent, child, owner, next, previous;
    struct Rect { i32 left, top, right, bottom; } window, client;
    u64 proc, cls;
    u64 update_region, scroll;
    u64 menu;
    u64 reserveda0, shape;
    u64 reservedb0;
    u32 title_bytes, title_capacity;
    u64 title;
    u32 extra;
    u8 reservedcc[0xc];
    u64 userdata;
    u64 activation_context; // Dialog data lives in client_extra + 8, not the callback activation context.
    u32 extended_flags; // bit 0x400 participates in DPI context selection
    u32 band;
    u64 unknownf0;
    u32 extra_offset; // GetWindowLongPtr subtracts this before indexing client_extra.
    u32 unknownfc;
    u64 monitor; // NtUserEnableChildWindowDpiMessage validates this HMONITOR.
    u64 small_icon, large_icon;
    u32 context_help_id;
    u16 dpi, effective_dpi;
    u32 dpi_context;
    u32 reserved124;
    u64 client_extra;
    u8 reserved130[0x10];
    u64 id;
    u32 tid, pid;
};
static_assert(offsetof(UserWindow, parent) == 0x30 && offsetof(UserWindow, proc) == 0x78 &&
              offsetof(UserWindow, extra_offset) == 0xf8 && offsetof(UserWindow, small_icon) == 0x108 &&
              offsetof(UserWindow, context_help_id) == 0x118 && sizeof(UserWindow) == 0x150 &&
              offsetof(UserWindow, shape) == 0xa8 &&
              offsetof(UserWindow, activation_context) == 0xe0 && offsetof(UserWindow, client_extra) == 0x128 &&
              offsetof(UserWindow, menu) == 0x98 && offsetof(UserWindow, extra) == 0xc8 &&
              offsetof(UserWindow, userdata) == 0xd8 && offsetof(UserWindow, tid) == 0x148);

// The classic USER32 drawing path reads the final 0x30 bytes of tagWND.cbwndExtra
// as private client data. Class and application offsets exclude this suffix.
struct WindowExtraInternal {
    u64 reserved[4], scroll, reserved28;
};
static_assert(sizeof(WindowExtraInternal) == 0x30 && offsetof(WindowExtraInternal, scroll) == 0x20);
constexpr u32 window_extra_size(u32 bytes) { return ((bytes + 7) & ~7u) + sizeof(WindowExtraInternal); }

// Win11 USER32 reads window scrollbar ranges and positions directly, via
// the desktop-relative pointer at tagWND+0x90 (GetScrollPos +0x9883f).
struct UserScroll {
    u32 flags;
    struct Axis { i32 min, max; u32 page; i32 pos; } axes[2];
};
static_assert(offsetof(UserWindow, scroll) == 0x90 && offsetof(UserScroll, axes[1].pos) == 0x20);

struct UserWindowClass {
    u16 reserved, atom, fnid, flags;
    u32 style, class_extra;
    u64 menu_name_a, menu_name_w;
    u64 proc, menu_name, unknown30, small_icon, module, background;
    u32 window_extra, window_extra_extension;
    u8 class_data[0x48]; // ntemu slot capacity, not a Windows limit
};
static_assert(sizeof(UserWindowClass) == 0xa0 && offsetof(UserWindowClass, module) == 0x40 &&
              offsetof(UserWindowClass, class_data) == 0x58);

struct UserMonitor {
    u64 handle, self, next;
    u32 flags;
    UserWindow::Rect bounds, work;
    u16 dpi, system_dpi;
};
static_assert(offsetof(UserMonitor, dpi) == 0x3c && offsetof(UserWindow, dpi) == 0x11c);

// NtUserEnsureDpiServerInfoForDpi checks initialized only for rows > 1.
struct DpiServerInfo {
    u32 initialized;
    i32 border_width;
    u64 message_font;
    i32 message_width, message_height;
    u64 system_font;
    i32 base_x, base_y;
    TextMetric text;
    u32 padding;
};
static_assert(sizeof(DpiServerInfo) == 0x68 && offsetof(DpiServerInfo, text) == 0x28);

struct UserShared {
    static constexpr u32 capacity = 0x10000;
    static constexpr u32 window_type = 1;
    static constexpr u32 menu_type = 2;
    static constexpr u32 cursor_type = 3; // HICON and HCURSOR
    static constexpr u32 monitor_type = 12;
    static constexpr u32 event_hook_type = 15;
    static constexpr u32 monitor_limit = 64;
    static constexpr u32 first_monitor = capacity - monitor_limit;
    u64 flags, handle_count; // SERVERINFO.cHandleEntries is the index bound, not live count
    u8 server_data[0x364 - 16];
    u16 class_atoms[30];
    u32 unknown3a0;
    struct Button { char16_t text[16]; u32 id, resource; } buttons[11];
    u8 unknown55c[0x664 - 0x55c];
    u8 ansi_to_oem[256];
    u32 win_event_mask;
    i32 metrics[97];
    i32 scaled_metrics[dpi_rows][30];
    u8 unknown115c[0x11d8 - 0x115c];
    u32 colors[31], padding1254;
    u64 color_brushes[31], gray_brush, unknown1358, unknown1360;
    u32 last_input_tick, unknown136c, double_click_time;
    u32 control_timer_delay, control_timer_interval, wheel_lines, wheel_chars;
    u32 edit_left, edit_right;
    LogFont message_logfont;
    DpiServerInfo dpi_info[dpi_rows];
    u64 default_small_icon, default_large_icon;
    u32 key_state_serial, async_key_state_serial;
    u32 capture;
    u16 display_depth, primary_dpi;
    u16 unknown1b58;
    u8 display_planes, display_bits_pixel;
    u32 ui_preferences;
    u32 caret_width;
    u16 language_id;
    u16 dpi_serial;
    u8 unknown1b68[0x1de0 - 0x1b68];
    u64 foreground; // win32u!ABI_Get_ForegroundWindow
    u8 section_gap[0x8000 - 0x1de8]; // ntemu placement, not a native SERVERINFO size
    UserEntry entries[capacity];
    UserMenu menus[capacity];
    // Slot zero and the final extra slot anchor top-level and message lists.
    UserWindow windows[capacity + 1];
    UserScroll scrolls[capacity];
    UserWindowClass classes[capacity];
    // DispatchMessageW calls +0x78 without checking the owning process.
    // Foreign callers must instead see the server-procedure flag.
    UserWindow foreign[capacity];
    static constexpr u32 def_max = 0x20e;
    u8 def_messages[def_max / 8 + 1];
    u8 client_messages[1];
    struct {
        u32 count, reserved;
        u64 primary, first;
        UserWindow::Rect bounds;
    } display;
    UserMonitor monitors[monitor_limit];
    struct SystemIcon {
        u64 handle;
        u32 type, id;
    } icons[32];
    u8 control_messages[128];
    // Sparse section pages, touched only for caption-bearing controls.
    char16_t captions[capacity][256];
    MenuBlock menu_blocks[512];
    // Private image pixels live in the client; only publish handle identity here.
    u64 private_cursors[capacity];
    ColorMode color_mode;
    bool system_dark;
    u32 color_generation;
    // Match publish_images: square BUTTON and MENU marks, scrollbar arrows,
    // caption glyphs, submenu arrows, scrollbar thumbs, then single-image grids.
    static constexpr unsigned plateaus = 7, button_end = 4 * plateaus;
    static constexpr unsigned square_end = button_end + 2 * plateaus;
    static constexpr unsigned arrow_start = square_end, caption_start = arrow_start + 2 * plateaus;
    static constexpr unsigned menu_start = caption_start + 5 * plateaus, thumb_start = menu_start + 2 * plateaus;
    static constexpr bool arrow_slot(unsigned slot) { return slot >= arrow_start && slot < caption_start; }
    static constexpr unsigned grid_start = thumb_start + 4 * plateaus;
    static constexpr unsigned image_count = grid_start + 3;
    u32 theme_images[image_count];
    u32 theme_widths[image_count]; // select the plateau before importing a DIB
    u32 theme_accent;
    ThemeSizeRule arrow_rules[caption_start - arrow_start];
    FrameMode frame_mode;
    u32 glyph_banks;
    CaptionGlyphs caption_glyphs[8];
};
static_assert(offsetof(UserShared, class_atoms) == 0x364 && offsetof(UserShared, buttons) == 0x3a4);
static_assert(offsetof(UserShared, ansi_to_oem) == 0x664 && offsetof(UserShared, metrics) == 0x768);
static_assert(offsetof(UserShared, win_event_mask) == 0x764);
static_assert(offsetof(UserShared, colors) == 0x11d8 && offsetof(UserShared, color_brushes) == 0x1258);
static_assert(offsetof(UserShared, gray_brush) == 0x1350 && offsetof(UserShared, last_input_tick) == 0x1368);
static_assert(offsetof(UserShared, message_logfont) == 0x138c && offsetof(UserShared, default_small_icon) == 0x1b38);
static_assert(offsetof(UserShared, key_state_serial) == 0x1b48 && offsetof(UserShared, display_planes) == 0x1b5a);
static_assert(offsetof(UserShared, dpi_serial) == 0x1b66 && offsetof(UserShared, entries) == 0x8000);
static_assert(offsetof(UserShared, foreground) == 0x1de0);
static_assert(offsetof(UserShared, scaled_metrics) == 0x8ec);
static_assert(offsetof(UserShared, edit_left) == 0x1384);
static_assert(offsetof(UserShared, dpi_info) == 0x13e8);
static_assert(offsetof(UserShared, caret_width) == 0x1b60);
static_assert(offsetof(UserShared, capture) == 0x1b50);
static_assert(offsetof(UserShared, display_depth) == 0x1b54);
static_assert(offsetof(UserShared, primary_dpi) == 0x1b56);

namespace server {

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
    u32 create_event_hook(u64 tid);
    void release_event_hook(u32 handle) { release(u16(handle)); }
    void set_event_mask(u32 mask) { __atomic_store_n(&view_->win_event_mask, mask, __ATOMIC_RELEASE); }
    u32 create_cursor(u64 pid);
    bool destroy_cursor(u64 pid, u64 handle);
    bool destroy_menu(u64 pid, u64 handle);
    u32 create_window(const WindowInfo& info, u32 extra, u64 client_extra);
    void set_dialog(u64 hwnd, u64 pointer) {
        auto& w = view_->windows[u16(hwnd)];
        if (pointer) w.state |= 0x10000;
        else w.state &= ~0x10000u;
    }
    void update_window(const WindowInfo& info);
    void set_scroll(u64 hwnd, int axis, UserScroll::Axis state) {
        auto index = u16(hwnd);
        auto& w = view_->windows[index];
        auto& scroll = view_->scrolls[index];
        if (!w.scroll) scroll = {0, {{0, 100, 0, 0}, {0, 100, 0, 0}}};
        scroll.axes[axis] = state;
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
    u32 next_ = 1;
    u16 free_ = 0;
};

}  // namespace server
}  // namespace nt
