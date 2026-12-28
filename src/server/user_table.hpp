#pragma once
#include "nt.hpp"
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
    u64 submenu, checked, unchecked, text, length, data;
    u64 layout[4], bitmap, reserved;
};
static_assert(sizeof(UserMenuItem) == 0x70);

struct MenuBlock {
    UserMenuItem items[128];
    char16_t labels[128][256];
};

struct UserMenu {
    u64 handle;
    u64 self, parent, help, items;
    u32 flags, count;
    u8 body[0xd0];
};
static_assert(offsetof(UserMenu, count) == 0x2c);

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
    u32 reservede8;
    u32 band;
    u8 reservedf0[0x2c];
    u16 dpi, effective_dpi;
    u32 dpi_context;
    u32 reserved124;
    u64 client_extra;
    u8 reserved130[0x10];
    u64 id;
    u32 tid, pid;
};
static_assert(offsetof(UserWindow, parent) == 0x30 && offsetof(UserWindow, proc) == 0x78 &&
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
    u32 style, window_extra;
    u8 reserved10[0x10];
    u64 proc, instance;
    u8 reserved30[0x70];
};

struct UserMonitor {
    u64 handle, self, next;
    u32 flags;
    UserWindow::Rect bounds, work;
    u16 dpi, system_dpi;
};
static_assert(offsetof(UserMonitor, dpi) == 0x3c && offsetof(UserWindow, dpi) == 0x11c);

// Win11 x64 USER32 secondary DPI cache. +0x00 is zero even on the
// populated primary row; don't treat it as a validity flag.
struct DpiServerInfo {
    u32 reserved, populated;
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
    static constexpr u32 monitor_limit = 64;
    static constexpr u32 first_monitor = capacity - monitor_limit;
    u64 flags, handle_count; // SERVERINFO.cHandleEntries is the index bound, not live count
    u8 server_data[0x768 - 16];
    i32 metrics[97];
    i32 scaled_metrics[dpi_rows][30];
    u8 reserved115c[0x1384 - 0x115c];
    u32 edit_left, edit_right;
    u8 reserved138c[0x13e8 - 0x138c];
    DpiServerInfo dpi_info[dpi_rows];
    u8 reserved1b38[0x1b50 - 0x1b38];
    u32 capture;
    u16 display_depth, primary_dpi;
    u8 reserved1b58[8];
    u32 caret_width;
    u16 reserved1b64;
    u16 dpi_serial;
    u8 reserved1b68[0x8000 - 0x1b68];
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
    struct {
        u64 identity, root, menu, foreground;
    } desktop_info;
    u8 control_messages[128];
    // Sparse section pages, touched only for caption-bearing controls.
    char16_t captions[capacity][256];
    MenuBlock menu_blocks[512];
    // Private image pixels live in the client; only publish handle identity here.
    u64 private_cursors[capacity];
};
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
    void set_monitor(u32 index, i32 x, i32 y, i32 width, i32 height, u32 dpi);
    void set_dpi(u64 hwnd, u32 dpi);
    // USER32!GetCapture skips NtUserGetThreadState when this field is zero.
    void set_capture(u64 hwnd) { view_->capture = static_cast<u32>(hwnd); }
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
    u32 next_ = 1;
    u16 free_ = 0;
};

}  // namespace server
}  // namespace nt
