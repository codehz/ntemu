#pragma once
#include "nt.hpp"

namespace nt {

// Win11 x64 user32!IsMenu indexes aheList by LOWORD(handle) * HeEntrySize.
// The aligned state word publishes bType, bFlags, wUniq together (little endian).
struct UserEntry {
    u64 offset, owner, desktop;
    u32 state;
    u32 reserved;
};
static_assert(offsetof(UserEntry, state) == 0x18 && sizeof(UserEntry) == 0x20);

struct UserMenu {
    u64 handle;
    u8 header[0x20];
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
    u8 reserved88[0x10];
    u64 menu;
    u8 reserveda0[0x28];
    u32 extra;
    u8 reservedcc[0xc];
    u64 userdata;
    u8 reservede0[0xc];
    u32 band;
    u8 reservedf0[0x50];
    u64 id;
    u32 tid, pid;
};
static_assert(offsetof(UserWindow, parent) == 0x30 && offsetof(UserWindow, proc) == 0x78 &&
              offsetof(UserWindow, menu) == 0x98 && offsetof(UserWindow, extra) == 0xc8 &&
              offsetof(UserWindow, userdata) == 0xd8 && offsetof(UserWindow, tid) == 0x148);

struct UserWindowClass {
    u16 reserved, atom, fnid, flags;
    u32 style, window_extra;
    u8 reserved10[0x10];
    u64 proc, instance;
    u8 reserved30[0x70];
};

struct UserShared {
    static constexpr u32 capacity = 0x10000;
    static constexpr u32 window_type = 1;
    static constexpr u32 menu_type = 2;
    u64 flags, handle_count; // SERVERINFO.cHandleEntries is the index bound, not live count
    u8 server_data[0x8000 - 16];
    UserEntry entries[capacity];
    UserMenu menus[capacity];
    // Slot zero and the final extra slot anchor top-level and message lists.
    UserWindow windows[capacity + 1];
    UserWindowClass classes[capacity];
    // DispatchMessageW calls +0x78 without checking the owning process.
    // Foreign callers must instead see the server-procedure flag.
    UserWindow foreign[capacity];
    static constexpr u32 def_max = 0x81;
    u8 def_messages[def_max / 8 + 1];
    u8 client_messages[1];
};

namespace server {

// The server loop serializes mutations. Only the initial mapping can write.
class UserTable {
public:
    UserTable();
    ~UserTable();
    UserTable(const UserTable&) = delete;
    UserTable& operator=(const UserTable&) = delete;
    int fd() const { return fd_; }
    u32 create_menu(u64 pid, bool popup);
    bool destroy_menu(u64 pid, u64 handle);
    u32 create_window(const WindowInfo& info, u32 extra = 0);
    void update_window(const WindowInfo& info);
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
    u32 next_ = 1;
    u16 free_ = 0;
};

}  // namespace server
}  // namespace nt
