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

struct UserShared {
    static constexpr u32 capacity = 0x10000;
    static constexpr u32 menu_type = 2;
    u64 flags, handle_count; // SERVERINFO.cHandleEntries is the index bound, not live count
    u8 server_data[0x8000 - 16];
    UserEntry entries[capacity];
    UserMenu menus[capacity];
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
    void release_process(u64 pid);

private:
    void release(u16 index);
    int fd_ = -1;
    UserShared* view_ = nullptr;
    u32 next_ = 1;
    u16 free_ = 0;
};

}  // namespace server
}  // namespace nt
