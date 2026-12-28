#include "user_table.hpp"

#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include "log.hpp"

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif

namespace nt::server {
namespace {
[[noreturn]] void mapping_failed() {
    logf("fatal: cannot initialize USER shared memory");
    _exit(70);
}
}  // namespace

UserTable::UserTable() {
    int writable = memfd_create("user-shared", MFD_CLOEXEC | MFD_NOEXEC_SEAL | MFD_ALLOW_SEALING);
    if (writable < 0 || ftruncate(writable, sizeof(UserShared))) mapping_failed();
    void* host = mmap(nullptr, sizeof(UserShared), PROT_READ | PROT_WRITE, MAP_SHARED, writable, 0);
    if (host == MAP_FAILED) mapping_failed();
    if (fcntl(writable, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_FUTURE_WRITE | F_SEAL_SEAL))
        mapping_failed();
    auto path = "/proc/self/fd/" + std::to_string(writable);
    fd_ = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd_ < 0) mapping_failed();
    close(writable);
    view_ = static_cast<UserShared*>(host);
    view_->handle_count = UserShared::capacity;
    // CharToOemA translates in place; ANSI and OEM are both CP936.
    auto* ansi_to_oem = static_cast<u8*>(host) + 0x664;
    for (unsigned i = 0; i < 256; ++i) ansi_to_oem[i] = static_cast<u8>(i);
}

UserTable::~UserTable() {
    munmap(view_, sizeof(UserShared));
    close(fd_);
}

u32 UserTable::create_menu(u64 pid, bool popup) {
    if (!free_ && next_ == UserShared::capacity) return 0;
    u32 index = free_ ? free_ : next_++;
    auto& entry = view_->entries[index];
    if (free_) free_ = static_cast<u16>(entry.offset);
    // IsMenu masks bit 31 and treats 0x7fff as a wildcard. Never issue either
    // a wildcard or a generation-zero handle.
    u32 generation = (entry.state >> 16) + 1;
    if (generation == 0x7fff) generation = 1;
    u32 handle = (generation << 16) | index;
    auto& menu = view_->menus[index];
    menu.handle = handle;
    menu.flags = popup ? 1 : 0; // MNF_POPUP
    entry.owner = pid;
    entry.offset = offsetof(UserShared, menus) + index * sizeof(UserMenu);
    __atomic_store_n(&entry.state, (generation << 16) | UserShared::menu_type, __ATOMIC_RELEASE);
    return handle;
}

void UserTable::release(u16 index) {
    auto& entry = view_->entries[index];
    __atomic_store_n(&entry.state, entry.state & 0xffff0000u, __ATOMIC_SEQ_CST);
    entry.owner = 0;
    entry.offset = free_;
    free_ = index;
    view_->menus[index] = {};
}

bool UserTable::destroy_menu(u64 pid, u64 handle) {
    u16 index = static_cast<u16>(handle);
    auto& entry = view_->entries[index];
    if (handle > 0xffffffffu || entry.owner != pid ||
        entry.state != ((handle & 0xffff0000u) | UserShared::menu_type)) return false;
    release(index);
    return true;
}

void UserTable::release_process(u64 pid) {
    for (u32 i = 1; i < next_; ++i) {
        if (view_->entries[i].owner == pid && (view_->entries[i].state & 0xff)) release(i);
    }
}

}  // namespace nt::server
