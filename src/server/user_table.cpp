#include "user_table.hpp"

#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include "log.hpp"
#include "window.hpp"

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif

namespace nt::server {
namespace {
constexpr u64 window_offset(u32 index) {
    return offsetof(UserShared, windows) + index * sizeof(UserWindow);
}

constexpr u32 server_proc = 0x40000;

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
    // IsWindowVisible walks +0x30 until a desktop fnid, even for top-level
    // windows. GWLP_HWNDPARENT substitutes +0x40 for a desktop parent.
    auto& desktop = view_->windows[0];
    desktop.self = window_offset(0);
    desktop.fnid = 0x29d;
    desktop.style = 0x10000000; // WS_VISIBLE
    auto& messages = view_->windows[UserShared::capacity];
    messages.self = window_offset(UserShared::capacity);
    messages.handle = ~2ull; // HWND_MESSAGE
    messages.parent = desktop.self;
    // DefWindowProc forwards text, WM_CLOSE and WM_NCCREATE to win32k.
    for (u32 msg : {0x0c, 0x0d, 0x0e, 0x10, 0x81})
        view_->def_messages[msg / 8] |= 1u << (msg % 8);
    // CharToOemA translates in place; ANSI and OEM are both CP936.
    auto* ansi_to_oem = static_cast<u8*>(host) + 0x664;
    for (unsigned i = 0; i < 256; ++i) ansi_to_oem[i] = static_cast<u8>(i);
}

UserTable::~UserTable() {
    munmap(view_, sizeof(UserShared));
    close(fd_);
}

u32 UserTable::allocate() {
    if (!free_ && next_ == UserShared::capacity) return 0;
    u32 index = free_ ? free_ : next_++;
    auto& entry = view_->entries[index];
    if (free_) free_ = static_cast<u16>(entry.offset);
    // IsMenu masks bit 31 and treats 0x7fff as a wildcard. Never issue either
    // a wildcard or a generation-zero handle.
    u32 generation = (entry.state >> 16) + 1;
    if (generation == 0x7fff) generation = 1;
    return (generation << 16) | index;
}

u64 UserTable::offset(u64 handle, u32 type) const {
    auto& entry = view_->entries[static_cast<u16>(handle)];
    if (handle > 0xffffffffu || entry.state != ((handle & 0xffff0000u) | type)) return 0;
    return entry.offset;
}

u32 UserTable::create_menu(u64 pid, bool popup) {
    u32 handle = allocate();
    if (!handle) return 0;
    u16 index = static_cast<u16>(handle);
    auto& entry = view_->entries[index];
    auto& menu = view_->menus[index];
    menu.handle = handle;
    menu.flags = popup ? 1 : 0; // MNF_POPUP
    entry.owner = pid;
    entry.offset = offsetof(UserShared, menus) + index * sizeof(UserMenu);
    __atomic_store_n(&entry.state, (handle & 0xffff0000u) | UserShared::menu_type, __ATOMIC_RELEASE);
    return handle;
}

UserWindow& UserTable::window_at(u64 offset) {
    return view_->windows[(offset - window_offset(0)) / sizeof(UserWindow)];
}

// The foreign WND is a second entry point into the same list. Keep its
// outgoing links in sync, but link only primary WNDs into the tree.
void UserTable::set_link(UserWindow& w, u64 UserWindow::*field, u64 value) {
    w.*field = value;
    if (w.handle && w.handle != ~2ull) view_->foreign[static_cast<u16>(w.handle)].*field = value;
}

void UserTable::unlink_window(UserWindow& w) {
    if (w.previous) set_link(window_at(w.previous), &UserWindow::next, w.next);
    else set_link(window_at(w.parent), &UserWindow::child, w.next);
    if (w.next) set_link(window_at(w.next), &UserWindow::previous, w.previous);
}

void UserTable::populate(UserWindow& w, const WindowInfo& info) {
    u16 index = static_cast<u16>(w.handle);
    u64 parent = info.parent == ~2ull ? window_offset(UserShared::capacity)
                                     : offset(info.parent, UserShared::window_type);
    if (!parent) parent = window_offset(0);
    if (parent != w.parent) {
        if (w.parent) unlink_window(w);
        auto& p = window_at(parent);
        w.parent = parent;
        w.previous = 0;
        w.next = p.child;
        if (w.next) set_link(window_at(w.next), &UserWindow::previous, w.self);
        set_link(p, &UserWindow::child, w.self);
    }
    w.owner = offset(info.owner, UserShared::window_type);
    w.style = info.style;
    w.exstyle = info.exstyle;
    w.instance = info.instance;
    w.userdata = info.userdata;
    w.proc = info.proc;
    w.state = info.proc ? 0 : server_proc;
    w.id = info.menu;
    w.menu = (info.style & 0xc0000000u) == 0x40000000u ? 0 : offset(info.menu, UserShared::menu_type);
    w.window = {info.x, info.y, static_cast<i32>(static_cast<u32>(info.x) + info.width),
                static_cast<i32>(static_cast<u32>(info.y) + info.height)};
    w.client = w.window;

    auto& foreign = view_->foreign[index];
    foreign.parent = w.parent;
    foreign.previous = w.previous;
    foreign.next = w.next;
    foreign.owner = w.owner;
    foreign.style = w.style;
    foreign.exstyle = w.exstyle;
    foreign.instance = w.instance;
    foreign.userdata = w.userdata;
    foreign.id = w.id;
    foreign.menu = w.menu;
    foreign.window = w.window;
    foreign.client = w.client;
}

u32 UserTable::create_window(const WindowInfo& info, u32 extra) {
    if (!info.pid || !info.tid || info.pid > 0xffffffffu || info.tid > 0xffffffffu) return 0;
    u32 handle = allocate();
    if (!handle) return 0;
    u16 index = static_cast<u16>(handle);
    auto& entry = view_->entries[index];
    auto& w = view_->windows[index];
    w.handle = handle;
    w.self = window_offset(index);
    w.pid = static_cast<u32>(info.pid);
    w.tid = static_cast<u32>(info.tid);
    w.band = 1;
    w.extra = extra;
    w.cls = offsetof(UserShared, classes) + index * sizeof(UserWindowClass);
    auto& foreign = view_->foreign[index];
    foreign = w;
    foreign.self = offsetof(UserShared, foreign) + index * sizeof(UserWindow);
    foreign.state = server_proc;
    auto& cls = view_->classes[index];
    cls.atom = static_cast<u16>(info.atom);
    cls.window_extra = extra;
    cls.instance = info.instance;
    cls.proc = info.proc;
    populate(w, info);
    // GetWindowThreadProcessId compares this with GetCurrentThreadId. It
    // deliberately differs from TEB.Win32ThreadInfo so SendMessage and
    // extra-byte reads use NtUserMessageCall, not client-only pointers.
    entry.owner = info.tid;
    entry.offset = w.self;
    __atomic_store_n(&entry.state, (handle & 0xffff0000u) | UserShared::window_type, __ATOMIC_RELEASE);
    return handle;
}

void UserTable::update_window(const WindowInfo& info) {
    auto at = offset(info.hwnd, UserShared::window_type);
    if (at && window_at(at).pid == info.pid) populate(window_at(at), info);
}

bool UserTable::destroy_window(u64 pid, u64 hwnd) {
    auto at = offset(hwnd, UserShared::window_type);
    if (!at || window_at(at).pid != pid) return false;
    release(static_cast<u16>(hwnd));
    return true;
}

void UserTable::release(u16 index) {
    auto& entry = view_->entries[index];
    bool window = (entry.state & 0xff) == UserShared::window_type;
    __atomic_store_n(&entry.state, entry.state & 0xffff0000u, __ATOMIC_SEQ_CST);
    entry.owner = 0;
    entry.offset = free_;
    free_ = index;
    if (window) {
        // WindowStore tears down children and owned windows first.
        unlink_window(view_->windows[index]);
        view_->windows[index] = {};
        view_->foreign[index] = {};
        view_->classes[index] = {};
    } else {
        view_->menus[index] = {};
    }
}

bool UserTable::destroy_menu(u64 pid, u64 handle) {
    u16 index = static_cast<u16>(handle);
    auto& entry = view_->entries[index];
    if (entry.owner != pid || !offset(handle, UserShared::menu_type)) return false;
    release(index);
    return true;
}

void UserTable::release_process(u64 pid) {
    for (u32 i = 1; i < next_; ++i) {
        auto& entry = view_->entries[i];
        if ((entry.state & 0xff) == UserShared::window_type) {
            if (view_->windows[i].pid == pid) release(static_cast<u16>(i));
        } else if ((entry.state & 0xff) == UserShared::menu_type && entry.owner == pid) {
            release(static_cast<u16>(i));
        }
    }
}

}  // namespace nt::server
