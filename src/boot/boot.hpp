// Process creation: everything the Windows kernel prepares before the first instruction of
// ntdll!LdrInitializeThunk runs.
#pragma once
#include <memory>
#include <string>

#include "command_line.hpp"
#include "image.hpp"
#include "nt.hpp"
#include "nt_clock.hpp"
#include "process_start.hpp"

namespace nt {

struct BootConfig {
    std::u16string cwd = u"C:\\";
    u32 acp = 936, oemcp = 936;
    u32 lcid = 0x804;
    u32 build = 26300;
    u32 cpus = 1;
    bool local_system = false;
    u32 account = 0; // Builtin service account RID (18/19/20); 0 = logon-backed.
};
extern BootConfig g_config;

struct BootSpec {
    std::u16string image;    // DOS path (C:\...) or NT path
    std::u16string cmdline;
    std::u16string cwd;
    std::u16string window_title;
    std::string console_key;  // attach to an existing console host
    NewConsole new_console = NewConsole::None;
    u32 console_flags = 0;
    u32 console_group = 0;
    u64 std_handle[3] = {};    // 0: host fd, 1/2: console in/out, ~0: absent, else inherited handle
    bool console_decided = false;  // Otherwise select the top-level CUI console from host stdio.
    bool application = false; // FD 3 carries explicit launch overrides, not an inherited block.
    bool managed_service = false; // SCM constructs the initial environment; descendants inherit normally.
    int image_fd = -1;  // optional embedded PE; boot takes ownership
};

struct NtdllEntry {
    u64 base = 0;
    u64 LdrInitializeThunk = 0, RtlUserThreadStart = 0, KiUserExceptionDispatcher = 0,
        KiUserApcDispatcher = 0, KiUserCallbackDispatcher = 0, LdrSystemDllInitBlock = 0;
};
extern NtdllEntry g_ntdll;

[[noreturn]] void boot(const BootSpec& spec);
[[noreturn]] void boot_child(u64 pid, u64 auth, bool application);

std::shared_ptr<SectionImage> open_image_section(const std::u16string& nt_path, NTSTATUS& status);
SectionImage& exe_image();

NTSTATUS setup_thread_memory(Thread* th, u64 reserve, u64 commit);
// On success the caller owns one server reference and must spawn the thread.
NTSTATUS create_guest_thread(u64 start, u64 param, u32 flags, u64 reserve, u64 commit, std::shared_ptr<Thread>& th);
void spawn_guest_thread(std::shared_ptr<Process> proc, std::shared_ptr<Thread> th);
}  // namespace nt
