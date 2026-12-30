// Process creation: everything the Windows kernel prepares before the first instruction of
// ntdll!LdrInitializeThunk runs.
#pragma once
#include <memory>
#include <string>
#include <vector>

#include "image.hpp"
#include "nt.hpp"

namespace nt {

struct BootConfig {
    std::u16string cwd = u"C:\\";
    u32 acp = 936, oemcp = 936;
    u32 lcid = 0x804;
    u32 build = 26300;
    u32 cpus = 1;
    bool local_system = false;
};
extern BootConfig g_config;
inline constexpr u8 kLocalSystemSid[] = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};

// Internal --child ABI: inherited memfd containing a double-NUL terminated UTF-16 block.
constexpr int kChildEnvironmentFd = 3;
constexpr size_t kMaxEnvironmentBytes = 32 * 1024 * 1024;

struct BootSpec {
    std::u16string image;    // DOS path (C:\...) or NT path
    std::u16string cmdline;
    std::u16string cwd;
    std::string console_sock;  // attach to an existing console host
    u32 console_flags = 0;
    u32 console_group = 0;
    u64 std_handle[3] = {};    // 0: host fd, 1/2: console in/out, ~0: absent, else inherited handle
    bool console_decided = false;  // child process: console_sock empty means detached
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
[[noreturn]] void boot_child(u64 pid, u64 auth);
std::u16string command_line(const std::vector<std::u16string>& argv);

std::shared_ptr<SectionImage> open_image_section(const std::u16string& nt_path, NTSTATUS& status);
SectionImage& exe_image();
u64 system_time_100ns();
u64 interrupt_time_100ns();
u64 perf_counter_100ns();

NTSTATUS setup_thread_memory(Thread* th, u64 reserve, u64 commit);
// On success the caller owns one server reference and must spawn the thread.
NTSTATUS create_guest_thread(u64 start, u64 param, u32 flags, u64 reserve, u64 commit, std::shared_ptr<Thread>& th);
void spawn_guest_thread(std::shared_ptr<Process> proc, std::shared_ptr<Thread> th);
}  // namespace nt
