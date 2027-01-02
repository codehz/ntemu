#pragma once
#include "abi.hpp"
#include "image_loader.hpp"
#include <memory>
#include <span>

namespace nt::driver {
// Single dispatch thread. Requests retain the issuing NT process and TID.
struct Kernel {
    Image image;
    Driver driver{};
    struct Process { u64 pid; } system{4};
    struct Thread { Process* process; u64 tid; } thread{&system, 4};
    u32 critical_depth = 0, locks = 0;
    u8 mode = 0, irql = 0;
    int manager = -1;
    Device* find(std::u16string_view name);
    Device* device(u64 id) const;
    bool publish_devices(int socket) const;
    void check_idle() const;
    void check_unloaded() const;
};
Kernel& kernel();
u64 resolve(std::string_view name);
u64 resolve_io(std::string_view name);
u64 resolve_objects(std::string_view name);
u64 resolve_memory(std::string_view name);
void check_objects();
void check_io();
void check_memory();
void init_mdl(Mdl& mdl, void* data, u32 size, bool writable);
u64 add_file(FileObject& file, u32 access);
u64 add_event(void* event, u32 access);
void remove_handle(u64 handle);
void set_console_handle(u64 handle);
void forget_process(Kernel::Process& process);
UnicodeString unicode(std::u16string_view value);
void require(bool condition, const char* message);
void check_callback(u64 address);

constexpr u32 synchronous_nonalert = 0x20; // FILE_SYNCHRONOUS_IO_NONALERT

// Owned by the caller until completion, including across STATUS_PENDING.
struct Request {
    Request(FileObject& file, Major major);
    Request(const Request&) = delete;
    Request& operator=(const Request&) = delete;
    ~Request();
    NTSTATUS dispatch();
    NTSTATUS control(u32 code, std::span<u8> input, std::span<u8> output);
    NTSTATUS stream(std::span<u8> data);
    NTSTATUS create(Device& d, std::u16string_view name, FileObject* related, u32 disposition,
                    u32 access, u16 share, std::span<u8> ea, u32 options = synchronous_nonalert);
    NTSTATUS buffered(std::span<const u8> input, std::span<u8> output);
    bool cancel();
    bool complete = false, fast = false;
    IoStatusBlock result{};
    alignas(16) Irp irp{};
    StackLocation stack[2]{};
    Mdl mdl{};
    Kernel::Thread issuer{};
    AccessState state{};
    SecurityContext security{};
    std::unique_ptr<u8[]> system;
    std::span<u8> copy_back;
};
NTSTATUS open_file(Device& device, FileObject& file, std::u16string_view name,
                   FileObject* related, u32 disposition, u32 access, u16 share);
void close_file(FileObject& file);
void serve_files(int socket);
void probe_condrv();
} // namespace nt::driver
