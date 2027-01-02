#pragma once
#include "abi.hpp"
#include "image_loader.hpp"
#include <span>

namespace nt::driver {
// One image, one issuing thread, one local system principal per process.
struct Kernel {
    Image image;
    Driver driver{};
    struct Process { u64 pid; } system{4};
    struct Thread { Process* process; } thread{&system};
    u32 critical_depth = 0, locks = 0;
    u8 mode = 0, irql = 0;
    Device* find(std::u16string_view name);
    void check_idle() const;
    void check_unloaded() const;
};
Kernel& kernel();
u64 resolve(std::string_view name);
u64 resolve_io(std::string_view name);
UnicodeString unicode(std::u16string_view value);
void require(bool condition, const char* message);
void check_callback(u64 address);

// Owned by the caller until completion, including across STATUS_PENDING.
struct Request {
    Request(FileObject& file, Major major);
    Request(const Request&) = delete;
    Request& operator=(const Request&) = delete;
    ~Request();
    NTSTATUS dispatch();
    NTSTATUS control(u32 code, std::span<u8> input, std::span<u8> output);
    bool cancel();
    bool complete = false, fast = false;
    IoStatusBlock result{};
    alignas(16) Irp irp{};
    StackLocation stack[2]{};
    Mdl mdl{};
};
NTSTATUS open_file(Device& device, FileObject& file, std::u16string_view name,
                   FileObject* related, u32 disposition, u32 access, u16 share);
void close_file(FileObject& file);
void probe_condrv();
} // namespace nt::driver
