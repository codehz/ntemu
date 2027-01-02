#pragma once
#include "nt.hpp"
#include <span>
#include <utility>
#include <vector>
#include <unistd.h>

namespace nt::driver_io {
inline constexpr u32 LoadPrivilege = 1u << 10; // SeLoadDriverPrivilege
inline constexpr std::u16string_view Services = u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\";
// Private SOCK_SEQPACKET channel. Only opaque identities and captured bytes
// cross the process boundary. The device adapter resolves files and embedded
// handles; no guest pointers are meaningful in the driver process.
constexpr u32 InlineLimit = 48 * 1024, MaxTransfer = 16u << 20;

// Managed hosts perform synchronous namespace operations on fd 4, separate
// from the IRP queue on fd 3. Request: operation, local ID, path, target;
// reply: NTSTATUS. Only device operations carry a nonzero local ID.
enum class NameOp : u32 { CreateDevice, DeleteDevice, CreateLink, DeleteLink };
size_t dos_prefix(std::u16string_view path);
std::u16string normalize_name(std::u16string path);
std::u16string name_key(std::u16string path);
bool valid_name(std::u16string_view path);

// Attach is manager-only: pass a private work channel for one adapter
// session. Its first packet supplies the peer channel with the same header.
enum class Op : u32 { Stop, Cancel, Create, Close, Read, Write, Control, Attach };
struct Work {
    u64 id, process, file, tid;
    Op op;
    u32 code, input_size, output_size;
    u64 device = 0; // Host-local, never a DEVICE_OBJECT address.
};
// Plain Create input: header, UTF-16 relative name, then EA bytes. Work.file
// is the optional related file, Work.code carries create options. On success
// Work.id names the new file; Result.information is the driver's create result.
struct Open {
    u32 access, disposition;
    u16 share, name_bytes;
};
static_assert(sizeof(Open) == 12);

// Before accepting work the host sends id-zero successes with device ID in
// information and its NT name in output. An empty success ends the catalog.
struct Result {
    u64 id;
    NTSTATUS status;
    u32 output_size;
    u64 information;
};
static_assert(sizeof(Work) == 56 && sizeof(Result) == 24);

struct Fd {
    int value = -1;
    Fd() = default;
    Fd(Fd&& other) noexcept : value(std::exchange(other.value, -1)) {}
    Fd& operator=(Fd&& other) noexcept { std::swap(value, other.value); return *this; }
    ~Fd() { if (value >= 0) ::close(value); }
};
// Append small captures inline; large buffers go straight to a sealed file.
bool capture(std::vector<u8>& packet, Fd& data, std::span<const u8> input, std::span<const u8> output);

// The payload is either inline or a size- and write-sealed memfd. Work
// carries input followed by the original output, Result only the output.
struct Payload {
    std::vector<u8> bytes;
    Fd fd;
    bool valid(size_t size) const;
};
struct Completion { Result result{}; Payload output; };
enum class Progress { Done, Retry, Failed };
Progress send_work(int socket, const Work& work, std::span<const u8> input,
                   std::span<const u8> output, int fd);
bool receive_work(int socket, Work& work, Payload& payload);
bool send_result(int socket, Result result, std::span<const u8> output = {}, int fd = -1);
Progress receive_result(int socket, Completion& completion);

// Owns the storage referenced by IRPs, including through asynchronous cancel.
class Buffers {
public:
    Buffers() = default;
    Buffers(const Buffers&) = delete;
    ~Buffers();
    bool bind(const Work& work, Payload&& payload);
    std::span<u8> input, output;
    bool finish(int socket, u64 id, NTSTATUS status, u64 information);
private:
    std::vector<u8> bytes_;
    std::span<u8> mapping_;
    Fd result_;
};
} // namespace nt::driver_io
