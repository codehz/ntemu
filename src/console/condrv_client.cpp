// Capture guest ConDrv requests before handing them to the console server.
#include "condrv_transport.hpp"

#include <sys/uio.h>
#include <unistd.h>

#include <cstring>
#include <memory>

#include "console.hpp"
#include "vm.hpp"

namespace nt::condrv {
namespace {

// The VM probe checks guest permissions. A concurrent unmap between the probe
// and the copy must also fail the request rather than fault the host.
bool capture(void* dst, u64 addr, size_t size) {
    if (!AddressSpace::get().readable(addr, size)) return false;
    iovec local{dst, size}, remote{gp<void>(addr), size};
    return process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(size);
}

bool scatter(std::span<const Buffer> buffers, std::span<u8> bytes) {
    for (const auto& b : buffers) {
        if (!b.size) continue;
        if (!AddressSpace::get().writable(b.data, b.size)) return false;
        iovec local{bytes.data(), b.size}, remote{gp<void>(b.data), b.size};
        if (process_vm_writev(getpid(), &local, 1, &remote, 1, 0) != static_cast<ssize_t>(b.size))
            return false;
        bytes = bytes.subspan(b.size);
    }
    return true;
}

// Console objects can be shared by slots with different grants. The server
// receives the endpoint, not the slot, so enforce the geometry grant here.
NTSTATUS check_grant(const File& target, u32 access, u32 api) {
    if (api != 0x02000007 && api != 0x02000009 && api != 0x0200000a &&
        api != 0x0200000b && api != 0x0200000e) return st::SUCCESS;
    auto kind = static_cast<ConKind>(target.con);
    if (kind != ConKind::Output && kind != ConKind::CurrentOut) return st::INVALID_HANDLE;
    duplicate_access(ObjType::File, 0x1f01ff, access);
    return access & (api == 0x02000007 ? 1u : 2u) ? st::SUCCESS : st::ACCESS_DENIED;
}

} // namespace

NTSTATUS user_io(File& file, u64 in, u32 in_len, u64& info) try {
    info = 0;
    UserIo io;
    if (in_len < sizeof(io)) return st::INVALID_PARAMETER;
    if (!AddressSpace::get().readable(in, in_len) || !capture(&io, in, sizeof(io)))
        return st::ACCESS_VIOLATION;
    const u64 count = u64{io.inputs} + io.outputs;
    if (!io.inputs || count > (in_len - sizeof(io)) / sizeof(Buffer) || count > max_transfer / sizeof(Buffer))
        return st::INVALID_PARAMETER;

    const File* target = &file;
    HandleEntry entry;
    if (io.handle) {
        if (!handles().entry(io.handle, entry) || entry.obj->type != ObjType::File) return st::INVALID_HANDLE;
        target = static_cast<const File*>(entry.obj.get());
        if (target->dev != File::Dev::Console || target->con_sock != file.con_sock) return st::INVALID_HANDLE;
    }

    // KernelBase x64 uses a DWORD byte count, four padding bytes, then a
    // pointer. Capture once: an output may itself overlap the descriptor list.
    auto buffers = std::make_unique_for_overwrite<Buffer[]>(count);
    if (!capture(buffers.get(), in + sizeof(io), count * sizeof(Buffer))) return st::ACCESS_VIOLATION;
    if (buffers[0].size < 2 * sizeof(u32)) return st::INVALID_PARAMETER;
    u32 input_size = 0, output_size = 0;
    for (size_t i = 0; i < count; ++i) {
        auto& total = i < io.inputs ? input_size : output_size;
        if (buffers[i].size > max_transfer - total) return st::INVALID_PARAMETER;
        total += buffers[i].size;
    }

    // Keep every byte of buffer zero, including the API header. READ_INPUT
    // offsets are relative to that header, not the variable data after it.
    auto bytes = std::make_unique_for_overwrite<u8[]>(input_size + output_size);
    u8* next = bytes.get();
    for (size_t i = 0; i < count; ++i) {
        const auto& b = buffers[i];
        if (!b.size) continue;
        if (i >= io.inputs && !AddressSpace::get().writable(b.data, b.size)) return st::ACCESS_VIOLATION;
        if (!capture(next, b.data, b.size)) return st::ACCESS_VIOLATION;
        next += b.size;
    }
    u32 header[2];
    std::memcpy(header, bytes.get(), sizeof(header));
    if (header[1] > buffers[0].size - sizeof(header)) return st::INVALID_PARAMETER;
    NTSTATUS status = check_grant(*target, io.handle ? entry.access : file.access, header[0]);
    if (!ok(status)) return status;

    // WRITE_OUTPUT may update disjoint byte ranges. Information is the
    // server's completion value, not the number of bytes to scatter.
    std::span<u8> output(bytes.get() + input_size, output_size);
    u64 completed = 0;
    status = submit(*target, Function::User, {bytes.get(), input_size}, output, completed);
    if (!ok(status)) return status;
    if (!scatter({buffers.get() + io.inputs, io.outputs}, output)) return st::ACCESS_VIOLATION;
    info = completed;
    return status;
} catch (const std::bad_alloc&) {
    return st::INSUFFICIENT_RESOURCES;
}

static NTSTATUS capture_raw(bool write, u64 buf, u32 len, std::unique_ptr<u8[]>& bytes) {
    if (len > max_transfer) return st::INVALID_PARAMETER;
    if (!write && len && !AddressSpace::get().writable(buf, len)) return st::ACCESS_VIOLATION;
    bytes = std::make_unique_for_overwrite<u8[]>(len);
    if (len && !capture(bytes.get(), buf, len)) return st::ACCESS_VIOLATION;
    return st::SUCCESS;
}

static NTSTATUS finish_raw(bool write, u64 buf, std::span<u8> data, NTSTATUS status, u64 completed) {
    if (!ok(status)) return status;
    if (completed > data.size()) return st::INVALID_PARAMETER;
    if (!write && completed) {
        const Buffer result{static_cast<u32>(completed), 0, buf};
        if (!scatter({&result, 1}, data)) return st::ACCESS_VIOLATION;
    }
    return status;
}

RawRequest::~RawRequest() {
    if (notify >= 0) ::close(notify);
}

NTSTATUS RawRequest::start(const File& file, bool write, u64 buf, u32 len) try {
    auto status = capture_raw(write, buf, len, bytes);
    if (!ok(status)) return status;
    std::span<u8> data(bytes.get(), len);
    status = write ? enqueue(file, Function::Write, data, {}, id, notify)
                   : enqueue(file, Function::Read, {}, data, id, notify);
    if (!ok(status)) return status;
    if (write) bytes.reset(); // enqueue copied the entire payload
    return notify >= 0 && id ? st::SUCCESS : st::PIPE_DISCONNECTED;
} catch (const std::bad_alloc&) {
    return st::INSUFFICIENT_RESOURCES;
}

NTSTATUS RawRequest::finish(const File& file, bool write, u64 buf, u32 len, u32& transferred) try {
    u64 completed = 0;
    std::span<u8> output(bytes.get(), write ? 0 : len);
    auto status = take(file, id, output, completed);
    if (status == st::PENDING) return st::UNSUCCESSFUL;
    if (!ok(status)) return status;
    id = 0;
    if (write && completed > len) return st::INVALID_PARAMETER;
    if (!write) status = finish_raw(false, buf, output, status, completed);
    if (ok(status)) transferred = static_cast<u32>(completed);
    return status;
} catch (const std::bad_alloc&) {
    return st::INSUFFICIENT_RESOURCES;
}

NTSTATUS raw_io(File& file, bool write, u64 buf, u32 len, u64& info) try {
    info = 0;
    std::unique_ptr<u8[]> bytes;
    auto status = capture_raw(write, buf, len, bytes);
    if (!ok(status)) return status;
    std::span<u8> data(bytes.get(), len);
    u64 completed = 0;
    status = write ? submit(file, Function::Write, data, {}, completed)
                   : submit(file, Function::Read, {}, data, completed);
    status = finish_raw(write, buf, data, status, completed);
    if (!ok(status)) return status;
    info = completed;
    return status;
} catch (const std::bad_alloc&) {
    return st::INSUFFICIENT_RESOURCES;
}

} // namespace nt::condrv
