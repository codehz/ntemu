#pragma once
#include "kernel.hpp"
#include "wire/driver_io.hpp"
#include <optional>

namespace nt::driver {
// Stable owner for a captured operation. Device adapters resolve identities,
// create parameters and pointer-bearing control structures locally. Destruction
// releases the IRP before the storage backing its MDL or system buffer.
struct FileIo {
    driver_io::Work work{};
    driver_io::Buffers buffers;
    std::optional<Request> request;

    NTSTATUS create(Device& device, FileObject& file, std::u16string_view name,
                    FileObject* related, u32 disposition, u32 access, u16 share, std::span<u8> ea,
                    u32 options = synchronous_nonalert) {
        file.device = &device;
        return request.emplace(file, Create).create(device, name, related, disposition, access, share, ea, options);
    }
    NTSTATUS dispatch(FileObject& file, std::span<u8> input, std::span<u8> output) {
        using driver_io::Op;
        switch (work.op) {
        case Op::Control: return request.emplace(file, DeviceControl).control(work.code, input, output);
        case Op::Read: return request.emplace(file, Read).stream(output);
        case Op::Write: return request.emplace(file, Write).stream(input);
        case Op::Close: close_file(file); return st::SUCCESS;
        default: return st::INVALID_DEVICE_REQUEST;
        }
    }
    NTSTATUS dispatch(FileObject& file) { return dispatch(file, buffers.input, buffers.output); }
    bool cancel() { return request && request->cancel(); }
    bool finish(int socket, NTSTATUS status, u64 information) {
        request.reset();
        return buffers.finish(socket, work.id, status, information);
    }
};
} // namespace nt::driver
