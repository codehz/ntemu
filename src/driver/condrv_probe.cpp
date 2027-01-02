// The only driver-specific part of the experiment. Exercise the public file
// interface without starting a console host or touching the instance server.
#include "kernel.hpp"
#include "abi/condrv.hpp"
#include <cstdio>

namespace nt::driver {
void probe_condrv() {
    auto* d = kernel().find(u"\\Device\\ConDrv");
    require(d && d->device_type == 0x50, "expected ConDrv device");
    constexpr u32 access = 0x12019f;
    FileObject server{}, ref{};
    require(open_file(*d, ref, u"\\Reference", nullptr, 1, access, 7) == st::INVALID_HANDLE,
            "accepted a reference without a server");
    require(open_file(*d, server, u"\\Server", nullptr, 2, access, 7) == st::SUCCESS && server.context,
            "server open failed");
    require(open_file(*d, ref, u"\\Reference", &server, 1, access, 7) == st::SUCCESS && ref.context,
            "relative open failed");

    u8 short_buffer[4]{};
    Request fast(server, DeviceControl);
    require(fast.control(condrv::ReadIo, short_buffer, {}) == 0xc0000206 && fast.fast,
            "expected FastIoDeviceControl to reject short completion");
    Request small(server, DeviceControl);
    require(small.control(condrv::ReadIo, {}, short_buffer) == st::BUFFER_TOO_SMALL && !small.fast,
            "expected IRP rejection of short descriptor");
    std::puts("READ_IO: short completion rejected by Fast I/O, short descriptor rejected by IRP");

    alignas(8) u8 buffer[sizeof(condrv::Descriptor)]{};
    auto issue = [&](Request& read) {
        require(read.control(condrv::ReadIo, {}, buffer) == st::PENDING && !read.complete,
                "empty READ_IO queue did not pend");
    };
    Request first(server, DeviceControl);
    issue(first);
    require(first.cancel() && first.complete && first.result.Status == st::CANCELLED && !first.result.Information,
            "cancel routine did not complete READ_IO");
    std::puts("READ_IO: pending -> STATUS_CANCELLED");
    Request second(server, DeviceControl);
    issue(second);
    close_file(ref);
    require(second.complete && second.result.Status == st::PIPE_DISCONNECTED && !second.result.Information,
            "last reference did not disconnect pending READ_IO");
    std::puts("READ_IO: pending -> STATUS_PIPE_DISCONNECTED");
    close_file(server);
}
} // namespace nt::driver
