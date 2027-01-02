// Direct device exercise without conhost or a running instance.
#include "condrv_files.hpp"
#include <cstdio>

namespace nt::driver {
namespace {
using namespace condrv;
void exchange(ServerFiles& files) {
    auto& server = files.server;
    ClientFiles client(104, 108);
    Descriptor d{};
    auto finish = [&](u64 information, std::span<u8> write = {}) {
        Complete c{d.id, st::SUCCESS, 0, information,
                   {reinterpret_cast<u64>(write.data()), static_cast<u32>(write.size()), 0}};
        Request complete(server, DeviceControl);
        require(complete.control(CompleteIo, bytes(c), {}) == st::SUCCESS, "COMPLETE_IO failed");
    };
    Request waiting(server, DeviceControl);
    require(waiting.control(ReadIo, {}, bytes(d)) == st::PENDING, "initial read did not pend");
    client.enter();
    u8 data[0x53c]{};
    data[20] = 0x5a;
    auto ea = server_ea(data);
    client.connection.device = &files.device;
    Request connect(client.connection, Create);
    require(connect.create(files.device, u"\\Connect", &files.ref, 1, console_access, 7, ea) == st::PENDING,
            "Connect did not pend");
    files.enter();
    require(waiting.complete && waiting.result.Status == st::SUCCESS && d.function == Function::Connect &&
            d.process == client.process.pid && d.object == client.tid && d.input_size == sizeof(data) &&
            d.output_size == sizeof(Connection), "bad Connect descriptor");
    auto transfer = [&](u32 code, u32 offset, std::span<u8> buf) {
        Operation op{d.id, {reinterpret_cast<u64>(buf.data()), static_cast<u32>(buf.size()), offset}};
        Request io(server, DeviceControl);
        require(io.control(code, bytes(op), {}) == st::SUCCESS && io.result.Information == buf.size(),
                "server transfer failed");
    };
    u8 captured[sizeof(data)]{};
    transfer(ReadInput, 0, captured);
    require(!std::memcmp(captured, data, sizeof(data)), "Connect EA corrupted");
    Connection cookies{0x101, 0x202, 0x303};
    finish(sizeof(cookies), bytes(cookies));
    require(connect.complete && !connect.result.Status, "Connect completion failed");
    client.attach();
    std::puts("Connect: PID/TID, server EA and three cookies exchanged");

    u8 a[]{1,2,3}, b[]{4,5,6,7}, x[2]{}, y[4]{};
    struct Packet { UserIo io; Buffer buffers[4]; } packet{{client.out, 2, 2}, {
        {3,0,reinterpret_cast<u64>(a)}, {4,0,reinterpret_cast<u64>(b)},
        {2,0,reinterpret_cast<u64>(x)}, {4,0,reinterpret_cast<u64>(y)}}};
    Request user(client.connection, DeviceControl);
    require(user.control(IssueUserIo, bytes(packet), {}) == st::PENDING, "ISSUE_USER_IO failed");
    files.enter();
    Request read(server, DeviceControl);
    require(read.control(ReadIo, {}, bytes(d)) == st::SUCCESS && d.function == Function::User &&
            d.process == cookies.process && d.object == cookies.output && d.input_size == 7 && d.output_size == 6,
            "user request did not resolve the returned cookies");
    u8 slice[4]{};
    transfer(ReadInput, 2, slice);
    require(!std::memcmp(slice, "\3\4\5\6", 4), "READ_INPUT lost an MDL boundary");
    transfer(WriteOutput, 1, slice);
    finish(42);
    require(user.complete && !user.result.Status && user.result.Information == 42 && x[0] == 0 && x[1] == 3 &&
            !std::memcmp(y, "\4\5\6\0", 4), "WRITE_OUTPUT clobbered adjacent bytes");
    std::puts("ISSUE_USER_IO: scatter/gather and nonzero transfer offsets verified");
    client.detach();
    files.enter();
    Request last(server, DeviceControl);
    require(last.control(ReadIo, {}, bytes(d)) == st::SUCCESS && d.function == Function::Disconnect &&
            d.process == cookies.process, "missing Disconnect");
    finish(0);
}
} // namespace
void probe_condrv() {
    auto* d = kernel().find(u"\\Device\\ConDrv");
    require(d && d->device_type == 0x50, "expected ConDrv device");
    FileObject orphan{};
    require(open_file(*d, orphan, u"\\Reference", nullptr, 1, console_access, 7) == st::INVALID_HANDLE,
            "accepted a reference without a server");
    ServerFiles files(*d, 100);
    exchange(files);
    auto& server = files.server;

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
    close_file(files.ref);
    require(second.complete && second.result.Status == st::PIPE_DISCONNECTED && !second.result.Information,
            "last reference did not disconnect pending READ_IO");
    std::puts("READ_IO: pending -> STATUS_PIPE_DISCONNECTED");
}
} // namespace nt::driver
