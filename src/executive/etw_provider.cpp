#include <sys/uio.h>
#include <unistd.h>

#include <cstring>
#include <memory>
#include <vector>

#include "etw.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt::etw {
namespace {

using proto::TraceOp;

// Duplicated handles and pending writes share one broker registration. During
// handle-table destruction the process is already gone; the server reaps it.
struct EtwRegistration final : Object {
    std::weak_ptr<Process> owner;
    u64 cookie = 0;

    ~EtwRegistration() override {
        if (!cookie) return;
        auto p = owner.lock();
        if (!p || p->exiting) return;
        proto::BufOut request;
        request.w32(static_cast<u32>(TraceOp::Unregister));
        request.w64(cookie);
        std::vector<u8> response;
        client().trace(request, response);
    }
};

// Win11 x64 EtwEventWrite packet. The related activity and other extended
// fields are not part of the event's user data.
struct WritePacket {
    u8 header[0x28];
    u8 descriptor[16];
    u8 reserved[8];
    Guid activity;
    u32 related_flags;
    u32 count;
    u64 data;
    Guid related_activity;
    u8 tail[8];
};
static_assert(sizeof(WritePacket) == 0x78 && offsetof(WritePacket, descriptor) == 0x28);
static_assert(offsetof(WritePacket, activity) == 0x40 && offsetof(WritePacket, count) == 0x54);
static_assert(offsetof(WritePacket, data) == 0x58);

struct DataDescriptor {
    u64 address;
    u32 size;
    u32 type;
};
static_assert(sizeof(DataDescriptor) == 16);

// Snapshot pointers and lengths once, and tolerate a concurrent guest unmap
// between checking VM permissions and copying the data.
bool capture(u64 address, void* dest, size_t size) {
    if (!AddressSpace::get().readable(address, size)) return false;
    iovec local{dest, size}, remote{gp<void>(address), size};
    return process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(size);
}

}  // namespace

NTSTATUS register_provider(u32 type, u32 registration, const u8* guid, u64& handle, u8* enable_notification) {
    if (type != 2 && type != 3) return st::NOT_IMPLEMENTED;
    auto provider = std::make_shared<EtwRegistration>();
    if (type == 3) {
        proto::BufOut request;
        request.w32(static_cast<u32>(TraceOp::Register));
        request.w32(registration);
        request.raw(guid, sizeof(Guid));
        std::vector<u8> response;
        auto status = client().trace(request, response);
        if (!ok(status)) return status;
        proto::BufIn reply(response);
        reply.r32();  // status
        provider->owner = process_ref();
        provider->cookie = reply.r64();
        if (!reply.ok || !provider->cookie || reply.n - reply.at != sizeof(Enable)) return st::UNSUCCESSFUL;
        std::memcpy(enable_notification, reply.p + reply.at, sizeof(Enable));
    } else {
        std::memset(enable_notification, 0, sizeof(Enable));
    }
    handle = handles().insert(std::move(provider), 0, 0);
    return handle ? st::SUCCESS : st::UNSUCCESSFUL;
}

NTSTATUS provider_control(Call& c) {
    if (c.arg32(0) != 0x10) return st::NOT_IMPLEMENTED;
    if (c.arg32(2)) return st::INVALID_PARAMETER;
    const u64 output = c.arg(3), returned = c.arg(5);
    auto& vm = AddressSpace::get();
    if (returned && !vm.writable(returned, sizeof(u32))) return st::ACCESS_VIOLATION;
    auto set_length = [&](u32 length) {
        if (returned) std::memcpy(gp<void>(returned), &length, sizeof(length));
    };
    // Receive dequeues immediately. Check the entire destination before RPC.
    if (c.arg32(4) < sizeof(Enable)) {
        set_length(sizeof(Enable));
        return st::BUFFER_TOO_SMALL;
    }
    if (!vm.writable(output, sizeof(Enable))) return st::ACCESS_VIOLATION;
    proto::BufOut request;
    request.w32(static_cast<u32>(TraceOp::Receive));
    std::vector<u8> response;
    auto status = client().trace(request, response);
    if (!ok(status)) {
        if (status == st::NO_MORE_ENTRIES) set_length(0);
        return status;
    }
    if (response.size() != sizeof(u32) + sizeof(Enable)) return st::UNSUCCESSFUL;
    std::memcpy(gp<void>(output), response.data() + sizeof(u32), sizeof(Enable));
    set_length(sizeof(Enable));
    return status;  // Preserve MORE_ENTRIES so ntdll drains the queue.
}

NTSYS(NtTraceEvent) {
    if (c.arg32(1) != 0x300) return st::NOT_IMPLEMENTED;
    if (c.arg32(2) != sizeof(WritePacket)) return st::INVALID_PARAMETER;
    auto provider = std::dynamic_pointer_cast<EtwRegistration>(handles().get(c.arg(0)));
    if (!provider || !provider->cookie) return st::INVALID_HANDLE;

    WritePacket packet;
    if (!capture(c.arg(3), &packet, sizeof(packet))) return st::ACCESS_VIOLATION;
    constexpr u32 max_descriptors = 128, max_payload = 32000;
    if (packet.count > max_descriptors) return st::INVALID_PARAMETER;
    DataDescriptor data[max_descriptors];
    if (packet.count && !capture(packet.data, data, packet.count * sizeof(*data))) return st::ACCESS_VIOLATION;

    iovec parts[max_descriptors];
    size_t count = 0, bytes = 0;
    for (u32 i = 0; i < packet.count; ++i) {
        const auto& d = data[i];
        if (d.type || !d.size) continue;  // Skip metadata and extended descriptors.
        if (d.size > max_payload - bytes) return st::BUFFER_OVERFLOW;
        if (!AddressSpace::get().readable(d.address, d.size)) return st::ACCESS_VIOLATION;
        parts[count++] = {gp<void>(d.address), d.size};
        bytes += d.size;
    }

    proto::BufOut request;
    request.b.reserve(2 * sizeof(u32) + sizeof(u64) + sizeof(packet.descriptor) + sizeof(Guid) + bytes);
    request.w32(static_cast<u32>(TraceOp::Write));
    request.w64(provider->cookie);
    request.w32(static_cast<u32>(t_self->tid));
    request.raw(packet.descriptor, sizeof(packet.descriptor));
    request.raw(packet.activity.data(), sizeof(Guid));
    if (bytes) {
        const size_t offset = request.b.size();
        request.b.resize(offset + bytes);
        iovec payload{request.b.data() + offset, bytes};
        if (process_vm_readv(getpid(), &payload, 1, parts, count, 0) != static_cast<ssize_t>(bytes))
            return st::ACCESS_VIOLATION;
    }
    std::vector<u8> response;
    return client().trace(request, response);
}

}  // namespace nt::etw
