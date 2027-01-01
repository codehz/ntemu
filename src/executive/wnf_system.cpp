#include "wnf_system.hpp"

#include <cstring>
#include <vector>

#include "kernel_client.hpp"
#include "key_security.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt::wnf {
namespace {

using proto::WnfOp;
constexpr u32 max_data = 4096;

struct Delivery {
    u64 id, name;
    u32 stamp, length, mask, type[4], offset;
};
static_assert(sizeof(Delivery) == 48);

struct Request {
    proto::BufOut out;
    std::vector<u8> reply;

    Request(WnfOp op, u64 name, size_t extra = 0) {
        out.b.reserve(12 + extra);
        out.w32(static_cast<u32>(op));
        out.w64(name);
    }

    NTSTATUS send() {
        // The broker checks the primary token. Never substitute it for an
        // impersonated principal when reading a cross-process state.
        if (auto thread = thread_ref(); thread && thread->impersonation.load()) return st::ACCESS_DENIED;
        return client().wnf(out, reply);
    }
};

// The temporary system-state protocol has no type or explicit scope override.
NTSTATUS check_options(u64 type, u64 scope) {
    if (type && !AddressSpace::get().readable(type, 16)) return st::ACCESS_VIOLATION;
    if (scope) return st::INVALID_PARAMETER;
    return type ? st::NOT_SUPPORTED : st::SUCCESS;
}

}  // namespace

NTSTATUS create(Call& c) {
    const u64 output = c.arg(0);
    if (!AddressSpace::get().writable(output, sizeof(u64))) return st::ACCESS_VIOLATION;
    const u32 maximum = c.arg32(5);
    if (c.arg32(1) != 3 || c.arg32(2) != 0 || c.flag(3) || maximum > max_data)
        return st::INVALID_PARAMETER;
    auto s = check_options(c.arg(4), 0);
    if (!ok(s)) return s;
    std::vector<u8> sd;
    s = cm::capture_security(c.arg(6), sd);
    if (!ok(s)) return s;
    Request req(WnfOp::Create, 0, 4 + sd.size());
    req.out.w32(maximum);
    req.out.raw(sd.data(), sd.size());
    s = req.send();
    if (!ok(s)) return s;
    proto::BufIn in(req.reply);
    in.r32(); // status
    const u64 name = in.r64();
    if (!in.ok || in.at != in.n || (name >> 32) != proto::kTemporaryWnfTag) return st::UNSUCCESSFUL;
    std::memcpy(gp<void>(output), &name, sizeof(name));
    return s;
}

NTSTATUS query(Call& c, u64 name) {
    auto s = check_options(c.arg(1), c.arg(2));
    if (!ok(s)) return s;
    auto& vm = AddressSpace::get();
    const u64 stamp_ptr = c.arg(3), data = c.arg(4), size_ptr = c.arg(5);
    if (!vm.writable(stamp_ptr, sizeof(u32)) || !vm.readable(size_ptr, sizeof(u32)) ||
        !vm.writable(size_ptr, sizeof(u32))) return st::ACCESS_VIOLATION;
    u32 capacity;
    std::memcpy(&capacity, gp<void>(size_ptr), sizeof(capacity));
    if (capacity && !vm.writable(data, capacity)) return st::ACCESS_VIOLATION;

    Request req(WnfOp::Query, name);
    s = req.send();
    if (!ok(s)) return s;
    proto::BufIn in(req.reply);
    in.r32();
    const u32 stamp = in.r32();
    if (!in.ok || in.n - in.at > max_data) return st::UNSUCCESSFUL;
    const u32 length = in.n - in.at;
    std::memcpy(gp<void>(size_ptr), &length, sizeof(length));
    std::memcpy(gp<void>(stamp_ptr), &stamp, sizeof(stamp));
    if (capacity < length) return st::BUFFER_TOO_SMALL;
    if (length) std::memcpy(gp<void>(data), in.p + in.at, length);
    return s;
}

NTSTATUS update(Call& c, u64 name) {
    auto s = check_options(c.arg(3), c.arg(4));
    if (!ok(s)) return s;
    const u64 data = c.arg(1);
    const u32 length = c.arg32(2);
    if (length > max_data) return st::INVALID_PARAMETER;
    if (length && !AddressSpace::get().readable(data, length)) return st::ACCESS_VIOLATION;
    Request req(WnfOp::Update, name, 8 + length);
    req.out.w32(c.flag(6));
    req.out.w32(c.arg32(5));
    if (length) req.out.raw(gp<const void>(data), length);
    return req.send();
}

NTSTATUS remove(u64 name, bool data_only) {
    Request req(WnfOp::Delete, name, data_only ? 4 : 0);
    if (data_only) req.out.w32(1);
    return req.send();
}

NTSTATUS set_event(u64 handle, u64 object) {
    Request req(WnfOp::SetEvent, 0, 16);
    req.out.w64(handle);
    req.out.w64(object);
    // This registers the process's own event, not access to a state name.
    return client().wnf(req.out, req.reply);
}

NTSTATUS subscribe(u64 name, u32 mask, u32 baseline, u64 id) {
    if (!id || !mask || (mask & ~0x1fu)) return st::INVALID_PARAMETER;
    Request req(WnfOp::Subscribe, name, 16);
    req.out.w32(mask);
    req.out.w32(baseline);
    req.out.w64(id);
    return req.send();
}

NTSTATUS unsubscribe(u64 name) {
    return Request(WnfOp::Unsubscribe, name).send();
}

NTSTATUS receive(u64 output, u32 size) {
    if (size < sizeof(Delivery)) return st::BUFFER_TOO_SMALL;
    if (!AddressSpace::get().writable(output, size)) return st::ACCESS_VIOLATION;
    Request req(WnfOp::Receive, 0, 4);
    req.out.w32(size);
    auto s = req.send();
    if (!ok(s)) return s;
    constexpr size_t prefix = sizeof(NTSTATUS);
    if (req.reply.size() < prefix + sizeof(Delivery)) return st::UNSUCCESSFUL;
    const size_t length = req.reply.size() - prefix;
    const auto* record = req.reply.data() + prefix;
    Delivery d;
    std::memcpy(&d, record, sizeof(d));
    if (length > size || d.offset != sizeof(d) || d.length != length - sizeof(d) ||
        d.length > max_data || (d.name >> 32) != proto::kTemporaryWnfTag) return st::UNSUCCESSFUL;
    std::memcpy(gp<void>(output), record, length);
    return s;
}

NTSTATUS complete(Call& c) {
    const u64 old_name = c.arg(0), old_id = c.arg(1);
    if (!old_name && !old_id) return st::SUCCESS; // Fetch only.
    if (!old_name || !old_id) return st::INVALID_PARAMETER;
    auto& vm = AddressSpace::get();
    u64 name, id;
    if (!vm.readable(old_name, sizeof(name)) || !vm.readable(old_id, sizeof(id))) return st::ACCESS_VIOLATION;
    std::memcpy(&name, gp<void>(old_name), sizeof(name));
    std::memcpy(&id, gp<void>(old_id), sizeof(id));
    if ((name >> 32) != proto::kTemporaryWnfTag) return st::SUCCESS; // Local deliveries complete on read.
    // Win11 ntdll passes &record.name, &record.id, record.mask (+0x18),
    // callback status. The broker retains the stamp of the in-flight delivery.
    Request req(WnfOp::Complete, name, 16);
    req.out.w64(id);
    req.out.w32(c.arg32(2));
    req.out.w32(c.arg32(3));
    return req.send();
}

NTSTATUS info(Call& c, u64 name) {
    const u32 cls = c.arg32(1);
    if (cls > 2) return st::INVALID_INFO_CLASS;
    if (c.arg(2)) return st::INVALID_PARAMETER;
    if (c.arg32(4) != sizeof(u32)) return st::INFO_LENGTH_MISMATCH;
    const u64 output = c.arg(3);
    if (!AddressSpace::get().writable(output, sizeof(u32))) return st::ACCESS_VIOLATION;
    Request req(WnfOp::Info, name, 4);
    req.out.w32(cls);
    auto s = req.send();
    if (!ok(s)) return s;
    if (req.reply.size() != sizeof(NTSTATUS) + sizeof(u32)) return st::UNSUCCESSFUL;
    std::memcpy(gp<void>(output), req.reply.data() + sizeof(NTSTATUS), sizeof(u32));
    return s;
}

}  // namespace nt::wnf
