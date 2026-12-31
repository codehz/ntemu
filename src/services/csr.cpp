#include "csr.hpp"
#include "image.hpp"
#include <cstring>
#include "kernel_client.hpp"
#include "log.hpp"
#include "object.hpp"
#include "user/user_view.hpp"
#include "vm.hpp"

namespace nt {
using namespace csr_layout;
namespace {

NTSTATUS handle_csr_api(u64 m, u32 api, u16 total) {
    u32 dll = api >> 16, number = api & 0xFFFF;
    LOG_TRACE("[csr] api %u:%u total=%x", dll, number, total);
    switch (api) {
        case 0x00000000: {  // ClientConnect: {ServerDllIndex, ConnectionInfo, ConnectionInfoSize}
            if (total < msg::Data + 20) return st::INFO_LENGTH_MISMATCH;
            u64 data = m + msg::Data;
            u32 index = *gp<u32>(data);
            u64 info = *gp<u64>(data + 8);
            u32 size = *gp<u32>(data + 16);
            LOG_TRACE("[csr] connect server %u info %llx size %x", index, (unsigned long long)info, size);
            if (index == 3) return connect_user(info, size);
            return st::SUCCESS;
        }
        case 0x0001001D:
            // KERNELBASE notifies basesrv after NtCreateUserProcess. The server
            // already owns the suspended child; no second registration needed.
            return st::SUCCESS;
        case 0x0001001E:  // basesrv SxsCreateActivationContext
            return sxs_create(m + msg::Data, total);
        default:
            LOG_INFO("[csr] api %u:%u not handled", dll, number);
            return st::NOT_SUPPORTED;
    }
}

}  // namespace

NTSTATUS csr_send(u64 send, u64 recv, u64 length) {
    if (!send) return st::INVALID_PARAMETER;
    auto& vm = AddressSpace::get();
    if (!vm.readable(send, 0x28)) return st::ACCESS_VIOLATION;
    u16 total = *gp<u16>(send + msg::TotalLength);
    u16 data = *gp<u16>(send + msg::DataLength);
    if (total < msg::Data || total > kMaxMessage || data != total - 0x28) return st::INVALID_PARAMETER;
    if (!vm.readable(send, total)) return st::ACCESS_VIOLATION;
    if (recv) {
        if (!vm.writable(length, sizeof(u64))) return st::ACCESS_VIOLATION;
        if (*gp<u64>(length) < total) {
            *gp<u64>(length) = total;
            return st::BUFFER_TOO_SMALL;
        }
        if (!vm.writable(recv, total)) return st::ACCESS_VIOLATION;
    }
    NTSTATUS result = handle_csr_api(send, *gp<u32>(send + msg::ApiNumber), total);
    if (recv) {
        if (recv != send) std::memmove(gp<void>(recv), gp<void>(send), total);
        *gp<u64>(length) = total;
        *gp<u16>(recv + msg::Type) = kLpcReply;
        *gp<u32>(recv + msg::ReturnValue) = result;
    }
    return st::SUCCESS;
}

NTSTATUS csr_connect(u64 object_id, u64 out, u64 view, u64 sv, u64 mml, u64 info, u64 length) {
    auto& vm = AddressSpace::get();
    auto fail = [&](NTSTATUS s) {
        client().release_object(object_id);
        return s;
    };
    if (!vm.writable(out, sizeof(u64)) || (view && !vm.writable(view, 0x30)) ||
        (sv && !vm.writable(sv, 0x18)) || (mml && !vm.writable(mml, sizeof(u32))) ||
        (length && !vm.writable(length, sizeof(u32)))) return fail(st::ACCESS_VIOLATION);
    u32 len = length ? *gp<u32>(length) : 0;
    if (info && (len < 0x30 || len > kMaxMessage)) return fail(st::INFO_LENGTH_MISMATCH);
    if (info && !vm.writable(info, len)) return fail(st::ACCESS_VIOLATION);
    if ((view && *gp<u32>(view) != 0x30) || (sv && *gp<u32>(sv) != 0x18))
        return fail(st::INFO_LENGTH_MISMATCH);
    auto port = std::make_shared<Port>();
    port->csr = true;
    port->server_obj = object_id;
    // Client's port memory, if it asks for one.
    if (view) {
        NTSTATUS s;
        auto sec = ref_as<SectionImage>(*gp<u64>(view + 0x08), ObjType::Section, s);
        if (!sec) return fail(s);
        if (sec->image || *gp<u32>(view + 0x10)) return fail(st::NOT_SUPPORTED);
        u64 size = *gp<u64>(view + 0x18);
        if (!size) size = sec->size;
        if (size > sec->size) return fail(st::INVALID_PARAMETER);
        u64 base = 0;
        s = vm.map_view(base, size, MEM_MAPPED, PAGE_READWRITE, sec->fd, 0, true, sec, 0);
        if (!ok(s)) return fail(s);
        *gp<u64>(view + 0x18) = size;
        *gp<u64>(view + 0x20) = base;
        *gp<u64>(view + 0x28) = base;
    }
    if (sv) {  // REMOTE_PORT_VIEW
        *gp<u64>(sv + 0x08) = 0;
        *gp<u64>(sv + 0x10) = 0;
    }
    if (mml) *gp<u32>(mml) = kMaxMessage;
    // CSR_API_CONNECTINFO {SharedSectionBase, SharedStaticServerData, SharedSectionHeap, DebugFlags,
    //                      SizeOfPebData, SizeOfTebData, NumberOfServerDllNames, ServerProcessId}
    if (info) {
        std::memset(gp<void>(info), 0, len);
        *gp<u64>(info + 0x00) = kServerBase;
        *gp<u64>(info + 0x08) = kServerBase; // static server table at offset zero
        *gp<u64>(info + 0x28) = kCsrProcessId;
    }
    *gp<u64>(out) = handles().insert(port, 0x1F0001, 0);
    return st::SUCCESS;
}

}  // namespace nt
