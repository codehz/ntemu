#include <unistd.h>
#include "kernel_client.hpp"
#include "user_wait.hpp"
#include "boot.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {

// USER32 consults Win32ThreadInfo even in console processes. The thread can
// have an identity before its first queue operation; don't allocate it here.
u64 attach_user_thread() {
    auto& info = *gp<u64>(t_self->teb + 0x78);
    if (!info) info = t_self->teb + 0x800;
    return info;
}

thread_local u32 message_time;

NTSYS(NtUserGetThreadState) {
    switch (c.arg32(0)) {
        case 9: return message_time;
        case 0x0e: return attach_user_thread();
        default: return 0;
    }
}

u64 fail(u32 error, u64 result = 0) {
    *gp<u32>(t_self->teb + 0x68) = error;
    return result;
}

u64 post(u32 tid, u32 message, u64 wparam, u64 lparam) {
    attach_user_thread();
    QueueRequest request{QueueOp::Post, tid};
    request.msg = {message, 0, wparam, lparam};
    auto reply = client().user_queue(request);
    if (reply.status == st::INVALID_CID) return fail(1444);
    if (reply.status == st::INSUFFICIENT_RESOURCES) return fail(1816);
    return ok(reply.status) ? 1 : fail(87);
}

NTSYS(NtUserPostThreadMessage) { return post(c.arg32(0), c.arg32(1), c.arg(2), c.arg(3)); }

NTSYS(NtUserPostMessage) {
    if (c.arg(0)) return fail(1400); // No window target for a thread message.
    return post(t_self->tid, c.arg32(1), c.arg(2), c.arg(3));
}

NTSYS(NtUserPostQuitMessage) {
    attach_user_thread();
    QueueRequest request{QueueOp::Quit};
    request.msg.wparam = c.arg32(0);
    return ok(client().user_queue(request).status);
}

struct GuestMsg {
    u64 hwnd;
    u32 message, pad;
    u64 wparam, lparam;
    u32 time;
    i32 x, y;
    u32 private_data;
};
static_assert(sizeof(GuestMsg) == 48 && offsetof(GuestMsg, time) == 32);

u64 receive(Call& c, bool blocking) {
    const u32 error = blocking ? UINT32_MAX : 0;
    if (c.arg(1) && c.arg(1) != UINT64_MAX) return fail(1400, error);
    if (!AddressSpace::get().writable(c.arg(0), sizeof(GuestMsg))) return fail(998, error);
    attach_user_thread();
    QueueRequest request{blocking ? QueueOp::Get : QueueOp::Peek, 0, c.arg32(2), c.arg32(3),
                         blocking ? 0 : c.arg32(4)};
    for (;;) {
        int fd;
        auto reply = client().user_queue(request, &fd);
        if (!ok(reply.status)) return fail(8, error);
        if (reply.result) {
            auto& m = reply.msg;
            const GuestMsg msg{0, m.message, 0, m.wparam, m.lparam, m.time, 0, 0, 0};
            if (!AddressSpace::get().writable(c.arg(0), sizeof(msg))) return fail(998, error);
            std::memcpy(gp<void>(c.arg(0)), &msg, sizeof(msg));
            message_time = m.time;
            return !blocking || m.message != 0x12;
        }
        if (!blocking) return 0;
        auto result = wait_user_messages(c, 0, 0, UINT32_MAX, 0, fd);
        if (fd >= 0) ::close(fd);
        if (result) return error;
    }
}

NTSYS(NtUserGetMessage) { return receive(c, true); }
NTSYS(NtUserPeekMessage) { return receive(c, false); }

u64 message_wait(Call& c, u32 count, u64 handles, u32 timeout, u32 wake, u32 flags) {
    attach_user_thread();
    int fd;
    auto reply = client().user_queue({QueueOp::Arm, 0, wake, 0, flags}, &fd);
    if (!ok(reply.status)) return fail(8, UINT32_MAX);
    auto result = wait_user_messages(c, count, handles, timeout, flags, fd);
    if (fd >= 0) ::close(fd);
    return result;
}

NTSYS(NtUserMsgWaitForMultipleObjectsEx) {
    return message_wait(c, c.arg32(0), c.arg(1), c.arg32(2), c.arg32(3), c.arg32(4));
}

NTSYS(NtUserWaitMessage) { return message_wait(c, 0, 0, UINT32_MAX, 0x04ff, 0) == 0; }

NTSYS(NtUserGetQueueStatus) {
    attach_user_thread();
    return client().user_queue({QueueOp::Status, 0, c.arg32(0)}).result;
}

NTSYS(NtUserGetQueueStatusReadonly) {
    attach_user_thread();
    return client().user_queue({QueueOp::StatusReadonly, 0, c.arg32(0)}).result;
}

NTSYS(NtGdiInit2) {
    // gdi32full requires DC_BRUSH and DC_PEN even for non-graphical processes.
    auto& table = *gp<u64>(process().peb + 0xf8);  // PEB.GdiSharedHandleTable
    if (!table) {
        // GDI_SHARED_MEMORY includes session metadata after the handle entries.
        // Win11 gdi32full reads the batch configuration at offset 0x180094.
        constexpr u64 entries = 0x10000 * 0x18;
        u64 addr = 0, bytes = entries + kPage;
        auto& vm = AddressSpace::get();
        if (!ok(vm.allocate(addr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE))) return 0;
        auto stock = [addr](u32 id, u16 type) {
            // Stock bit and full object type form the handle's upper word.
            u16 unique = 0x80 | type;
            u64 entry = addr + id * 0x18;
            *gp<u16>(entry + 0xc) = unique;
            *gp<u8>(entry + 0xe) = type & 0x1f;
            *gp<u64>(addr + entries + 0xb0 + id * 8) = (u64(unique) << 16) | id;
        };
        stock(18, 0x10);  // DC_BRUSH
        stock(19, 0x30);  // DC_PEN
        u32 old;
        if (!ok(vm.protect(addr, bytes, PAGE_READONLY, old))) {
            bytes = 0;
            vm.free(addr, bytes, MEM_RELEASE);
            return 0;
        }
        table = addr;
    }
    return table;
}

}  // namespace

}  // namespace nt
