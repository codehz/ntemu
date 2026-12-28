#include <cstring>
#include <map>
#include <mutex>
#include "boot.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {
u64 fail(u32 error) {
    *gp<u32>(t_self->teb + 0x68) = error;
    return 0;
}

WindowRequest request(ClipboardInput op, u32 format = 0) {
    WindowRequest req{WindowOp::Input};
    req.index = op;
    req.value = format;
    return req;
}

u64 submit(const WindowRequest& req) {
    auto reply = client().window(req);
    return reply.error ? fail(reply.error) : reply.value;
}

// USER32 caches HGLOBALs by opaque memory token. No guest pointers cross IPC.
std::mutex memory_mutex;
u32 token = 0x20000000, sequence;
std::map<u64, std::u16string> memory;
std::map<u32, u64> formats;

NTSYS(NtUserOpenClipboard) {
    if (!AddressSpace::get().writable(c.arg(1), 4)) return fail(998);
    auto req = request(ClipOpen);
    req.window.hwnd = c.arg(0);
    if (!submit(req)) return 0;
    std::lock_guard lock(memory_mutex);
    auto current = submit(request(ClipSequence));
    *gp<u32>(c.arg(1)) = current != sequence;
    if (current != sequence) {
        memory.clear();
        formats.clear();
        sequence = current;
    }
    return 1;
}

NTSYS(NtUserEmptyClipboard) {
    if (!submit(request(ClipEmpty))) return 0;
    std::lock_guard lock(memory_mutex);
    memory.clear();
    formats.clear();
    sequence = submit(request(ClipSequence));
    return 1;
}

NTSYS(NtUserCloseClipboard) { return submit(request(ClipClose)); }
NTSYS(NtUserGetClipboardOwner) { return submit(request(ClipOwner)); }
NTSYS(NtUserGetOpenClipboardWindow) { return submit(request(ClipWindow)); }
NTSYS(NtUserGetClipboardSequenceNumber) { return submit(request(ClipSequence)); }
NTSYS(NtUserIsClipboardFormatAvailable) { return submit(request(ClipAvailable, c.arg32(0))); }
NTSYS(NtUserCountClipboardFormats) { return submit(request(ClipCount)); }
NTSYS(NtUserEnumClipboardFormats) { return submit(request(ClipEnum, c.arg32(0))); }

NTSYS(NtUserConvertMemHandle) {
    u32 size = c.arg32(1);
    if (!size || size > 59000) return fail(87);
    if (!AddressSpace::get().readable(c.arg(0), size)) return fail(998);
    std::lock_guard lock(memory_mutex);
    auto& data = memory[++token];
    data.resize((size + 1) / 2);
    std::memcpy(data.data(), gp<void>(c.arg(0)), size);
    return token;
}

NTSYS(NtUserCreateLocalMemHandle) {
    std::lock_guard lock(memory_mutex);
    auto it = memory.find(c.arg(0));
    if (it == memory.end()) return st::INVALID_HANDLE;
    u32 size = it->second.size() * 2;
    if (c.arg(3)) {
        if (!AddressSpace::get().writable(c.arg(3), 4)) return st::ACCESS_VIOLATION;
        *gp<u32>(c.arg(3)) = size;
    }
    if (c.arg32(2) < size) return st::BUFFER_TOO_SMALL;
    if (!AddressSpace::get().writable(c.arg(1), size)) return st::ACCESS_VIOLATION;
    std::memcpy(gp<void>(c.arg(1)), it->second.data(), size);
    return 0;
}

NTSYS(NtUserSetClipboardData) {
    auto req = request(ClipSet, c.arg32(0));
    std::lock_guard lock(memory_mutex);
    auto it = memory.find(c.arg(1));
    if (it == memory.end()) return fail(6);
    req.window.title = it->second;
    if (!submit(req)) return 0;
    formats[c.arg32(0)] = it->first;
    sequence = submit(request(ClipSequence));
    return 1;
}

NTSYS(NtUserGetClipboardData) {
    if (!AddressSpace::get().writable(c.arg(1), 12)) return fail(998);
    auto reply = client().window(request(ClipGet, c.arg32(0)));
    if (reply.error) return fail(reply.error);
    if (!reply.value) return 0;
    auto* info = gp<u32>(c.arg(1));
    info[0] = c.arg32(0);
    info[1] = 0;
    info[2] = 1;
    std::lock_guard lock(memory_mutex);
    auto& handle = formats[info[0]];
    if (!handle) {
        handle = ++token;
        memory[handle] = std::move(reply.window.title);
    }
    return handle;
}
}  // namespace
}  // namespace nt
