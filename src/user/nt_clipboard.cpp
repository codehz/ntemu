#include "abi/environment.hpp"
#include <cstring>
#include <map>
#include <mutex>
#include "boot.hpp"
#include "kernel_client.hpp"
#include "message_internal.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {
u64 fail(u32 error) {
    *gp<u32>(t_self->teb + teb::LastErrorValue) = error;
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
struct ClipboardMemory {
    std::u16string storage;
    u32 size = 0; // Byte count, excluding any padding in the last word.
};
std::map<u64, ClipboardMemory> memory;
struct CachedFormat { u64 handle; u32 source; };
std::map<u32, CachedFormat> formats;
constexpr u32 ansi_text = 1, oem_text = 7, unicode_text = 13;

// Use the same Windows SBCS/DBCS mappings (including best-fit and default
// characters) as WideCharToMultiByte, mapped by boot into the PEB.
bool narrow_text(ClipboardMemory& data, bool oem) {
    auto& vm = AddressSpace::get();
    u64 base = *gp<u64>(process().peb + (oem ? 0xa8 : 0xa0));
    if (!vm.readable(base, 6)) return false;
    auto* header = gp<u16>(base);
    u32 width = header[2];
    if (width != 1 && width != 2) return false;
    // NLS offsets are in words. Skip the header and multibyte-to-Unicode section.
    u64 section = base + 2 * header[0];
    if (!vm.readable(section, 2)) return false;
    u64 table = section + 2 * (1 + *gp<u16>(section));
    if (!vm.readable(table, 65536 * width)) return false;

    // At most two bytes per input word, so conversion can proceed in place.
    auto* bytes = reinterpret_cast<unsigned char*>(data.storage.data());
    u32 n = 0;
    for (char16_t ch : data.storage) {
        if (!ch) break;
        u16 code = width == 2 ? gp<u16>(table)[ch] : gp<u8>(table)[ch];
        if (code > 0xff) bytes[n++] = code >> 8;
        bytes[n++] = code;
    }
    data.storage.resize(n / 2 + 1);
    reinterpret_cast<unsigned char*>(data.storage.data())[n] = 0;
    data.size = n + 1;
    return true;
}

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
    auto reply = client().window(request(ClipEmpty));
    if (reply.error) return fail(reply.error);
    {
        std::lock_guard lock(memory_mutex);
        memory.clear();
        formats.clear();
        sequence = submit(request(ClipSequence));
    }
    // Even when the owner is unchanged, OLE needs WM_DESTROYCLIPBOARD to
    // revoke the previous data object before publishing its replacement.
    if (auto hwnd = reply.window.hwnd) {
        auto target = messages::lookup(hwnd);
        if (target.error) return 1;
        auto done = [](Call&, u64) -> u64 { return 1; };
        if (target.window.tid != t_self->tid)
            return messages::send_remote(c, hwnd, 0x307, 0, 0, false, done);
        return call_window_proc(c, target.window, 0x307, 0, 0, done);
    }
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
    data.size = size;
    data.storage.resize((size + 1) / 2);
    std::memcpy(data.storage.data(), gp<void>(c.arg(0)), size);
    return token;
}

NTSYS(NtUserCreateLocalMemHandle) {
    std::lock_guard lock(memory_mutex);
    auto it = memory.find(c.arg(0));
    if (it == memory.end()) return st::INVALID_HANDLE;
    u32 size = it->second.size;
    if (c.arg(3)) {
        if (!AddressSpace::get().writable(c.arg(3), 4)) return st::ACCESS_VIOLATION;
        *gp<u32>(c.arg(3)) = size;
    }
    if (c.arg32(2) < size) return st::BUFFER_TOO_SMALL;
    if (!AddressSpace::get().writable(c.arg(1), size)) return st::ACCESS_VIOLATION;
    std::memcpy(gp<void>(c.arg(1)), it->second.storage.data(), size);
    return 0;
}

NTSYS(NtUserSetClipboardData) {
    auto req = request(ClipSet, c.arg32(0));
    std::lock_guard lock(memory_mutex);
    auto it = memory.find(c.arg(1));
    if (c.arg(1) && it == memory.end()) return fail(6);
    if (it != memory.end()) req.window.title = it->second.storage;
    if (!submit(req)) return 0;
    u32 format = c.arg32(0);
    if (it == memory.end()) formats.erase(format);
    else formats[format] = {it->first, format};
    if (format == unicode_text) {
        for (u32 derived : {ansi_text, oem_text}) {
            auto cached = formats.find(derived);
            if (cached != formats.end() && cached->second.source == unicode_text) {
                memory.erase(cached->second.handle);
                formats.erase(cached);
            }
        }
    }
    sequence = submit(request(ClipSequence));
    return 1;
}

u64 get_data(Call& c, u32 format, u64 output, bool render) {
    if (!AddressSpace::get().writable(output, 12)) return fail(998);
    auto reply = client().window(request(ClipGet, format));
    if (reply.error) return fail(reply.error);
    if (!reply.value) return 0;
    u32 source = reply.value >> 32;
    if (auto hwnd = reply.window.hwnd) {
        if (!render) return 0;
        auto target = messages::lookup(hwnd);
        if (target.error) return 0;
        // Never hold the cache lock over a reentrant owner callback. Revalidate
        // the guest output and fetch the actual bytes after WM_RENDERFORMAT.
        auto done = [format, output](Call& next, u64) { return get_data(next, format, output, false); };
        if (target.window.tid != t_self->tid)
            return messages::send_remote(c, hwnd, 0x305, source, 0, false, done);
        return call_window_proc(c, target.window, 0x305, source, 0, done);
    }
    auto* info = gp<u32>(output);
    info[0] = format;
    info[1] = 0;
    info[2] = 1;
    std::lock_guard lock(memory_mutex);
    auto cached = formats.find(info[0]);
    if (cached != formats.end()) return cached->second.handle;
    ClipboardMemory data{std::move(reply.window.title)};
    data.size = data.storage.size() * 2;
    if (source == unicode_text && info[0] != unicode_text && !narrow_text(data, info[0] == oem_text))
        return fail(1113);
    u64 handle = ++token;
    memory.emplace(handle, std::move(data));
    formats[info[0]] = {handle, source};
    return handle;
}

NTSYS(NtUserGetClipboardData) {
    return get_data(c, c.arg32(0), c.arg(1), true);
}
}  // namespace
}  // namespace nt
