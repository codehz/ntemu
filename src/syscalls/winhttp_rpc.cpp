#include "winhttp_rpc.hpp"
#include "pac.hpp"
#include "proxy.hpp"
#include "log.hpp"
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace nt {
namespace {
using Text = std::u16string_view;

struct Reader {
    std::span<const u8> bytes;

    bool take(void* dest, size_t size) {
        if (size > bytes.size()) return false;
        if (dest && size) std::memcpy(dest, bytes.data(), size);
        bytes = bytes.subspan(size);
        return true;
    }

    bool string(u32 pointer, std::u16string* value = nullptr) {
        if (!pointer) return true;
        u32 bounds[3];
        if (!take(bounds, sizeof(bounds)) || bounds[1] || !bounds[2] || bounds[2] > bounds[0])
            return false;
        size_t size = 2ull * bounds[2];
        if (size > bytes.size() || bytes[size - 1] || bytes[size - 2]) return false;
        if (value) {
            value->resize(bounds[2] - 1);
            std::memcpy(value->data(), bytes.data(), size - 2);
            if (value->find(u'\0') != Text::npos) return false;
        }
        return take(nullptr, (size + 3) & ~size_t(3));
    }
};

// Method 0 of winhttp.dll's proxy at RVA ec478. Type offsets 6 and 0x26
// are reference structs; their unique pointers are deferred per struct.
NTSTATUS decode(Reader in, std::u16string& target, std::u16string& pac, u32& flags) {
    u32 url[4]; // URL, host, path, enum16 scheme + port
    u32 options[6];
    u32 tail[8]; // six settings, byte count, optional byte-array pointer
    if (!in.take(url, sizeof(url)) || !in.string(url[0], &target) || !in.string(url[1]) ||
        !in.string(url[2]) || !in.take(options, sizeof(options)) || !in.string(options[2], &pac) ||
        (options[3] && !in.take(nullptr, 4)) || !in.take(tail, sizeof(tail)))
        return st::INVALID_PARAMETER;
    if (tail[7]) {
        u32 count;
        if (!in.take(&count, 4) || count != tail[6] || !in.take(nullptr, count))
            return st::INVALID_PARAMETER;
    } else if (tail[6]) {
        return st::INVALID_PARAMETER;
    }
    if (!in.bytes.empty() || target.empty()) return st::INVALID_PARAMETER;
    flags = options[0];
    LOG_TRACE("[proxy] flags %x detect %x profile bytes %u", flags, options[1], tail[6]);
    if (flags & 2) return pac.empty() ? st::INVALID_PARAMETER : st::SUCCESS;
    pac.clear();
    return st::SUCCESS;
}

NTSTATUS reply(std::span<u8> output, u32& written, const ProxyDecision& decision) {
    const auto& entries = decision.candidates;
    u32 error = decision.error;
    size_t size = 48; // out DWORD, 32-byte result, null FC_SYSTEM_HANDLE, HRESULT
    if (!entries.empty()) size += 4; // conformant array count
    for (const auto& entry : entries) {
        size += 20; // two BOOLs, enum16 + pad, pointer, port + pad
        if (!entry.host.empty()) size += 12 + ((entry.host.size() * 2 + 5) & ~size_t(3));
    }
    if (size > output.size()) return st::BUFFER_TOO_SMALL;
    u8* dst = output.data();
    auto put = [&](u32 word) {
        std::memcpy(dst, &word, 4);
        dst += 4;
    };
    put(0);
    put(entries.size());
    put(entries.empty() ? 0 : 0x20000);
    // No settings handle, lifetime, extended scheme, or secondary result array.
    for (int i = 0; i < 6; ++i) put(0);
    if (!entries.empty()) put(entries.size());
    u32 pointer = 0x20004;
    for (const auto& entry : entries) {
        bool proxy = !entry.host.empty();
        put(proxy);
        put(0); // fBypass
        put(proxy ? 3 : 0); // INTERNET_SCHEME_HTTP
        put(proxy ? pointer : 0);
        put(entry.port);
        if (proxy) pointer += 4;
    }
    // Type 0x7a defers all host strings until after the last fixed entry.
    for (const auto& entry : entries) {
        if (entry.host.empty()) continue;
        u32 count = entry.host.size() + 1;
        put(count);
        put(0);
        put(count);
        size_t bytes = entry.host.size() * 2;
        std::memcpy(dst, entry.host.data(), bytes);
        dst += bytes;
        size_t padding = 2 + (bytes % 4 == 0 ? 2 : 0);
        std::memset(dst, 0, padding);
        dst += padding;
    }
    put(0);
    put(0);
    put(error ? 0x80070000u | (error & 0xffff) : 0);
    written = size;
    return st::SUCCESS;
}
} // namespace

NTSTATUS winhttp_rpc(u32 method, std::span<const u8> input, std::span<u8> output, u32& written) {
    written = 0;
    if (method != 0) return st::NOT_SUPPORTED;
    std::u16string target, pac, result;
    u32 flags;
    NTSTATUS status = decode({input}, target, pac, flags);
    if (!ok(status)) return status;
    // Direct sessions may still probe Connection Manager or autoconfig.
    // Only AUTO_DETECT or ALLOW_STATIC authorizes host proxy selection.
    constexpr u32 auto_detect = 1, allow_static = 0x200;
    if (pac.empty() && !(flags & (auto_detect | allow_static))) return reply(output, written, {12180, {}});
    if (pac.empty()) return reply(output, written, host_decision(target));
    u32 error = resolve_pac(pac, target, result);
    return reply(output, written, error ? ProxyDecision{error, {}} : pac_decision(result));
}
} // namespace nt
