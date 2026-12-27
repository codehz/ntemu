#include "winhttp_rpc.hpp"
#include "pac.hpp"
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
NTSTATUS decode(Reader in, std::u16string& target, std::u16string& pac) {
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
    if (!(options[0] & 2)) return st::NOT_SUPPORTED; // WINHTTP_AUTOPROXY_CONFIG_URL
    return pac.empty() ? st::INVALID_PARAMETER : st::SUCCESS;
}

struct Entry {
    Text host;
    u32 port = 0;
};

Text trim(Text s) {
    constexpr Text spaces = u" \t\r\n";
    auto start = s.find_first_not_of(spaces);
    return start == Text::npos ? Text{} : s.substr(start, s.find_last_not_of(spaces) - start + 1);
}

bool keyword(Text s, Text upper) {
    if (s.size() != upper.size()) return false;
    for (size_t i = 0; i < s.size(); ++i)
        if (s[i] != upper[i] && s[i] != upper[i] + 32) return false;
    return true;
}

bool parse(Text token, Entry& entry) {
    if (keyword(token, u"DIRECT")) return true;
    auto split = token.find_first_of(u" \t");
    if (split == Text::npos || !keyword(token.substr(0, split), u"PROXY")) return false;
    Text address = trim(token.substr(split));
    auto colon = address.rfind(u':');
    entry.host = address.substr(0, colon);
    if (entry.host.empty() || entry.host.find_first_of(u" \t\r\n/@") != Text::npos ||
        entry.host.find(u'\0') != Text::npos) return false;
    if (entry.host.find(u':') != Text::npos &&
        !(entry.host.starts_with(u'[') && entry.host.ends_with(u']'))) return false;
    if (colon == Text::npos) {
        entry.port = 80;
        return true;
    }
    for (auto c : address.substr(colon + 1)) {
        if (c < u'0' || c > u'9') return false;
        entry.port = entry.port * 10 + c - u'0';
        if (entry.port > 65535) return false;
    }
    return entry.port != 0;
}

NTSTATUS reply(std::span<u8> output, u32& written, u32 error, Text result) {
    std::vector<Entry> entries;
    size_t size = 48; // out DWORD, 32-byte result, null FC_SYSTEM_HANDLE, HRESULT
    if (!error) {
        while (!result.empty()) {
            auto end = result.find(u';');
            Entry entry;
            if (parse(trim(result.substr(0, end)), entry)) {
                if (entries.empty()) size += 4; // conformant array count
                size += 20; // two BOOLs, enum16 + pad, pointer, port + pad
                if (!entry.host.empty()) size += 12 + ((entry.host.size() * 2 + 5) & ~size_t(3));
                if (size > output.size() || size > UINT32_MAX) return st::BUFFER_TOO_SMALL;
                entries.push_back(entry);
            }
            if (end == Text::npos) break;
            result.remove_prefix(end + 1);
        }
        if (entries.empty()) error = 12166; // ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT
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
    for (auto entry : entries) {
        bool proxy = !entry.host.empty();
        put(proxy);
        put(0); // fBypass
        put(proxy ? 3 : 0); // INTERNET_SCHEME_HTTP
        put(proxy ? pointer : 0);
        put(entry.port);
        if (proxy) pointer += 4;
    }
    // Type 0x7a defers all host strings until after the last fixed entry.
    for (auto entry : entries) {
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
    NTSTATUS status = decode({input}, target, pac);
    if (!ok(status)) return status;
    u32 error = resolve_pac(pac, target, result);
    return reply(output, written, error, result);
}
} // namespace nt
