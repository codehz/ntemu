#include "proxy_adapter.hpp"
#include "ipc.hpp"
#include "lrpc.hpp"
#include "proxy.hpp"
#include "log.hpp"
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace nt {
namespace {
using Text = std::u16string_view;

template<class Word> struct Reader {
    std::span<const u8> bytes;

    bool take(void* dest, size_t size) {
        if (size > bytes.size()) return false;
        if (dest && size) std::memcpy(dest, bytes.data(), size);
        bytes = bytes.subspan(size);
        return true;
    }

    bool string(Word pointer, std::u16string* value = nullptr) {
        if (!pointer) return true;
        Word bounds[3];
        if (!take(bounds, sizeof(bounds)) || bounds[1] || !bounds[2] || bounds[2] > bounds[0])
            return false;
        if (bounds[2] > bytes.size() / 2) return false;
        size_t size = 2 * bounds[2];
        if (size > bytes.size() || bytes[size - 1] || bytes[size - 2]) return false;
        if (value) {
            value->resize(bounds[2] - 1);
            std::memcpy(value->data(), bytes.data(), size - 2);
            if (value->find(u'\0') != Text::npos) return false;
        }
        return take(nullptr, (size + sizeof(Word) - 1) & ~(sizeof(Word) - 1));
    }
};

// Method 0: only inline URL requests with no PAC, reserved data or
// connection profile. Leave every other shape to the native service.
template<class Word>
bool decode(Reader<Word> in, std::u16string& target, u32& flags) {
    Word url[4]; // three referents, then scheme and port
    struct Options { u32 flags, detect; Word pac, reserved; u32 extra, logon; } options;
    struct Settings { u32 values[6], bytes; Word profile; } settings;
    if (!in.take(url, sizeof(url)) || !in.string(url[0], &target) || !in.string(url[1]) ||
        !in.string(url[2]) || !in.take(&options, sizeof(options)) || options.pac || options.reserved ||
        (options.flags & 2) || !in.take(&settings, sizeof(settings)) || settings.bytes || settings.profile ||
        !in.bytes.empty() || target.empty()) return false;
    flags = options.flags;
    return true;
}

template<class Word>
void reply(std::vector<u8>& output, const ProxyDecision& decision) {
    constexpr bool wide = sizeof(Word) == 8;
    const auto& entries = decision.candidates;
    u32 error = decision.error;
    // Result struct, deferred array, null FC_SYSTEM_HANDLE and HRESULT.
    size_t size = wide ? 76 : 48;
    if (!entries.empty()) size += sizeof(Word);
    for (const auto& entry : entries) {
        size += wide ? 32 : 20;
        if (!entry.host.empty()) {
            size = (size + sizeof(Word) - 1) & ~(sizeof(Word) - 1);
            size += 3 * sizeof(Word) + ((entry.host.size() * 2 + 5) & ~size_t(3));
        }
    }
    if (size > 56 * 1024 - 64) return reply<Word>(output, {122, {}});
    output.assign(64 + size, 0);
    u8* dst = output.data() + 64;
    auto put = [&](u32 word) {
        std::memcpy(dst, &word, 4);
        dst += 4;
    };
    auto word = [&](Word n) {
        std::memcpy(dst, &n, sizeof(n));
        dst += sizeof(n);
    };
    word(0);
    word(entries.size());
    word(entries.empty() ? 0 : 0x20000);
    dst = output.data() + 64 + (wide ? 64 : 36);
    if (!entries.empty()) word(entries.size());
    Word pointer = 0x20000 + sizeof(Word);
    for (const auto& entry : entries) {
        bool proxy = !entry.host.empty();
        put(proxy);
        put(0); // fBypass
        word(proxy ? 3 : 0); // INTERNET_SCHEME_HTTP
        word(proxy ? pointer : 0);
        word(entry.port);
        if (proxy) pointer += sizeof(Word);
    }
    // Type 0x7a defers all host strings until after the last fixed entry.
    for (const auto& entry : entries) {
        if (entry.host.empty()) continue;
        u32 count = entry.host.size() + 1;
        if constexpr (wide) if ((dst - output.data()) % 8) dst += 4;
        word(count);
        word(0);
        word(count);
        size_t bytes = entry.host.size() * 2;
        std::memcpy(dst, entry.host.data(), bytes);
        dst += (bytes + 5) & ~size_t(3);
    }
    put(0);
    put(0);
    put(error ? 0x80070000u | (error & 0xffff) : 0);
}
} // namespace

// Caller-side compatibility policy, not an RPC listener. Leave explicit
// configuration, PAC and unrecognized requests to the actual service.
bool project_host_proxy(std::vector<u8>& message) {
    auto req = lrpc::parse_request(message);
    if (!req || req->opnum) return false;
    // RPCRT4 uses context 0 (NDR32) and 1 (NDR64) on the same binding.
    u32 context;
    std::memcpy(&context, message.data() + 56, sizeof(context));
    std::u16string target;
    u32 flags;
    if (context > 1 || !(context ? decode<u64>({req->input}, target, flags)
                                 : decode<u32>({req->input}, target, flags))) return false;
    // ALLOW_CM alone is also sent for explicit DIRECT. DEFAULT_PROXY reads
    // its static profile through the caller's WinHttpSettings view.
    if (!(flags & 0x201)) return false;
    const auto& settings = proxy_settings();
    if (settings.server.empty() && !settings.automatic) return false;
    if (guest_proxy_configured()) {
        LOG_TRACE("[proxy] using guest configuration");
        return false;
    }
    auto decision = host_decision(target);
    LOG_TRACE("[proxy] caller result: error=%u count=%zu port=%u", decision.error, decision.candidates.size(),
              decision.candidates.empty() ? 0 : decision.candidates.front().port);
    if (context) reply<u64>(message, decision);
    else reply<u32>(message, decision);
    PortMessage header{};
    header.total = message.size();
    header.length = header.total - sizeof(header);
    std::memcpy(message.data(), &header, sizeof(header));
    message[lrpc::kind_offset] = 3;
    std::memcpy(message.data() + lrpc::call_id_offset, &req->call_id, sizeof(req->call_id));
    return true;
}
} // namespace nt
