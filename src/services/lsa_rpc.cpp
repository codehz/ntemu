#include "lsa_rpc.hpp"
#include "scm_rpc.hpp"
#include "process_start.hpp"
#include "key_security.hpp"
#include <algorithm>
#include <cstring>
#include <string_view>

namespace nt {
NTSTATUS lsa_policy_rpc(ScmState& state, u32 method, std::span<const u8> input, std::span<u8> output, u32& written) {
    // The policy and SCM interfaces have disjoint associations. Reuse the
    // association's context table for lifetime, nonce and access tracking.
    if (method != 0 && method != 1 && method != 5) return st::NOT_SUPPORTED;
    if (input.size() != (method == 0 ? 32 : method == 1 ? 20 : 22)) return st::INVALID_PARAMETER;
    if (output.size() < 76) return st::BUFFER_TOO_SMALL;
    auto reply = [&](u32 bytes, NTSTATUS status) {
        written = bytes;
        std::memcpy(output.data() + bytes - 4, &status, 4);
        return st::SUCCESS;
    };
    std::fill_n(output.begin(), 76, 0);
    struct Context { u32 attributes, id, nonce[2], access; } ctx{};
    static_assert(sizeof(ctx) == 20);
    constexpr u32 view_local_information = 1;
    if (method == 0) { // OpenPolicy: local system, empty OBJECT_ATTRIBUTES
        if (!std::all_of(input.begin(), input.begin() + 28, [](u8 v) { return !v; }))
            return reply(24, st::INVALID_PARAMETER);
        std::memcpy(&ctx.access, input.data() + 28, 4);
        if (ctx.access & ~view_local_information) return reply(24, st::ACCESS_DENIED);
        ctx.id = ++state.next_id;
        std::memcpy(ctx.nonce, &state.nonce, 8);
        state.contexts.try_emplace(ctx.id, u"", ctx.access, 0);
        std::memcpy(output.data(), &ctx, sizeof(ctx));
        return reply(24, st::SUCCESS);
    }
    std::memcpy(&ctx, input.data(), sizeof(ctx));
    auto it = state.contexts.find(ctx.id);
    if (ctx.attributes || std::memcmp(ctx.nonce, &state.nonce, 8) || it == state.contexts.end() ||
        ctx.access != it->second.access) return reply(method == 1 ? 24 : 8, st::INVALID_HANDLE);
    if (method == 1) { // Close returns a null context.
        state.contexts.erase(it);
        return reply(24, st::SUCCESS);
    }
    u16 info;
    std::memcpy(&info, input.data() + 20, 2);
    if (info != 5) return reply(8, st::INVALID_INFO_CLASS);
    if (!(ctx.access & view_local_information)) return reply(8, st::ACCESS_DENIED);
    // PolicyAccountDomainInformation: NDR32 union, deferred unicode name
    // and conformant SID. The machine SID excludes the user's final RID.
    constexpr u32 fields[] = {0x20000, 5, 0x000a000a, 0x20004, 0x20008, 5, 0, 5};
    std::memcpy(output.data(), fields, sizeof(fields));
    std::memcpy(output.data() + 32, u"NTEMU", 10);
    output[44] = cm::kUserSid[1] - 1;
    std::memcpy(output.data() + 48, cm::kUserSid, sizeof(cm::kUserSid) - 4);
    output[49] = output[44];
    return reply(76, st::SUCCESS);
}

NTSTATUS lsa_rpc(u32 method, std::span<const u8> input, std::span<u8> output, u32& written,
                 std::span<const u8> caller_sid, ReplyAllocation& allocation) {
    // NDR32 offsets relative to the stub, not the ALPC or LRPC headers.
    auto word = [&](size_t offset) {
        u32 value;
        std::memcpy(&value, input.data() + offset, sizeof(value));
        return value;
    };
    auto put = [&](size_t index, u32 value) {
        std::memcpy(output.data() + index * sizeof(value), &value, sizeof(value));
    };
    if (method == 0 && input.size() == 8) {
        // SspiCli enumerates the local catalog before scanning user providers.
        if (output.size() < 32) return st::BUFFER_TOO_SMALL;
        written = 32;
        std::memset(output.data(), 0, written);
        put(1, 1); // binding count
        put(3, 1); // non-null NDR context UUID
        return st::SUCCESS;
    }
    if (method == 15 && input.size() == 44) {
        // GetUserNameExW: context, aligned CLIENT_ID and EXTENDED_NAME_FORMAT.
        std::u16string_view name;
        auto format = word(40) & 0xffff;
        if (std::ranges::equal(caller_sid, cm::kUserSid)) {
            if (format == 2) name = u"NTEMU\\user";
            else if (format == 3 || format == 13) name = u"user";
        } else if (std::ranges::equal(caller_sid, kLocalSystemSid)) {
            if (format == 2) name = u"NT AUTHORITY\\SYSTEM";
            else if (format == 3) name = u"SYSTEM";
        }
        u32 chars = name.size();
        u32 bytes = chars ? 28 + ((chars * 2 + 3) & ~3u) : 16;
        if (output.size() < bytes) return st::BUFFER_TOO_SMALL;
        written = bytes;
        std::memset(output.data(), 0, written);
        if (chars) {
            put(0, (chars * 2) * 0x10001); // UNICODE_STRING length and capacity
            put(1, 0x20000);
            put(2, chars);
            put(4, chars);
            std::memcpy(output.data() + 20, name.data(), chars * 2);
        } else {
            put(2, 1332); // ERROR_NONE_MAPPED
            put(3, st::UNSUCCESSFUL);
        }
        return st::SUCCESS;
    }
    // LsaCall: context, input length and conformant LPC message.
    constexpr u32 length = 0xd8;
    if (method != 3 || input.size() != 244 || word(20) != length || word(24) != length ||
        word(68) != 4 || word(92) || word(96)) return st::NOT_SUPPORTED;
    constexpr u32 bytes = 12 + length + 32 + 4;
    if (output.size() < bytes) return st::BUFFER_TOO_SMALL;
    // LsaFreeReturnBuffer releases the single allocation by name.
    constexpr char16_t description[] = u"ntemu\0Local SSPI catalog";
    allocation.bytes.resize(sizeof(description));
    std::memcpy(allocation.bytes.data(), description, sizeof(description));
    written = bytes;
    std::memset(output.data(), 0, written);
    put(0, length);
    put(1, 0x20000);
    put(2, length);
    constexpr size_t packet = 3;
    put(packet, 0xd800b0);
    put(packet + 10, 4); // GetBinding
    struct String { u16 length, capacity; u32 reserved; u64 data; };
    String strings[] = {{10, 12, 0, 0}, {sizeof(description) - 14, sizeof(description) - 12, 0, 12}};
    constexpr u32 start = (packet + 18) * 4;
    std::memcpy(output.data() + start, strings, sizeof(strings));
    allocation.slots = {start + offsetof(String, data), start + sizeof(String) + offsetof(String, data)};
    put(packet + 32, 1); // built-in SSPI dispatch
    put(packet + 33, 0x0001ffff); // version 1, no RPC authentication service
    return st::SUCCESS;
}
} // namespace nt
