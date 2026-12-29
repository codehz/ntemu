#include "ole_window.hpp"
#include "kernel_client.hpp"
#include <cstring>
#include <map>
#include <unistd.h>

namespace nt::lrpc {
namespace {
struct RegistrationData {
    u32 cookie;
    std::vector<u8> object;
};

u32 word(std::span<const u8> bytes, size_t offset) {
    u32 value;
    std::memcpy(&value, bytes.data() + offset, sizeof(value));
    return value;
}
}

NTSTATUS ole_window_rpc(u64 caller, u64 resolver_context, u32 opnum, std::span<const u8> input,
                        std::span<u8> output, u32& written) {
    // The endpoint mapper dispatches calls serially on its attached host thread.
    static std::map<std::pair<u64, u32>, RegistrationData> windows;
    static u32 next_cookie = 0;
    if (opnum != 6 && opnum != 7) return st::NOT_SUPPORTED;
    if (input.size() < 24 || !resolver_context || word(input, 0) || word(input, 4) != u32(resolver_context) ||
        word(input, 8) != resolver_context >> 32 || word(input, 12) != caller || word(input, 16) != u32(getpid()))
        return st::INVALID_PARAMETER;
    u32 hwnd = word(input, 20);
    auto owner = client().ole_window_owner(caller, hwnd);
    if (!owner) return st::ACCESS_DENIED;
    const auto key = std::pair{owner, hwnd};
    auto it = windows.find(key);
    if (opnum == 6) {
        // Context, HWND, STDOBJREF, OXID_INFO, deferred DUALSTRINGARRAY, flags.
        if (caller != owner) return st::ACCESS_DENIED;
        if (input.size() < 228 || input.size() > 4096 || output.size() < 12 || word(input, 68) != caller ||
            !word(input, 120) || word(input, 132) != caller || word(input, 136) != u32(getpid()))
            return st::INVALID_PARAMETER;
        u32 n = word(input, 192);
        u32 bounds = word(input, 196);
        if (n < 4 || n != (bounds & 0xffff) || (bounds >> 16) != n - 2 || input.size() != 228 + ((2 * n + 7) & ~7u))
            return st::INVALID_PARAMETER;
        // Three deferred user-marshal handles must be null for local window registrations.
        for (size_t i = input.size() - 28; i < input.size() - 4; i += 8)
            if (word(input, i) != 0x50746457 || word(input, i + 4)) return st::INVALID_PARAMETER;
        if (it != windows.end()) return st::INVALID_PARAMETER;
        if (windows.size() >= 4096) {
            std::erase_if(windows, [](const auto& entry) {
                auto [pid, handle] = entry.first;
                return client().ole_window_owner(pid, handle) != pid;
            });
            if (windows.size() >= 4096) return st::NO_MEMORY;
        }
        if (!client().ole_window_owner(caller, hwnd, input.subspan(24, 40))) return st::ACCESS_DENIED;
        if (!++next_cookie) ++next_cookie;
        windows.emplace(key, RegistrationData{next_cookie, {input.begin() + 24, input.end() - 4}});
        u32 result[]{next_cookie, 0, 0};
        std::memcpy(output.data(), result, sizeof(result));
        written = sizeof(result);
    } else {
        if (input.size() != 32 || it == windows.end() || word(input, 24) != it->second.cookie) return st::INVALID_PARAMETER;
        if (word(input, 28) > 1) return st::INVALID_PARAMETER;
        bool revoke = word(input, 28) != 0;
        if (revoke && owner != caller) return st::ACCESS_DENIED;
        if (revoke && !client().ole_window_owner(caller, hwnd, {}, true)) return st::ACCESS_DENIED;
        auto& object = it->second.object;
        if (output.size() < object.size() + 8) return st::BUFFER_TOO_SMALL;
        std::memcpy(output.data(), object.data(), object.size());
        std::memset(output.data() + object.size(), 0, 8);
        written = object.size() + 8;
        if (revoke) windows.erase(it);
    }
    return st::SUCCESS;
}
}
