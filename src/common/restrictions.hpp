#pragma once
#include "nt.hpp"
#include <array>
#include <cstring>
#include <span>

#include <memory>
#include <vector>

namespace nt {
// An absent override uses the account default. An empty ACL still has an
// eight-byte ACL header and denies access; it is not a null DACL.
using DefaultDacl = std::shared_ptr<const std::vector<u8>>;

// Packed restricting SIDs, independent of the normal group list. This value
// crosses the broker boundary; no guest pointers or allocated state.
struct TokenRestrictions {
    u32 deny_only = 0;
    bool write_only = false;
    bool filtered = false;
    u16 used = 0;
    std::array<u8, 256> data{};

    static size_t sid_size(std::span<const u8> sid) {
        if (sid.size() < 8 || sid[0] != 1 || sid[1] > 15) return 0;
        size_t size = 8 + 4 * sid[1];
        return size <= sid.size() ? size : 0;
    }
    bool append(std::span<const u8> sid) {
        if (sid.empty() || sid_size(sid) != sid.size() || used + sid.size() > data.size()) return false;
        std::memcpy(data.data() + used, sid.data(), sid.size());
        used += sid.size();
        return true;
    }
    bool contains(std::span<const u8> sid) const {
        if (used > data.size()) return false;
        auto rest = std::span(data).first(used);
        while (!rest.empty()) {
            auto size = sid_size(rest);
            if (!size) return false;
            if (size == sid.size() && !std::memcmp(rest.data(), sid.data(), size)) return true;
            rest = rest.subspan(size);
        }
        return false;
    }
    u32 count() const {
        if (used > data.size()) return 0;
        auto rest = std::span(data).first(used);
        u32 n = 0;
        while (!rest.empty()) {
            auto size = sid_size(rest);
            if (!size) return 0;
            rest = rest.subspan(size);
            ++n;
        }
        return n;
    }
    bool valid() const {
        return (filtered || (!deny_only && !write_only && !used)) && (!used || count() != 0);
    }
    bool operator==(const TokenRestrictions&) const = default;
};
static_assert(sizeof(TokenRestrictions) == 264);
} // namespace nt
