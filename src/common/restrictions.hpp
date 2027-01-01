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
struct PackedSids {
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
    bool operator==(const PackedSids&) const = default;
};

struct PackageIdentity {
    std::array<u8, 40> package_sid{};
    PackedSids capabilities;
    bool lpac = false;
    bool active() const { return package_sid[0] != 0; }
    std::span<const u8> sid() const { return package_sid; }
    bool contains(std::span<const u8> value) const {
        return active() && ((value.size() == package_sid.size() && !std::memcmp(value.data(), package_sid.data(), value.size())) ||
                            capabilities.contains(value));
    }
    // Implicit package groups match ACEs but never confer ownership.
    static constexpr u8 all_restricted[] = {1,2,0,0,0,0,0,15,2,0,0,0,2,0,0,0};
    bool matches_ace(std::span<const u8> value) const {
        static constexpr u8 all_packages[] = {1,2,0,0,0,0,0,15,2,0,0,0,1,0,0,0};
        if (!active()) return false;
        if (value.size() == sizeof(all_restricted) &&
            (!std::memcmp(value.data(), all_restricted, sizeof(all_restricted)) ||
             (!lpac && !std::memcmp(value.data(), all_packages, sizeof(all_packages))))) return true;
        return contains(value);
    }
    bool valid() const {
        if (!active()) return !lpac && !capabilities.used && package_sid == std::array<u8, 40>{};
        constexpr u8 prefix[] = {1,8,0,0,0,0,0,15,2,0,0,0};
        if (std::memcmp(package_sid.data(), prefix, sizeof(prefix)) || capabilities.used > capabilities.data.size())
            return false;
        auto bytes = std::span(capabilities.data).first(capabilities.used);
        constexpr u8 authority[] = {0,0,0,0,0,15,3,0,0,0};
        while (!bytes.empty()) {
            const auto n = PackedSids::sid_size(bytes);
            if (n < 16 || std::memcmp(bytes.data()+2, authority, sizeof(authority))) return false;
            bytes = bytes.subspan(n);
        }
        return true;
    }
    bool operator==(const PackageIdentity&) const = default;
};

struct TokenRestrictions : PackedSids {
    bool write_only = false;
    bool filtered = false;
    u32 deny_only = 0;
    PackageIdentity package{};
    bool valid() const {
        return (filtered || (!deny_only && !write_only && !used && !package.active())) &&
               (!used || count() != 0) && package.valid();
    }
    bool operator==(const TokenRestrictions&) const = default;
};
static_assert(sizeof(TokenRestrictions) == 564);
} // namespace nt
