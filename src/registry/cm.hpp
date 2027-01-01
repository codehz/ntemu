#pragma once

#include <array>
#include <span>
#include <string_view>
#include <vector>

#include "nt.hpp"
#include "logon.hpp"

namespace nt::cm {

// Request-time token snapshot; never persisted as part of a descriptor.
struct Subject {
    u32 groups = 15, privileges = 1u << 23;
    bool system = false;
    u64 logon_id = 0;
    u8 service_account = 0;
    ServiceSid service_sid{};
    TokenRestrictions restrictions{};
    DefaultDacl default_dacl{};
    u32 integrity = 0x2000;
    ExtraServiceSids extra_sids{};
};

using NameView = std::u16string_view;

// Stable mount slots, independent of which hive is first touched.
enum class HiveId : u32 { System = 1, Software, Default, User, Sam, Security, UserClasses };
struct BaseKeyRef {
    HiveId hive;
    u32 cell_offset;
};

// Top two bits distinguish NK, persistent, session and namespace identities.
struct KeyId {
    u64 value = 0;
    bool operator==(const KeyId&) const = default;
    static constexpr KeyId base(BaseKeyRef ref) {
        return {(static_cast<u64>(ref.hive) << 32) | ref.cell_offset};
    }
};

enum class RegistryView : u8 { Native, View32, View64 };
enum class KeyFlags : u32 { Volatile = 1, Link = 2 };
constexpr u32 kCreateVolatile = 1, kCreateLink = 2, kBackupRestore = 4, kOpenLink = 8;

struct KeyMetadata {
    u64 last_write = 0;
    u32 subkeys = 0, values = 0;
    u32 max_name_len = 0, max_class_len = 0;
    u32 max_value_name_len = 0, max_value_data_len = 0;
};

struct ValueView {
    NameView name;
    u32 type;
    std::span<const u8> data;
};

// Load the guest's upcase table before constructing any name indexes.
class Names {
public:
    NTSTATUS load(const std::string& path);
    char16_t upper(char16_t c) const;
    int compare(NameView a, NameView b) const;
    u32 hash(NameView name) const;

private:
    std::vector<u16> table_;
};

}  // namespace nt::cm
