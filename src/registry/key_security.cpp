#include "key_security.hpp"
#include "registry.hpp"
#include "process_start.hpp"
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>

namespace nt::cm {

namespace {
using Bytes = std::vector<u8>;
using View = std::span<const u8>;
constexpr Mapping key_mapping{0x20019, 0x20006, 0x20019, 0xf003f};
constexpr u32 maximum = 0x02000000;
constexpr u16 present = 4, protected_acl = 0x1000, inherited = 0x400;
constexpr u8 container = 2, no_propagate = 4, inherit_only = 8;
struct SD {
    u16 control = 0;
    View owner, group, sacl, dacl;
};

template<class T> T get(View v, size_t i) {
    T value;
    std::memcpy(&value, v.data() + i, sizeof(value));
    return value;
}
template<class T> void put(Bytes& v, size_t i, T value) {
    std::memcpy(v.data() + i, &value, sizeof(value));
}

size_t sid_size(View v) {
    if (v.size() < 8 || v[0] != 1 || v[1] > 15) return 0;
    size_t n = 8 + 4 * v[1];
    return n <= v.size() ? n : 0;
}

// Validate once before walking any ACE. DACL types without an implemented
// access check cannot safely be ignored (in particular conditional denies).
bool acl_valid(View v, bool dacl) {
    if (v.size() < 8 || (v[0] != 2 && v[0] != 4) || v.size() % 4) return false;
    unsigned count = get<u16>(v, 4);
    v = v.subspan(8);
    while (count--) {
        if (v.size() < 4) return false;
        size_t n = get<u16>(v, 2);
        if (n < 4 || n % 4 || n > v.size()) return false;
        if (dacl) {
            if (n < 16) return false;
            auto size = sid_size(v.subspan(8, n - 8));
            if (!size) return false;
            // RtlCreateAndSetSD reserves a trailing DWORD in ordinary ACEs.
            // The SID is self-sized; only callback grants carry opaque data.
            if (v[0] != 9 && (v[0] > 1 || (size != n - 8 && size != n - 12))) return false;
        }
        v = v.subspan(n);
    }
    return true;
}

bool parse(View v, SD& sd) {
    if (v.size() < 20 || v[0] != 1) return false;
    sd.control = get<u16>(v, 2);
    if (!(sd.control & 0x8000)) return false;
    View* fields[] = {&sd.owner, &sd.group, &sd.sacl, &sd.dacl};
    for (unsigned i = 0; i < 4; ++i) {
        size_t off = get<u32>(v, 4 + 4*i);
        if (!off) continue;
        if (off < 20 || off % 4 || off > v.size()-8) return false;
        View tail = v.subspan(off);
        size_t n = i < 2 ? sid_size(tail) : get<u16>(tail, 2);
        if (!n || n > tail.size()) return false;
        *fields[i] = tail.first(n);
        if (i >= 2 && (!(sd.control & (i == 2 ? 16 : present)) || !acl_valid(*fields[i], i == 3))) return false;
    }
    return true;
}

Bytes pack(const SD& sd) {
    Bytes out(20);
    out.reserve(20 + sd.owner.size() + sd.group.size() + sd.sacl.size() + sd.dacl.size());
    out[0] = 1;
    put<u16>(out, 2, sd.control | 0x8000);
    unsigned pos = 4;
    for (View field : {sd.owner, sd.group, sd.sacl, sd.dacl}) {
        if (!field.empty()) {
            put<u32>(out, pos, out.size());
            out.insert(out.end(), field.begin(), field.end());
        }
        pos += 4;
    }
    return out;
}

Bytes default_acl(View owner, u32 mask, u32 public_access = 0, u8 flags = 0, View additional = {}) {
    Bytes acl(8);
    acl[0] = 2;
    auto allow = [&](View sid, u32 rights) {
        auto pos = acl.size();
        acl.resize(pos + 8);
        acl[pos + 1] = flags;
        put<u16>(acl, pos + 2, 8 + sid.size());
        put<u32>(acl, pos + 4, rights);
        acl.insert(acl.end(), sid.begin(), sid.end());
        ++acl[4];
    };
    allow(owner, mask);
    if (!std::ranges::equal(owner, kLocalSystemSid)) allow(kLocalSystemSid, mask);
    if (public_access) allow(world, public_access);
    if (!additional.empty()) allow(additional, public_access);
    put<u16>(acl, 2, acl.size());
    return acl;
}

bool same(View a, View b) { return std::ranges::equal(a, b); }

bool load(View v, SD& sd) {
    if (!v.empty()) return parse(v, sd);
    View profile = profile_sid();
    static const Bytes acl = default_acl(profile, key_mapping.all);
    sd = {present, profile, profile, {}, acl};
    return true;
}

constexpr auto& all_restricted = PackageIdentity::all_restricted;
// Membership for one DACL walk. `deny_ace` selects deny-only matching: a
// deny-only group matches deny ACEs only, never allow ACEs. In the
// restricting pass only packed restricting SIDs match (presence-based);
// the token's own groups and the user SID are invisible there. In the
// package pass implicit package groups, package SID and capabilities
// match both allow and deny ACEs.
bool member(View sid, const Subject& subject, View user, bool deny_ace, bool restricting, bool package = false) {
    if (package) return subject.restrictions.package.matches_ace(sid);
    if (restricting) return subject.restrictions.contains(sid);
    if (same(sid, user)) return true;
    u32 mask = deny_ace ? subject.groups | subject.restrictions.deny_only
                        : subject.groups & ~subject.restrictions.deny_only;
    if ((mask & service_groups) && (mask & service_sid_bit(subject.service_sid, subject.extra_sids, sid))) return true;
    if (subject.logon_id && sid.size() == 20 && !std::memcmp(sid.data(), logon_prefix, sizeof(logon_prefix))) {
        return (mask & logon_group) && get<u32>(sid, 12) == u32(subject.logon_id >> 32) &&
               get<u32>(sid, 16) == u32(subject.logon_id);
    }
    for (unsigned i = 0; i < std::size(group_sids); ++i)
        if ((mask & (1u << i)) && same(sid, group_sids[i])) return true;
    return false;
}



template<class F> void each_ace(View acl, F visit) {
    if (acl.empty()) return;
    unsigned count = get<u16>(acl, 4);
    acl = acl.subspan(8);
    while (count--) {
        auto ace = acl.first(get<u16>(acl, 2));
        visit(ace);
        acl = acl.subspan(ace.size());
    }
}

NTSTATUS principals(const SD& sd, u32 info, View user) {
    if ((info & 1) && !same(sd.owner, user)) return 0xc000005a; // INVALID_OWNER
    if ((info & 2) && sd.group.empty()) return 0xc000005b; // INVALID_PRIMARY_GROUP
    return st::SUCCESS;
}
}  // namespace
u32 map_access(u32 mask, Mapping mapping) {
    u32 rights = mask & 0x0fffffff;
    if (mask & 0x10000000) rights |= mapping.all;
    if (mask & 0x20000000) rights |= mapping.execute;
    if (mask & 0x40000000) rights |= mapping.write;
    if (mask & 0x80000000) rights |= mapping.read;
    return rights;
}

std::span<const u8> profile_sid() {
    // Provisioning and logon always use separate processes. Never change a
    // running process's profile in response to a file replacement.
    static const auto profile = [] {
        std::array<u8, 28> sid{};
        if (const char* instance = std::getenv("NTEMU_INSTANCE")) {
            std::ifstream in(std::string(instance) + "/account.sid", std::ios::binary);
            const u32 prefix[] = {0x501, 0x05000000, 21};
            if (in.read(reinterpret_cast<char*>(sid.data()), sid.size()) && in.peek() == EOF &&
                !std::memcmp(sid.data(), prefix, sizeof(prefix)) && get<u32>(sid, 24) == 500) return sid;
        }
        sid[0] = 0;
        return sid;
    }();
    return profile[0] ? View(profile) : View(kLocalSystemSid);
}

std::u16string sid_text(std::span<const u8> sid) {
    if (sid_size(sid) != sid.size() || sid.empty()) return {};
    std::u16string out = u"S-1-";
    auto append = [&](u64 value) {
        char buf[24];
        std::snprintf(buf, sizeof(buf), "%llu", static_cast<unsigned long long>(value));
        for (const char* p = buf; *p; ++p) out += static_cast<char16_t>(*p);
    };
    append(sid[7] | (static_cast<u64>(sid[6]) << 8) | (static_cast<u64>(sid[5]) << 16) |
           (static_cast<u64>(sid[4]) << 24) | (static_cast<u64>(sid[3]) << 32) |
           (static_cast<u64>(sid[2]) << 40));
    for (unsigned i = 0; i < sid[1]; ++i) {
        out += u'-';
        append(static_cast<u32>(sid[8 + 4 * i]) | (static_cast<u32>(sid[9 + 4 * i]) << 8) |
               (static_cast<u32>(sid[10 + 4 * i]) << 16) | (static_cast<u32>(sid[11 + 4 * i]) << 24));
    }
    return out;
}

View subject_sid(const Subject& subject) {
    static constexpr u8 local[] = {1,1,0,0,0,0,0,5,19,0,0,0};
    static constexpr u8 network[] = {1,1,0,0,0,0,0,5,20,0,0,0};
    if (subject.service_account == 19) return local;
    if (subject.service_account == 20) return network;
    return subject.system ? View(kLocalSystemSid) : profile_sid();
}

bool valid_dacl(View acl) {
    return acl.size() >= 8 && get<u16>(acl, 2) == acl.size() && acl_valid(acl, true);
}

bool valid_security(const Bytes& v) {
    SD sd;
    return parse(v, sd);
}

NTSTATUS single_allow_sid(const Bytes& v, u32 required, Bytes& sid) {
    SD sd;
    if (!parse(v, sd)) return invalid_sd;
    if (!sd.sacl.empty() || sd.dacl.empty() || get<u16>(sd.dacl, 4) != 1) return st::NOT_SUPPORTED;
    auto ace = sd.dacl.subspan(8);
    if (ace[0] || ace[1] || get<u32>(ace, 4) != required) return st::NOT_SUPPORTED;
    sid.assign(ace.begin() + 8, ace.begin() + 8 + sid_size(ace.subspan(8)));
    return st::SUCCESS;
}

Bytes namespace_key_security() {
    // Namespace containers are readable; individual hives retain their
    // image ACLs. This ACE does not propagate to children.
    const auto profile = profile_sid();
    return pack({present, profile, profile, {}, default_acl(profile, key_mapping.all, key_mapping.read, 0, all_restricted)});
}

Bytes service_profile_security(View owner) {
    return pack({present, owner, owner, {}, default_acl(owner, key_mapping.all, 0, container)});
}

const Bytes& default_file_security(u8 account) {
    // Unlabelled host files project the same owner rights for each guest
    // account. A stored NT descriptor always takes precedence.
    if (account == 19 || account == 20) {
        auto descriptor = [](u8 account) {
            Subject owner;
            owner.service_account = account;
            auto sid = subject_sid(owner);
            return pack({present, sid, sid, {}, default_acl(sid, file_mapping.all)});
        };
        static const Bytes local = descriptor(19), network = descriptor(20);
        return account == 19 ? local : network;
    }
    const auto profile = profile_sid();
    static const Bytes descriptor = pack({present, profile, profile, {}, default_acl(profile, file_mapping.all)});
    return descriptor;
}

Bytes known_dll_directory_security() {
    // Ldr queries and traverses KnownDlls before loading KernelBase. No
    // directory mutation or inherited grants; each image has its own SD.
    auto acl = default_acl(kLocalSystemSid, directory_mapping.all, 0x20003, 0, all_restricted);
    return pack({present, kLocalSystemSid, kLocalSystemSid, {}, acl});
}

constexpr u8 low_label[] = {2,0,28,0,1,0,0,0, 17,0,20,0,1,0,0,0, 1,1,0,0,0,0,0,16,0,16,0,0};

Bytes rpc_directory_security() {
    // Win11 SMSS creates separate effective and inherit-only ACEs. RPCRT4
    // also queries this directory to derive its default interface descriptor.
    constexpr u8 restricted[] = {1,1,0,0,0,0,0,5,12,0,0,0};
    constexpr u8 creator[] = {1,1,0,0,0,0,0,3,0,0,0,0};
    Bytes acl(8);
    acl[0] = 2;
    auto allow = [&](View sid, u32 access, u8 flags) {
        auto pos = acl.size();
        acl.resize(pos + 8);
        acl[pos+1] = flags;
        put<u16>(acl, pos+2, 8 + sid.size());
        put<u32>(acl, pos+4, access);
        acl.insert(acl.end(), sid.begin(), sid.end());
        ++acl[4];
    };
    constexpr u32 rwx = 0xe0000000, full = 0x10000000;
    constexpr u8 children = 1 | container | inherit_only;
    allow(world, map_access(rwx, directory_mapping), 0);
    allow(restricted, map_access(rwx, directory_mapping), 0);
    allow(admins, directory_mapping.all, 0);
    allow(world, rwx, children);
    allow(restricted, rwx, children);
    allow(admins, full, children);
    allow(creator, full, children);
    put<u16>(acl, 2, acl.size());
    // Low-integrity callers can publish their own callbacks. The mandatory
    // label has no inheritance flags; endpoint DACLs still govern connects.
    return pack({present | 16, kLocalSystemSid, kLocalSystemSid, low_label, acl});
}

Bytes restricted_directory_security() {
    // KERNELBASE falls back to BaseNamedObjects\\Restricted when it can
    // traverse, but cannot create objects in the ordinary session directory.
    constexpr u8 restricted[] = {1,1,0,0,0,0,0,5,12,0,0,0};
    auto acl = default_acl(kLocalSystemSid, directory_mapping.all, 0x2000f, 0, restricted);
    return pack({present | 16, kLocalSystemSid, kLocalSystemSid, low_label, acl});
}

NTSTATUS create_object_security(View owner, Bytes& v, Mapping mapping, const DefaultDacl& fallback, u32 public_access) {
    SD sd;
    if (!v.empty() && !parse(v, sd)) return invalid_sd;
    if (sd.control & 16) return st::PRIVILEGE_NOT_HELD;
    if (sd.owner.empty()) sd.owner = owner;
    if (sd.group.empty()) sd.group = owner;
    auto s = principals(sd, 3, owner);
    if (!ok(s)) return s;
    Bytes acl;
    if (!(sd.control & present)) {
        if (fallback) {
            if (!valid_dacl(*fallback)) return invalid_acl;
            sd.dacl = *fallback;
        } else {
            acl = default_acl(owner, mapping.all, public_access);
            sd.dacl = acl;
        }
        sd.control |= present;
    }
    v = pack(sd);
    return st::SUCCESS;
}

NTSTATUS key_access(const Bytes& v, u32 desired, u32& granted, const Subject& subject) {
    return access_check(v, desired & ~0x300u, granted, subject, key_mapping, subject_sid(subject));
}

NTSTATUS access_check(const Bytes& v, u32 desired, u32& granted, const Subject& subject, Mapping mapping,
                      View user, View additional_sid) {
    granted = 0;
    SD sd;
    if (!load(v, sd)) return invalid_sd;
    if (desired & 0x01000000) return st::PRIVILEGE_NOT_HELD;
    // Write-like rights are write-only gated: generic-write bits plus
    // DELETE, WRITE_DAC and WRITE_OWNER. READ_CONTROL and SYNCHRONIZE
    // ride along in the generic-write mapping but are shared standard
    // rights, not write-like, so they stay out of the gate.
    u32 write_mask = (mapping.write & ~0x120000u) | 0x10000u | 0x40000u | 0x80000u;
    const bool restricted = subject.restrictions.filtered && subject.restrictions.used != 0;
    bool owner = same(sd.owner, user);
    // Both passes honor ACE order. An OWNER RIGHTS ACE suppresses implicit grants.
    // The package pass is independent of the restricting pass: a package
    // identity may still hold a full (non-filtered) token.
    enum class Pass { Ordinary, Restricting, Package };
    auto walk = [&](Pass pass) {
        u32 allowed = sd.dacl.empty() ? mapping.all : 0;
        bool owner_rights = false;
        u32 denied = 0;
        each_ace(sd.dacl, [&](View ace) {
            if ((ace[1] & inherit_only) || ace[0] == 9) return;
            static constexpr u8 owner_sid[] = {1,1,0,0,0,0,0,3,4,0,0,0};
            View sid = ace.subspan(8, sid_size(ace.subspan(8)));
            if (owner && same(sid, owner_sid)) {
                owner_rights = true;
                if (pass == Pass::Restricting && !subject.restrictions.contains(sd.owner)) return;
                if (pass == Pass::Package && !subject.restrictions.package.contains(sd.owner)) return;
            }
            else if (!(pass == Pass::Ordinary && same(sid, additional_sid)) &&
                     !member(sid, subject, user, ace[0] != 0, pass == Pass::Restricting, pass == Pass::Package)) return;
            // GenericAll expands GENERIC_ALL; it is not a valid-access mask.
            // COM supplies only GenericExecute and uses explicit local rights.
            u32 mask = map_access(get<u32>(ace, 4), mapping);
            if (mapping.all) mask &= mapping.all;
            if (ace[0]) denied |= mask & ~allowed;
            else allowed |= mask & ~denied;
        });
        // Owner rights do not count as a package grant: in the package
        // pass only an explicit package, capability or package group ACE counts.
        if (owner && !owner_rights && (pass == Pass::Ordinary ||
                (pass == Pass::Restricting && subject.restrictions.contains(sd.owner)) ||
                (pass == Pass::Package && subject.restrictions.package.contains(sd.owner))))
            allowed |= 0x60000 & mapping.all;
        return allowed;
    };
    u32 allowed = walk(Pass::Ordinary);
    if ((desired & 0x80000) && (subject.privileges & (1u << 9))) allowed |= 0x80000;
    if (restricted) {
        u32 r_allowed = walk(Pass::Restricting);
        if (subject.restrictions.write_only) allowed = (allowed & ~write_mask) | (allowed & r_allowed & write_mask);
        else allowed &= r_allowed;
    }
    if (subject.restrictions.package.active()) {
        // A package's effective rights are the intersection of its
        // ordinary rights and what the package identity is granted. Deny
        // ACEs matching the package identity already subtract through
        // the negative-mask logic in walk().
        allowed &= walk(Pass::Package);
    }
    // Unlabelled objects default to medium integrity and NO_WRITE_UP.
    // Mandatory denials also constrain owner rights and MAXIMUM_ALLOWED.
    bool labelled = false, invalid_label = false;
    each_ace(sd.sacl, [&](View ace) {
        if (ace[0] != 0x11 || (ace[1] & inherit_only)) return;
        if (ace.size() != 20 || get<u32>(ace, 8) != 0x101 || get<u32>(ace, 12) != 0x10000000) {
            invalid_label = true;
            return;
        }
        labelled = true;
        if (subject.integrity >= get<u32>(ace, 16)) return;
        const u32 policy = get<u32>(ace, 4);
        if (policy & 1) allowed &= ~write_mask;
        if (policy & 2) allowed &= ~mapping.read;
        if (policy & 4) allowed &= ~mapping.execute;
    });
    if (invalid_label) return invalid_sd;
    if (!labelled && subject.integrity < 0x2000) allowed &= ~write_mask;
    u32 requested = map_access(desired, mapping) & ~maximum;
    if ((requested & ~allowed) || ((desired & maximum) && !allowed)) return st::ACCESS_DENIED;
    granted = desired & maximum ? allowed : requested;
    return st::SUCCESS;
}

NTSTATUS query_security(const Bytes& v, u32 info, Bytes& out) {
    if (info & 8) return st::PRIVILEGE_NOT_HELD;
    if (!info || (info & ~0x17u)) return st::INVALID_PARAMETER;
    SD sd;
    if (!load(v, sd)) return invalid_sd;
    SD result;
    if (info & 1) { result.owner = sd.owner; result.control |= sd.control & 1; }
    if (info & 2) { result.group = sd.group; result.control |= sd.control & 2; }
    if (info & 4) { result.dacl = sd.dacl; result.control |= sd.control & 0x150c; }
    if (info & 16) {
        if (!sd.sacl.empty() && (get<u16>(sd.sacl, 4) != 1 || sd.sacl.size() < 28 || sd.sacl[8] != 17))
            return st::NOT_SUPPORTED;
        result.sacl = sd.sacl;
        result.control |= sd.control & 16;
    }
    out = pack(result);
    return st::SUCCESS;
}

NTSTATUS set_security(Bytes& v, u32 info, const Bytes& supplied, View user) {
    if (info & 0x50000008) return st::PRIVILEGE_NOT_HELD;
    u32 protection = info & 0xa0000000;
    if (!(info & 0x17) || info & ~0xa0000017u || (protection && !(info & 4)) || protection == 0xa0000000)
        return st::INVALID_PARAMETER;
    SD sd, input;
    if (!load(v, sd) || !parse(supplied, input)) return invalid_sd;
    auto s = principals(input, info, user);
    if (!ok(s)) return s;
    if (info & 16) { // LABEL_SECURITY_INFORMATION: one SYSTEM_MANDATORY_LABEL_ACE.
        const auto acl = input.sacl;
        constexpr u8 authority[] = {1,1,0,0,0,0,0,16};
        if (acl.size() < 28 || get<u16>(acl, 4) != 1 || acl[8] != 17 || get<u16>(acl, 10) != 20 ||
            (get<u32>(acl, 12) & ~7u) || !same(acl.subspan(16, 8), authority)) return invalid_sd;
        if (!sd.sacl.empty() && (get<u16>(sd.sacl, 4) != 1 || sd.sacl.size() < 28 || sd.sacl[8] != 17))
            return st::NOT_SUPPORTED;
        sd.sacl = acl;
        sd.control |= 16;
    }
    if (info & 1) { sd.owner = input.owner; sd.control &= ~1; }
    if (info & 2) { sd.group = input.group; sd.control &= ~2; }
    if (info & 4) {
        if (!(input.control & present)) return invalid_sd;
        sd.dacl = input.dacl;
        sd.control = (sd.control & ~0x50c) | (input.control & 0x50c);
        if (protection == 0x80000000) sd.control |= protected_acl;
        if (protection == 0x20000000) sd.control &= ~protected_acl;
    }
    v = pack(sd);
    return st::SUCCESS;
}

enum class Child { Key, Directory, File, Port };

static NTSTATUS inherit_security(const Bytes& parent, const Bytes& supplied, Bytes& out, const Subject& subject, Child child) {
    u32 grant;
    auto status = child == Child::Key ? key_access(parent, 4, grant, subject) :
        child == Child::Port ? access_check(parent, 4, grant, subject, directory_mapping, subject_sid(subject)) :
        access_check(parent, child == Child::Directory ? 4 : 2, grant, subject, file_mapping, subject_sid(subject));
    if (!ok(status)) return status;
    SD p, sd;
    if (!load(parent, p) || (!supplied.empty() && !parse(supplied, sd))) return invalid_sd;
    if (sd.control & 16) {
        if (child != Child::Port) return st::PRIVILEGE_NOT_HELD;
        // Public RPC ports can carry mandatory labels, not arbitrary audit ACEs.
        bool labels_only = true;
        each_ace(sd.sacl, [&](View ace) {
            if (ace[0] != 17 || ace.size() != 20 || sid_size(ace.subspan(8)) != 12 || ace[15] != 16)
                labels_only = false;
        });
        if (!labels_only) return st::PRIVILEGE_NOT_HELD;
    }
    View user = subject_sid(subject);
    if (sd.owner.empty()) sd.owner = user;
    if (sd.group.empty()) sd.group = user;
    status = principals(sd, 3, user);
    if (!ok(status)) return status;
    bool explicit_acl = sd.control & present;
    Bytes creator_acl;
    if (!explicit_acl && child == Child::Port) {
        // Preserve the creator's access when the directory only supplies
        // supplementary system/service grants for inherited port ACLs.
        if (subject.default_dacl) {
            if (!valid_dacl(*subject.default_dacl)) return invalid_acl;
            sd.dacl = *subject.default_dacl;
        } else {
            creator_acl = default_acl(user, port_mapping.all);
            sd.dacl = creator_acl;
        }
        sd.control |= present;
    }
    Bytes acl;
    if (!(sd.control & protected_acl) && (!explicit_acl || !sd.dacl.empty())) {
        unsigned count = 0;
        auto append = [&](View ace, u8 flags, View sid) {
            if (acl.empty()) acl = {2,0,0,0,0,0,0,0};
            size_t pos = acl.size();
            acl.insert(acl.end(), ace.begin(), ace.begin()+8);
            acl.insert(acl.end(), sid.begin(), sid.end());
            acl[pos+1] = flags;
            put<u16>(acl, pos+2, 8 + sid.size());
            ++count;
        };
        each_ace(sd.dacl, [&](View ace) { append(ace, ace[1], ace.subspan(8)); });
        unsigned explicit_count = count;
        each_ace(p.dacl, [&](View ace) {
            u8 flags = (ace[1] & ~inherit_only) | 0x10;
            if (child == Child::File || child == Child::Port) {
                if (!(flags & 1)) return;
                flags &= ~7;
            } else if (!(flags & container)) {
                // Object-only ACEs pass through directories without applying to them.
                if (child == Child::Directory && (flags & 1) && !(flags & no_propagate))
                    append(ace, flags | inherit_only, ace.subspan(8));
                return;
            } else if (flags & no_propagate) flags &= ~7;
            View sid = ace.subspan(8);
            if (ace[0] != 9) sid = sid.first(sid_size(sid));
            static constexpr u8 creator[] = {1,1,0,0,0,0,0,3,0,0,0,0};
            static constexpr u8 group[] = {1,1,0,0,0,0,0,3,1,0,0,0};
            if (same(sid, creator) || same(sid, group)) {
                append(ace, flags & ~3, same(sid, creator) ? sd.owner : sd.group);
                if (!(flags & 3)) return;
                flags |= inherit_only;
            }
            append(ace, flags, sid);
        });
        if (count != explicit_count) {
            if (acl.size() > 0xffff) return invalid_sd;
            put<u16>(acl, 2, acl.size());
            put<u16>(acl, 4, count);
            sd.dacl = acl;
            sd.control |= present | inherited;
        }
    }
    if (!(sd.control & present)) {
        if (subject.default_dacl) {
            if (!valid_dacl(*subject.default_dacl)) return invalid_acl;
            sd.dacl = *subject.default_dacl;
        } else {
            acl = default_acl(user, child == Child::Key ? key_mapping.all : file_mapping.all);
            sd.dacl = acl;
        }
        sd.control |= present;
    }
    out = pack(sd);
    return st::SUCCESS;
}

NTSTATUS create_port_security(const Bytes& parent, const Bytes& supplied, Bytes& out, const Subject& subject) {
    return inherit_security(parent, supplied, out, subject, Child::Port);
}

NTSTATUS create_security(const Bytes& parent, const Bytes& supplied, Bytes& out, const Subject& subject) {
    return inherit_security(parent, supplied, out, subject, Child::Key);
}

NTSTATUS create_file_security(const Bytes& parent, const Bytes& supplied, Bytes& out, const Subject& subject, bool directory) {
    return inherit_security(parent.empty() ? default_file_security(subject.service_account) : parent, supplied, out, subject,
                            directory ? Child::Directory : Child::File);
}
}  // namespace nt::cm
