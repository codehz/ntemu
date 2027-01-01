#pragma once
#include "nt.hpp"
#include "protocol.hpp"
#include "restrictions.hpp"

namespace nt::restrictions_wire {

inline void put_dacl(proto::BufOut& out, const DefaultDacl& acl) {
    out.w32(acl ? acl->size() : 0);
    if (acl) out.raw(acl->data(), acl->size());
}

inline DefaultDacl get_dacl(proto::BufIn& in) {
    const auto size = in.r32();
    if (!size) return {};
    if (!in.ok || size < 8 || size > 0xffff || size > in.n - in.at) {
        in.ok = false;
        return {};
    }
    const auto* bytes = in.p + in.at;
    in.at += size;
    return std::make_shared<const std::vector<u8>>(bytes, bytes + size);
}

// Compact subject-restriction codec shared by the file, sync and registry
// wire protocols. Unfiltered subjects cost one zero byte; filtered subjects
// carry the deny mask, write-only flag and packed restricting SIDs.
// The caller must have already captured the effective subject; the wire
// form never invents or weakens restrictions.
inline void put(proto::BufOut& out, const TokenRestrictions& r) {
    if (!r.filtered) {
        out.w8(0);
        return;
    }
    out.w8(1);
    out.w32(r.deny_only);
    out.w8(r.write_only ? 1 : 0);
    out.raw(&r.used, sizeof(r.used));
    if (r.used <= r.data.size()) out.raw(r.data.data(), r.used);
    // Package discriminator: absent, ordinary AppContainer, LPAC.
    out.w8(r.package.lpac ? 2 : r.package.active());
    if (r.package.active()) {
        out.raw(r.package.sid().data(), r.package.sid().size());
        const auto& caps = r.package.capabilities;
        out.w32(caps.used);
        if (caps.used && caps.used <= caps.data.size()) out.raw(caps.data.data(), caps.used);
    }
}

// Returns false on truncation, a malformed SID stream or an invalid
// restriction set. On success `r` is exactly the encoded value.
inline bool get(proto::BufIn& in, TokenRestrictions& r) {
    r = {};
    u8 flag = in.r8();
    if (!in.ok || flag > 1) return false;
    if (!flag) return true;
    r.filtered = true;
    r.deny_only = in.r32();
    auto write_only = in.r8();
    r.write_only = write_only != 0;
    r.used = static_cast<u16>(in.take(2, 0));
    if (!in.ok || write_only > 1 || r.used > r.data.size() || r.used > in.n - in.at) return false;
    std::memcpy(r.data.data(), in.p + in.at, r.used);
    in.at += r.used;
    auto packaged = in.r8();
    if (!in.ok || packaged > 2) return false;
    if (packaged) {
        r.package.lpac = packaged == 2;
        for (auto& byte : r.package.package_sid) byte = in.r8();
        auto& caps = r.package.capabilities;
        const auto n = in.r32();
        if (!in.ok || !r.package.active() || n > caps.data.size() || n > in.n - in.at) return false;
        caps.used = n;
        std::memcpy(caps.data.data(), in.p + in.at, n);
        in.at += n;
    }
    return in.ok && r.valid();
}

// Fail closed against a sender's logon snapshot: a filtered sender must
// present exactly its logon restrictions. `expected` is null when the
// sender has no logon snapshot (host process); any filtered claim from
// such a sender is unverifiable and rejected. Unfiltered senders must
// present an unfiltered set, so restrictions are never silently dropped
// or weakened in either direction.
inline bool sender_matches(const TokenRestrictions* expected, const TokenRestrictions& wire) {
    if (!expected) return !wire.filtered;
    return *expected == wire;
}

}  // namespace nt::restrictions_wire
