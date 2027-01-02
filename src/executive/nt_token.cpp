#include <bit>
#include <cstring>
#include <algorithm>
#include <memory>
#include <mutex>
#include <utility>
#include <vector>

#include "key_security.hpp"
#include "kernel_client.hpp"
#include "boot.hpp"
#include "fs.hpp"
#include "log.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "process_internal.hpp"
#include "query_info.hpp"

namespace nt {

static const u8 kIntegritySid[] = {1, 1, 0, 0, 0, 0, 0, 0x10, 0, 0x20, 0, 0}; // Medium


static size_t sid_size_of(const u8* sid, size_t capacity) {
    if (capacity < 8 || sid[0] != 1 || sid[1] > 15) return 0;
    size_t size = 8 + 4u * sid[1];
    return size <= capacity ? size : 0;
}

std::shared_ptr<Token> make_logon_token(const LogonToken& data, u32 session) {
    auto t = std::make_shared<Token>(data.token_id);
    t->kind = data.kind == 2 ? 2 : 1;
    t->level = t->kind == 2 ? data.level : 0;
    t->session_id = session;
    t->authentication_id = data.authentication_id;
    if (size_t n = sid_size_of(data.sid, sizeof(data.sid))) {
        t->user_sid_len = static_cast<u32>(n);
        std::memcpy(t->user_sid, data.sid, n);
    }
    if (size_t n = sid_size_of(data.logon_sid, sizeof(data.logon_sid)))
        std::memcpy(t->logon_sid, data.logon_sid, n);
    if (data.authentication_id) t->logon_reference = std::make_shared<const u64>(data.authentication_id);
    t->state.groups = data.groups;
    t->state.integrity = data.integrity;
    t->state.origin = data.origin;
    t->state.mandatory_policy = data.mandatory_policy;
    t->state.available_groups = data.available_groups;
    t->state.privileges = data.privileges;
    t->state.available_privileges = data.available_privileges;
    t->state.service_sid = data.service_sid;
    t->state.extra_sids = data.extra_sids;
    t->state.restrictions = data.restrictions;
    return t;
}

std::shared_ptr<Token> current_primary_token() {
    static std::shared_ptr<Token> tok = [] {
        auto owner = process_ref();
        const auto id = client().allocate_luid();
        if (owner->logon) {
            // Each process adjusts its own primary token, but shares the
            // LSASS logon session and logon SID with its parent.
            auto primary = *owner->logon;
            primary.token_id = id;
            auto t = make_logon_token(primary, owner->session_id);
            t->state.default_dacl = owner->default_dacl;
            return t;
        }
        auto t = std::make_shared<Token>(id);
        t->state.default_dacl = owner->default_dacl;
        t->session_id = owner->session_id;
        t->authentication_id = owner->authentication_id;
        t->user_sid_len = sizeof(kLocalSystemSid);
        std::memcpy(t->user_sid, kLocalSystemSid, sizeof(kLocalSystemSid));
        if (owner->account) t->user_sid[8] = static_cast<u8>(owner->account);
        if (owner->account == 18 || (!owner->account && g_config.local_system)) {
            constexpr u32 service_privileges = (1u << 7) | (1u << 21); // SeTcb, SeAudit
            t->state.privileges |= service_privileges;
            t->state.available_privileges |= service_privileges | (1u << 8); // SeSecurity, initially disabled
        }
        return t;
    }();
    return tok;
}
static cm::Subject subject_of(Token& token) {
    auto state = token.snapshot();
    u32 parts[2]{};
    std::memcpy(parts, token.logon_sid + 12, sizeof(parts));
    const bool builtin = token.user_sid_len == sizeof(kLocalSystemSid) &&
                         !std::memcmp(token.user_sid, kLocalSystemSid, 8);
    const u8 account = builtin && (token.user_sid[8] == 19 || token.user_sid[8] == 20 ||
                       (token.user_sid[8] == 18 && state.service_sid[0])) ? token.user_sid[8] : 0;
    return {state.groups, state.privileges, builtin && !std::memcmp(token.user_sid, kLocalSystemSid, 12),
            (u64(parts[0]) << 32) | parts[1], account, state.service_sid, state.restrictions, state.default_dacl,
            state.integrity, state.extra_sids};
}

bool cm::package_process() {
    if (!process_ref()) return false;
    const auto& logon = process().logon;
    return logon && logon->restrictions.package.active();
}

cm::Subject cm::primary_subject() {
    return subject_of(*current_primary_token());
}

cm::Subject cm::effective_subject() {
    // Native service hosts have no PE process or guest primary token.
    if (!process_ref()) return {};
    if (auto thread = thread_ref()) {
        // Identification-level RPC tokens are queryable, but must not
        // substitute the caller's privileges for those of the worker.
        if (auto token = thread->impersonation.load(); token && token->level >= 2) return subject_of(*token);
    }
    return subject_of(*current_primary_token());
}

struct TokenPrivilege {
    u32 low, high, attributes;
    u32 bit() const { return !high && low < 32 ? 1u << low : 0; }
};

struct TokenGroup {
    u64 sid;
    u32 attributes, padding;
};

static void write_privileges(TokenPrivilege* out, u32 mask, u32 enabled) {
    for (; mask; mask &= mask - 1) {
        u32 id = std::countr_zero(mask);
        *out++ = {id, 0, (id == 23 ? 1u : 0u) | ((enabled & (1u << id)) ? 2u : 0u)};
    }
}

static NTSTATUS put_privileges(u64 buf, u32 len, u32* ret, u32 mask, u32 enabled) {
    u32 count = std::popcount(mask);
    u32 need = 4 + count * sizeof(TokenPrivilege);
    if (ret) *ret = need;
    if (len < need) return st::BUFFER_TOO_SMALL;
    if (!AddressSpace::get().writable(buf, need)) return st::ACCESS_VIOLATION;
    *gp<u32>(buf) = count;
    write_privileges(gp<TokenPrivilege>(buf + 4), mask, enabled);
    return st::SUCCESS;
}

// Size and populate the same SID_AND_ATTRIBUTES array for TokenGroups and
// TokenGroupsAndPrivileges. Only the latter includes the user at index 0.
static u32 group_array(u64 buf, u32 mask, const Token::State& state, const u8* logon_sid,
                       std::span<const u8> user = {}) {
    auto group_sid = [&](u32 index) -> std::span<const u8> {
        if ((1u << index) == cm::logon_group) return {logon_sid, 20};
        if ((1u << index) == cm::service_group) return state.service_sid;
        if ((1u << index) > cm::service_group) return state.extra_sids[index - std::countr_zero(cm::service_group) - 1];
        return cm::group_sids[index];
    };
    u32 offset = (std::popcount(mask) + !user.empty()) * sizeof(TokenGroup);
    auto out = gp<TokenGroup>(buf);
    auto append = [&](std::span<const u8> sid, u32 attributes) {
        if (buf) {
            *out++ = {buf + offset, attributes, 0};
            std::memcpy(gp<void>(buf + offset), sid.data(), sid.size());
        }
        offset += sid.size();
    };
    if (!user.empty()) append(user, 0);
    for (; mask; mask &= mask - 1) {
        u32 index = std::countr_zero(mask);
        auto sid = group_sid(index);
        u32 attrs = index == 3 ? 0xau : 3u;
        if ((1u << index) >= cm::service_group) attrs = 2; // enabled by default, not mandatory
        if ((1u << index) == cm::logon_group) attrs |= 0xc0000000;
        if (state.groups & (1u << index)) attrs |= 4;
        if (state.restrictions.deny_only & (1u << index)) attrs = (attrs & 0xc0000000u) | 0x10;
        append(sid, attrs);
    }
    return offset;
}

static NTSTATUS put_groups(u64 buf, u32 len, u32* ret, u32 mask, const Token::State& state, const u8* logon_sid) {
    u32 need = 8 + group_array(0, mask, state, logon_sid);
    auto& vm = AddressSpace::get();
    if (ret && !vm.writable(reinterpret_cast<u64>(ret), sizeof(*ret))) return st::ACCESS_VIOLATION;
    if (ret) *ret = need;
    if (len < need) return st::BUFFER_TOO_SMALL;
    if (!vm.writable(buf, need)) return st::ACCESS_VIOLATION;
    *gp<u64>(buf) = std::popcount(mask);
    group_array(buf + 8, mask, state, logon_sid);
    return st::SUCCESS;
}

static NTSTATUS write_packed_sids(u64 buf, const PackedSids& restrictions, u32 attrs) {
    u32 offset = restrictions.count() * sizeof(TokenGroup);
    auto out = gp<TokenGroup>(buf);
    auto rest = std::span(restrictions.data).first(restrictions.used);
    while (!rest.empty()) {
        auto size = TokenRestrictions::sid_size(rest);
        if (!size) return st::INVALID_PARAMETER;
        *out++ = {buf + offset, attrs, 0};
        std::memcpy(gp<void>(buf + offset), rest.data(), size);
        offset += size;
        rest = rest.subspan(size);
    }
    return st::SUCCESS;
}

static NTSTATUS put_packed_sids(u64 buf, u32 len, u32* ret, const PackedSids& restrictions, u32 attrs) {
    u32 count = restrictions.count();
    u32 need = 8 + count * sizeof(TokenGroup) + restrictions.used;
    auto& vm = AddressSpace::get();
    if (ret && !vm.writable(reinterpret_cast<u64>(ret), sizeof(*ret))) return st::ACCESS_VIOLATION;
    if (ret) *ret = need;
    if (len < need) return st::BUFFER_TOO_SMALL;
    if (!vm.writable(buf, need)) return st::ACCESS_VIOLATION;
    *gp<u64>(buf) = count;
    return write_packed_sids(buf + 8, restrictions, attrs);
}

static NTSTATUS groups_and_privileges(u64 buf, u32 len, u32* ret, Token& tok) {
    struct Array { u32 count, length; u64 data; };
    struct Info { Array groups, restricted, privileges; u64 authentication_id; } info{};
    static_assert(sizeof(info) == 56);
    const auto state = tok.snapshot();
    const auto user = std::span(tok.user_sid, tok.user_sid_len);
    auto& groups = info.groups;
    groups.count = 1 + std::popcount(state.available_groups);
    groups.length = group_array(0, state.available_groups, state, tok.logon_sid, user);
    auto& restricted = info.restricted;
    restricted.count = state.restrictions.count();
    restricted.length = restricted.count * sizeof(TokenGroup) + state.restrictions.used;
    auto& privileges = info.privileges;
    privileges.count = std::popcount(state.available_privileges);
    privileges.length = privileges.count * sizeof(TokenPrivilege);
    info.authentication_id = tok.authentication_id;
    u32 next = sizeof(info) + align_up(groups.length, 8);
    u32 need = next + restricted.length + privileges.length;
    auto& vm = AddressSpace::get();
    if (ret && !vm.writable(reinterpret_cast<u64>(ret), sizeof(*ret))) return st::ACCESS_VIOLATION;
    if (ret) *ret = need;
    if (len < need) return st::BUFFER_TOO_SMALL;
    if (!vm.writable(buf, need)) return st::ACCESS_VIOLATION;
    groups.data = buf + sizeof(info);
    group_array(groups.data, state.available_groups, state, tok.logon_sid, user);
    if (restricted.count) {
        restricted.data = buf + next;
        auto s = write_packed_sids(restricted.data, state.restrictions, 7);
        if (!ok(s)) return s;
    }
    if (privileges.count) {
        privileges.data = buf + next + restricted.length;
        write_privileges(gp<TokenPrivilege>(privileges.data), state.available_privileges, state.privileges);
    }
    std::memcpy(gp<void>(buf), &info, sizeof(info));
    return st::SUCCESS;
}

static std::shared_ptr<Token> token_of(u64 h, NTSTATUS& s, u32 required = 8, u32* access = nullptr) {
    s = st::SUCCESS;
    if (h == kCurrentProcessToken) return required == 8 ? current_primary_token() : (s = st::ACCESS_DENIED, nullptr);
    if (h == kCurrentThreadToken || h == kCurrentThreadEffectiveToken) {
        if (required != 8) {
            s = st::ACCESS_DENIED;
            return nullptr;
        }
        auto tok = thread_ref()->impersonation.load();
        if (tok) return tok;
        if (h == kCurrentThreadEffectiveToken) return current_primary_token();
        s = st::NO_TOKEN;
        return nullptr;
    }
    HandleEntry e;
    if (!handles().entry(h, e)) s = st::INVALID_HANDLE;
    else if (e.obj->type != ObjType::Token) s = st::OBJECT_TYPE_MISMATCH;
    else if ((e.access & required) != required) s = st::ACCESS_DENIED;
    else {
        if (access) *access = e.access;
        return std::static_pointer_cast<Token>(e.obj);
    }
    return nullptr;
}

static u32 token_access(u32 mask) {
    u32 rights = mask & 0x00ffffff;
    if (mask & 0x12000000) rights |= 0xf01ff;
    if (mask & 0x80000000) rights |= 0x20008;
    if (mask & 0x40000000) rights |= 0x200e0;
    if (mask & 0x20000000) rights |= 0x20000;
    return rights;
}

static NTSTATUS open_token(u64 out, u32 access, u32 attrs, std::shared_ptr<Token> t) {
    if (!AddressSpace::get().writable(out, sizeof(u64))) return st::ACCESS_VIOLATION;
    *gp<u64>(out) = handles().insert(std::move(t), token_access(access), (attrs & 2) ? 2 : 0);
    return st::SUCCESS;
}

static NTSTATUS open_process_token(u64 h, u32 access, u32 attrs, u64 out) {
    if (h == kCurrentProcess) return open_token(out, access, attrs, current_primary_token());
    HandleEntry entry;
    if (!handles().entry(h, entry)) return st::INVALID_HANDLE;
    if (entry.obj->type != ObjType::Process) return st::OBJECT_TYPE_MISMATCH;
    if (!(entry.access & 0x1400)) return st::ACCESS_DENIED; // QUERY_INFORMATION or QUERY_LIMITED_INFORMATION
    if (entry.obj.get() == &process()) return open_token(out, access, attrs, current_primary_token());

    // The broker checks the caller, target and requested grant. A dynamic
    // ALPC caller can offer impersonation rights; never expand generic masks.
    auto caller = thread_ref()->impersonation.load();
    if (((access & ~0x20008u) && access != 0xe) || !(access & 8) ||
        (caller && (caller->level < 2 || !caller->alpc_request || access == 0xe))) return st::ACCESS_DENIED;
    LogonToken data;
    auto s = client().query_service_token(entry.obj->server_obj, access, data, caller ? caller->alpc_request : 0);
    if (!ok(s)) return s;
    // No server object: the snapshot cannot be exported as an issued token.
    return open_token(out, access, attrs, make_logon_token(data, data.session));
}

NTSYS(NtOpenProcessToken) {
    return open_process_token(c.arg(0), c.arg32(1), 0, c.arg(2));
}
NTSYS(NtOpenProcessTokenEx) {
    return open_process_token(c.arg(0), c.arg32(1), c.arg32(2), c.arg(3));
}

static NTSTATUS open_thread_token(u64 h, u32 access, u32 attrs, u64 out) {
    auto th = thread_ref();
    if (h != kCurrentThread) {
        HandleEntry e;
        if (!handles().entry(h, e)) return st::INVALID_HANDLE;
        if (e.obj->type != ObjType::Thread) return st::OBJECT_TYPE_MISMATCH;
        if (!(e.access & 0x840)) return st::ACCESS_DENIED;
        th = std::static_pointer_cast<Thread>(e.obj);
        if (th->pid != process().pid) {
            if (access != 0xe || thread_ref()->impersonation.load()) return st::NOT_SUPPORTED;
            LogonToken data;
            // Only the absence of impersonation can currently be attested
            // for a blocked remote sender. Never substitute its primary here.
            auto status = client().query_service_token(th->server_obj, access, data);
            return ok(status) ? st::NOT_SUPPORTED : status;
        }
    }
    auto tok = th->impersonation.load();
    if (!tok) return st::NO_TOKEN;
    if (!tok->level) return 0xc00000a6; // STATUS_CANT_OPEN_ANONYMOUS
    return open_token(out, access, attrs, std::move(tok));
}

NTSYS(NtOpenThreadToken) {
    return open_thread_token(c.arg(0), c.arg32(1), 0, c.arg(3));
}
NTSYS(NtOpenThreadTokenEx) {
    return open_thread_token(c.arg(0), c.arg32(1), c.arg32(3), c.arg(4));
}

static NTSTATUS put_sid_info(u64 buf, u32 len, u32* ret, const u8* sid, size_t sid_len, u32 attrs, bool with_attributes,
                             size_t header) {
    u32 need = static_cast<u32>(header + sid_len);
    if (ret) *ret = need;
    if (len < need) return st::BUFFER_TOO_SMALL;
    if (!AddressSpace::get().writable(buf, need)) return st::ACCESS_VIOLATION;
    std::memset(gp<void>(buf), 0, header);
    *gp<u64>(buf) = buf + header;
    if (with_attributes) *gp<u32>(buf + 8) = attrs;
    std::memcpy(gp<void>(buf + header), sid, sid_len);
    return st::SUCCESS;
}

static NTSTATUS empty_attributes(u64 buf, u32 len, u64 ret) {
    auto& vm = AddressSpace::get();
    struct Attributes { u16 version, reserved; u32 count; u64 entries; } result{1, 0, 0, 0};
    if (!vm.writable(ret, sizeof(u32))) return st::ACCESS_VIOLATION;
    *gp<u32>(ret) = sizeof(result);
    if (len < sizeof(result)) return st::BUFFER_TOO_SMALL;
    if (!vm.writable(buf, sizeof(result))) return st::ACCESS_VIOLATION;
    std::memcpy(gp<void>(buf), &result, sizeof(result));
    return st::SUCCESS;
}

NTSYS(NtQuerySecurityAttributesToken) {
    NTSTATUS s;
    if (!token_of(c.arg(0), s)) return s;
    auto& vm = AddressSpace::get();
    auto count = c.arg32(2);
    if (count && !vm.readable(c.arg(1), u64(count) * sizeof(UnicodeString))) return st::ACCESS_VIOLATION;
    // Local tokens have no package identity or claim attributes. Named
    // queries distinguish missing claims from a successful full enumeration.
    if (count) return st::NOT_FOUND;
    return empty_attributes(c.arg(3), c.arg32(4), c.arg(5));
}

NTSYS(NtQueryInformationToken) {
    NTSTATUS s;
    auto tok = token_of(c.arg(0), s);
    if (!tok) return s;
    u32 cls = c.arg32(1);
    u64 buf = c.arg(2);
    u32 len = c.arg32(3);
    u32* ret = out_ptr<u32>(c.arg(4));
    switch (cls) {
        case 1:  // TokenUser
            return put_sid_info(buf, len, ret, tok->user_sid, tok->user_sid_len, 0, true, 16);
        case 2:  // TokenGroups
        case 28: { // TokenLogonSid
            auto state = tok->snapshot();
            u32 mask = state.available_groups;
            if (cls == 28) mask &= cm::logon_group;
            return put_groups(buf, len, ret, mask, state, tok->logon_sid);
        }
        case 11: { // TokenRestrictedSids
            auto state = tok->snapshot();
            return put_packed_sids(buf, len, ret, state.restrictions, 7);
        }
        case 3: {
            auto state = tok->snapshot();
            return put_privileges(buf, len, ret, state.available_privileges, state.privileges);
        }
        case 4:  // TokenOwner
        case 5:  // TokenPrimaryGroup
            return put_sid_info(buf, len, ret, tok->user_sid, tok->user_sid_len, 0, false, 8);
        case 6: { // TokenDefaultDacl
            if (auto dacl = tok->snapshot().default_dacl)
                return put_sid_info(buf, len, ret, dacl->data(), dacl->size(), 0, false, 8);
            u8 acl[16 + sizeof(tok->user_sid)] = {2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10};
            acl[2] = 16 + tok->user_sid_len;
            acl[10] = 8 + tok->user_sid_len;
            std::memcpy(acl + 16, tok->user_sid, tok->user_sid_len);
            return put_sid_info(buf, len, ret, acl, acl[2], 0, false, 8);
        }
        case 41: return put_fixed<u64>(buf, len, ret, 0); // TokenProcessTrustLevel: unprotected
        case 8: return put_fixed<u32>(buf, len, ret, tok->kind);
        case 9:
            if (tok->kind != 2) return st::INVALID_INFO_CLASS;
            return put_fixed<u32>(buf, len, ret, tok->level);
        case 10: {  // TokenStatistics (TOKEN_STATISTICS, 0x38 bytes)
            struct {
                u64 TokenId, AuthenticationId, ExpirationTime;
                u32 TokenType, ImpersonationLevel;
                u32 DynamicCharged, DynamicAvailable, GroupCount, PrivilegeCount;
                u64 ModifiedId;
            } st{};
            st.TokenType = tok->kind;
            st.ImpersonationLevel = tok->level;
            // COM caches access decisions by ModifiedId. Zero denotes
            // an unused cache entry, not a valid token incarnation.
            std::lock_guard lock(tok->mu);
            st.TokenId = tok->token_id;
            st.AuthenticationId = tok->authentication_id;
            st.ModifiedId = tok->modified_id;
            auto state = tok->state;
            st.GroupCount = std::popcount(state.available_groups);
            st.PrivilegeCount = std::popcount(state.available_privileges);
            static_assert(sizeof(st) == 0x38);
            return put_fixed(buf, len, ret, st);
        }
        case 12: return put_fixed<u32>(buf, len, ret, tok->session_id);  // TokenSessionId
        case 13: return groups_and_privileges(buf, len, ret, *tok); // TokenGroupsAndPrivileges
        case 33: // TokenUserClaimAttributes
        case 34: // TokenDeviceClaimAttributes
            return empty_attributes(buf, len, c.arg(4));
        case 37: // TokenDeviceGroups
        case 38: // TokenRestrictedDeviceGroups
            return put_packed_sids(buf, len, ret, {}, 0);
        case 16: // TokenAuditPolicy: no per-user overrides.
            if (ret) *ret = 0;
            return st::SUCCESS;
        case 18: return put_fixed<u32>(buf, len, ret, 1);  // TokenElevationTypeDefault
        case 20: return put_fixed<u32>(buf, len, ret, 0);  // TokenElevation
        case 21: return put_fixed<u32>(buf, len, ret, tok->snapshot().restrictions.filtered ? 1u : 0u); // TokenHasRestrictions
        case 23: return put_fixed<u32>(buf, len, ret, 0);  // TokenVirtualizationAllowed
        case 24: return put_fixed<u32>(buf, len, ret, 0);  // TokenVirtualizationEnabled
        case 25: { // TokenIntegrityLevel
            const u32 sid[] = {0x101, 0x10000000, tok->snapshot().integrity};
            return put_sid_info(buf, len, ret, reinterpret_cast<const u8*>(sid), sizeof(sid), 0x20, true, 16);
        }
        case 26: return put_fixed<u32>(buf, len, ret, 0);  // TokenUIAccess
        case 27: return put_fixed<u32>(buf, len, ret, tok->snapshot().mandatory_policy);
        case 48: // TokenIsAppSilo: neither a logon nor a LowBox creates a silo.
            return put_fixed<u32>(buf, len, ret, 0);
        case 29: // TokenIsAppContainer
            return put_fixed<u32>(buf, len, ret, tok->snapshot().restrictions.package.active());
        case 46: // TokenIsLessPrivilegedAppContainer
            return put_fixed<u32>(buf, len, ret, tok->snapshot().restrictions.package.lpac);
        case 30: { // TokenCapabilities
            auto package = tok->snapshot().restrictions.package;
            if (package.active()) return put_packed_sids(buf, len, ret, package.capabilities, 4);
            if (ret) *ret = 4;
            if (len < 4) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = 0;
            return st::SUCCESS;
        }
        case 31: { // TokenAppContainerSid
            auto package = tok->snapshot().restrictions.package;
            if (!package.active()) return put_fixed<u64>(buf, len, ret, 0);
            return put_sid_info(buf, len, ret, package.sid().data(), package.sid().size(), 0, false, 8);
        }
        case 42: return put_fixed<u32>(buf, len, ret, 0);  // TokenPrivateNameSpace
        case 0x2c: {  // TokenBnoIsolation: isolation disabled
            if (len < 0x120) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, 0x120);
            if (ret) *ret = 0x120;
            return st::SUCCESS;
        }
        case 39: return empty_attributes(buf, len, c.arg(4));  // TokenSecurityAttributes
        case 17: return put_fixed<u64>(buf, len, ret, tok->snapshot().origin);
    }
    LOG_TRACE("[token] NtQueryInformationToken class %u not supported", cls);
    return st::INVALID_INFO_CLASS;
}

NTSYS(NtSetInformationToken) {
    NTSTATUS s;
    auto cls = c.arg32(1);
    auto tok = token_of(c.arg(0), s, cls == 12 || cls == 14 ? 0x100 : 0x80);
    if (!tok) return s;
    if (cls == 25) { // TokenIntegrityLevel: lower a detached restricted token only.
        if (c.arg32(3) < sizeof(TokenGroup)) return st::INFO_LENGTH_MISMATCH;
        auto& vm = AddressSpace::get();
        if (!vm.readable(c.arg(2), sizeof(TokenGroup))) return st::ACCESS_VIOLATION;
        auto label = *gp<TokenGroup>(c.arg(2));
        if (!vm.readable(label.sid, 12)) return st::ACCESS_VIOLATION;
        if (!(label.attributes & 0x20) || std::memcmp(gp<void>(label.sid), kIntegritySid, 8))
            return st::INVALID_PARAMETER;
        const auto rid = *gp<u32>(label.sid + 8);
        if (tok->server_obj || tok == current_primary_token()) return st::NOT_SUPPORTED;
        std::lock_guard lock(tok->mu);
        if (!tok->state.restrictions.filtered) return st::NOT_SUPPORTED;
        if (rid > tok->state.integrity) return st::ACCESS_DENIED;
        LOG_TRACE("[token] integrity %x -> %x", tok->state.integrity, rid);
        tok->state.integrity = rid;
        tok->modified_id = client().allocate_luid();
        return st::SUCCESS;
    }
    if (cls == 6) { // TOKEN_DEFAULT_DACL contains a pointer, not an inline ACL.
        if (c.arg32(3) < sizeof(u64)) return st::INFO_LENGTH_MISMATCH;
        auto& vm = AddressSpace::get();
        if (!vm.readable(c.arg(2), sizeof(u64))) return st::ACCESS_VIOLATION;
        const auto ptr = *gp<u64>(c.arg(2));
        if (!ptr) return st::NOT_SUPPORTED;
        if (!vm.readable(ptr, 8)) return st::ACCESS_VIOLATION;
        const auto size = *gp<u16>(ptr + 2);
        if (size < 8) return cm::invalid_acl;
        if (!vm.readable(ptr, size)) return st::ACCESS_VIOLATION;
        auto acl = std::make_shared<const std::vector<u8>>(gp<u8>(ptr), gp<u8>(ptr) + size);
        if (!cm::valid_dacl(*acl)) return cm::invalid_acl;
        std::lock_guard lock(tok->mu);
        if (tok->server_obj) {
            auto status = client().set_token_policy(tok->server_obj, cls, c.arg(0), acl);
            if (!ok(status)) return status;
        }
        tok->state.default_dacl = std::move(acl);
        tok->modified_id = client().allocate_luid();
        return st::SUCCESS;
    }
    if (cls == 16) {
        if (!(cm::effective_subject().privileges & (1u << 7))) return st::PRIVILEGE_NOT_HELD;
        // A zero-length list inherits the machine policy. Nonempty
        // per-user audit overrides are not supported.
        return c.arg32(3) ? st::NOT_SUPPORTED : st::SUCCESS;
    }
    if (cls != 12 && cls != 14 && cls != 17 && cls != 27) return st::NOT_SUPPORTED;
    const u32 size = cls == 17 ? sizeof(u64) : sizeof(u32);
    if (c.arg32(3) != size) return st::INFO_LENGTH_MISMATCH;
    if (!AddressSpace::get().readable(c.arg(2), size)) return st::ACCESS_VIOLATION;
    if (!(cm::effective_subject().privileges & (1u << 7))) return st::PRIVILEGE_NOT_HELD;
    if (cls != 14) {
        const u64 value = cls == 17 ? *gp<u64>(c.arg(2)) : *gp<u32>(c.arg(2));
        if (cls == 27 && value > 3) return st::INVALID_PARAMETER;
        if (tok->server_obj) {
            auto status = client().set_token_policy(tok->server_obj, cls, value);
            if (!ok(status)) return status;
        }
        std::lock_guard lock(tok->mu);
        if (cls == 12) tok->session_id = value;
        else if (cls == 17) {
            if (tok->state.origin) return st::INVALID_PARAMETER;
            tok->state.origin = value;
        } else tok->state.mandatory_policy = value;
        tok->modified_id = client().allocate_luid();
        return st::SUCCESS;
    }
    if (*gp<u32>(c.arg(2))) return st::INVALID_PARAMETER;
    std::lock_guard lock(tok->mu);
    tok->logon_reference.reset();
    return st::SUCCESS;
}

static constexpr NTSTATUS not_all_assigned = 0x106;

NTSYS(NtAdjustPrivilegesToken) {
    NTSTATUS s;
    u64 previous = c.arg(4);
    auto tok = token_of(c.arg(0), s, previous ? 0x28 : 0x20);
    if (!tok) return s;
    std::lock_guard lock(tok->mu);
    auto next = tok->state;
    if (c.flag(1)) {
        next.privileges = 0;
    } else {
        if (!c.arg(2)) return st::ACCESS_VIOLATION;
        u32 count = *gp<u32>(c.arg(2));
        if (count > (0xffffffffu - 4) / sizeof(TokenPrivilege)) return st::INVALID_PARAMETER;
        auto entries = gp<TokenPrivilege>(c.arg(2) + 4);
        for (u32 i = 0; i < count; ++i) {
            auto entry = entries[i];
            u32 bit = entry.bit();
            if (!(next.available_privileges & bit)) {
                s = not_all_assigned;
                continue;
            }
            if (entry.attributes & 4) next.available_privileges &= ~bit;
            if ((entry.attributes & 6) == 2) next.privileges |= bit;
            else next.privileges &= ~bit;
        }
    }
    if (previous) {
        if (!c.arg(5)) return st::ACCESS_VIOLATION;
        // Removed privileges cannot be restored and are excluded from PreviousState.
        u32 changed = (next.privileges ^ tok->state.privileges) & next.available_privileges;
        auto status = put_privileges(previous, c.arg32(3), gp<u32>(c.arg(5)), changed, tok->state.privileges);
        if (!ok(status)) return status;
    }
    if (next.privileges != tok->state.privileges || next.available_privileges != tok->state.available_privileges)
        tok->modified_id = client().allocate_luid();
    tok->state = next;
    return s;
}

NTSYS(NtAdjustGroupsToken) {
    NTSTATUS s;
    u64 previous = c.arg(4);
    auto tok = token_of(c.arg(0), s, previous ? 0x48 : 0x40);
    if (!tok) return s;
    std::lock_guard lock(tok->mu);
    u32 next = tok->state.groups;
    if (c.flag(1)) {
        next = tok->state.available_groups & ~tok->state.restrictions.deny_only;
    } else {
        auto& vm = AddressSpace::get();
        if (!vm.readable(c.arg(2), 4)) return st::ACCESS_VIOLATION;
        u32 count = *gp<u32>(c.arg(2));
        if (count > (0xffffffffu - 8) / sizeof(TokenGroup)) return st::INVALID_PARAMETER;
        if (!vm.readable(c.arg(2), 8 + count * sizeof(TokenGroup))) return st::ACCESS_VIOLATION;
        auto entries = gp<TokenGroup>(c.arg(2) + 8);
        for (u32 i = 0; i < count; ++i) {
            auto entry = entries[i];
            if (!vm.readable(entry.sid, 8)) return st::ACCESS_VIOLATION;
            size_t size = 8 + 4 * gp<u8>(entry.sid)[1];
            if (!vm.readable(entry.sid, size)) return st::ACCESS_VIOLATION;
            u32 bit = 1;
            for (auto sid : cm::group_sids) {
                if (size == sid.size() && !std::memcmp(gp<void>(entry.sid), sid.data(), size)) break;
                bit <<= 1;
            }
            if (bit == cm::logon_group && (size != sizeof(tok->logon_sid) ||
                std::memcmp(gp<void>(entry.sid), tok->logon_sid, size))) bit = 0;
            if (!bit) bit = cm::service_sid_bit(tok->state.service_sid, tok->state.extra_sids, {gp<u8>(entry.sid), size});
            if (!(tok->state.available_groups & bit)) s = not_all_assigned;
            else if (tok->state.restrictions.deny_only & bit) {
                if (entry.attributes & 4) return 0xc00002b3; // STATUS_CANT_ENABLE_DENY_ONLY
            }
            else if (entry.attributes & 4) next |= bit;
            else if (bit != 8 && !(bit & cm::service_groups)) return 0xc000005d; // STATUS_CANT_DISABLE_MANDATORY
            else next &= ~bit;
        }
    }
    if (previous) {
        if (!c.arg(5)) return st::ACCESS_VIOLATION;
        auto status = put_groups(previous, c.arg32(3), gp<u32>(c.arg(5)), next ^ tok->state.groups,
                                 tok->state, tok->logon_sid);
        if (!ok(status)) return status;
    }
    if (((next ^ tok->state.groups) & cm::service_groups) && tok == current_primary_token()) {
        auto status = client().set_token_policy(0, 2, next & cm::service_groups);
        if (!ok(status)) return status;
    }
    if (next != tok->state.groups) tok->modified_id = client().allocate_luid();
    tok->state.groups = next;
    return s;
}

NTSYS(NtPrivilegeCheck) {
    NTSTATUS s;
    auto tok = token_of(c.arg(0), s);
    if (!tok) return s;
    if (tok->kind == 2 && !tok->level) return 0xc00000a5;
    if (!c.arg(1) || !c.arg(2)) return st::ACCESS_VIOLATION;
    auto set = gp<u32>(c.arg(1));
    u32 count = set[0];
    if (count > (0xffffffffu - 8) / sizeof(TokenPrivilege)) return st::INVALID_PARAMETER;
    bool all = set[1] & 1;
    auto entries = gp<TokenPrivilege>(c.arg(1) + 8);
    u32 enabled = tok->snapshot().privileges;
    u32 matched = 0;
    for (u32 i = 0; i < count; ++i) {
        if (!(entries[i].bit() & enabled)) continue;
        entries[i].attributes |= 0x80000000u;  // SE_PRIVILEGE_USED_FOR_ACCESS
        ++matched;
        if (!all) break;
    }
    *gp<u8>(c.arg(2)) = all ? matched == count : matched != 0;
    return st::SUCCESS;
}

static NTSTATUS check_access(Call& c, bool typed) {
    // Without an object-type list both variants evaluate the same ordinary
    // ACEs. Object-specific ACEs are not supported by the ACL parser.
    if (typed && c.arg32(5)) return st::NOT_SUPPORTED;
    unsigned base = typed ? 6 : 3;
    NTSTATUS s;
    auto tok = token_of(c.arg(typed ? 2 : 1), s);
    if (!tok) return s;
    if (tok->kind != 2) return 0xc000005c;  // STATUS_NO_IMPERSONATION_TOKEN
    if (!tok->level) return 0xc00000a5;
    u32 desired = c.arg32(typed ? 3 : 2);
    if (desired & 0xf0000000) return 0xc00000e6;  // STATUS_GENERIC_NOT_MAPPED
    auto& vm = AddressSpace::get();
    if (!c.arg(0) || !vm.readable(c.arg(base), sizeof(cm::Mapping)) || !vm.writable(c.arg(base+2), 4) ||
        !vm.writable(c.arg(base+3), 4) || !vm.writable(c.arg(base+4), 4)) return st::ACCESS_VIOLATION;
    auto mapping = *gp<cm::Mapping>(c.arg(base));
    auto subject = subject_of(*tok);
    auto length = gp<u32>(c.arg(base+2));
    bool take = (desired & 0x80000) && (subject.privileges & (1u << 9));
    u32 need = 8 + (take ? sizeof(TokenPrivilege) : 0);
    if (*length < need) {
        *length = need;
        return st::BUFFER_TOO_SMALL;
    }
    if (!vm.writable(c.arg(base+1), need)) return st::ACCESS_VIOLATION;
    std::vector<u8> sd;
    s = cm::capture_security(c.arg(0), sd);
    if (!ok(s)) return s;
    if (sd.empty()) return cm::invalid_sd;
    u32 granted = 0;
    s = cm::access_check(sd, desired, granted, subject, mapping, std::span(tok->user_sid, tok->user_sid_len));
    if (s == cm::invalid_sd) return s;
    *length = need;
    auto set = gp<u32>(c.arg(base+1));
    set[0] = take;
    set[1] = 0;
    if (take) *gp<TokenPrivilege>(c.arg(base+1) + 8) = {9, 0, 0x80000000u};
    *gp<u32>(c.arg(base+3)) = ok(s) ? granted : 0;
    *gp<NTSTATUS>(c.arg(base+4)) = s;
    return st::SUCCESS;
}

NTSYS(NtAccessCheck) { return check_access(c, false); }
NTSYS(NtAccessCheckByType) { return check_access(c, true); }

static NTSTATUS audit_access(Call& c, bool typed) {
    // SeAudit belongs to the server process; evaluate the descriptor against
    // the impersonated caller, never against that privileged primary token.
    if (!(current_primary_token()->snapshot().privileges & (1u << 21))) return st::PRIVILEGE_NOT_HELD;
    auto caller = thread_ref()->impersonation.load();
    if (!caller) return 0xc000005c; // STATUS_NO_IMPERSONATION_TOKEN
    if (!caller->level) return 0xc00000a5;
    const u32 desired = c.arg32(typed ? 6 : 5);
    const int base = typed ? 11 : 6;
    if (desired & 0xf0000000) return 0xc00000e6;
    if (typed && (c.arg32(10) || c.arg32(7) > 1 || (c.arg32(8) & ~1u))) return st::NOT_SUPPORTED;
    auto& vm = AddressSpace::get();
    if (!vm.readable(c.arg(base), sizeof(cm::Mapping)) || !vm.writable(c.arg(base+2), sizeof(u32)) ||
        !vm.writable(c.arg(base+3), sizeof(NTSTATUS)) || !vm.writable(c.arg(base+4), 1)) return st::ACCESS_VIOLATION;
    std::vector<u8> sd;
    auto s = cm::capture_security(c.arg(4), sd);
    if (!ok(s)) return s;
    if (sd.empty()) return cm::invalid_sd;
    const auto subject = subject_of(*caller);
    u32 granted = 0;
    s = cm::access_check(sd, desired, granted, subject, *gp<cm::Mapping>(c.arg(base)),
                         std::span(caller->user_sid, caller->user_sid_len));
    if (s == cm::invalid_sd) return s;
    LOG_TRACE("[se] audit access desired=%x granted=%x status=%08x", desired, granted, s);
    *gp<u32>(c.arg(base+2)) = ok(s) ? granted : 0;
    *gp<NTSTATUS>(c.arg(base+3)) = s;
    *gp<u8>(c.arg(base+4)) = 0; // No close-audit subscription.
    return st::SUCCESS;
}

NTSYS(NtAccessCheckAndAuditAlarm) { return audit_access(c, false); }
NTSYS(NtAccessCheckByTypeAndAuditAlarm) { return audit_access(c, true); }

NTSYS(NtDuplicateToken) {
    NTSTATUS s;
    u32 original = 0;
    auto tok = token_of(c.arg(0), s, 2, &original);
    if (!tok) return s;
    if (!c.arg(5)) return st::ACCESS_VIOLATION;
    u32 kind = c.arg32(4);
    if (kind != 1 && kind != 2) return st::INVALID_PARAMETER;
    auto attrs = gp<ObjectAttributes>(c.arg(2));
    u32 level = tok->level;
    if (attrs) {
        if (attrs->Length != sizeof(ObjectAttributes)) return st::INVALID_PARAMETER;
        if (auto qos = gp<u32>(attrs->SecurityQualityOfService)) {
            if (qos[0] != 12) return st::INVALID_PARAMETER;
            level = qos[1];
        }
    }
    if (level > 3 || (tok->kind == 2 && (level > tok->level || (kind == 1 && tok->level < 2))))
        return 0xc00000a5; // STATUS_BAD_IMPERSONATION_LEVEL
    u64 object = 0, luid;
    if (tok->session_source && kind == 1 && !c.flag(3)) {
        // The source must be a pending login or a primary already held by LSM.
        s = client().duplicate_session_token(tok->server_obj ? 0 : tok->alpc_request,
                                             tok->server_obj ? c.arg(0) & ~3ull : 0, object, luid);
        if (!ok(s)) return s;
    } else luid = client().allocate_luid();
    auto copy = std::make_shared<Token>(luid);
    copy->server_obj = object;
    copy->session_source = object != 0;
    copy->user_sid_len = tok->user_sid_len;
    std::memcpy(copy->user_sid, tok->user_sid, tok->user_sid_len);
    std::memcpy(copy->logon_sid, tok->logon_sid, sizeof(copy->logon_sid));
    copy->session_id = tok->session_id;
    copy->authentication_id = tok->authentication_id;
    if (level >= 2 && !c.flag(3)) copy->alpc_request = tok->alpc_request;
    if (copy->alpc_request && kind == 2) copy->alpc_context = tok->alpc_context;
    {
        std::lock_guard lock(tok->mu);
        copy->logon_reference = tok->logon_reference;
        copy->state = tok->state;
    }
    if (c.flag(3)) {  // EffectiveOnly
        copy->state.available_groups = copy->state.groups | copy->state.restrictions.deny_only;
        copy->state.available_privileges = copy->state.privileges;
    }
    copy->kind = kind;
    copy->level = kind == 2 ? level : 0;
    u32 access = c.arg32(1) ? token_access(c.arg32(1)) : original;
    *gp<u64>(c.arg(5)) = handles().insert(copy, access, handle_attributes(c.arg(2)));
    return st::SUCCESS;
}


NTSYS(NtCreateLowBoxToken) {
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(0), sizeof(u64))) return st::ACCESS_VIOLATION;
    NTSTATUS s;
    auto source = token_of(c.arg(1), s, 2); // TOKEN_DUPLICATE
    if (!source) return s;
    if (source->kind != 1) return 0xc00000a8;
    auto state = source->snapshot();
    auto& package = state.restrictions.package;
    if (package.active() || source->session_id != process().session_id ||
        source->authentication_id != process().authentication_id)
        return st::ACCESS_DENIED;
    // CreateProcess with SECURITY_CAPABILITIES passes the desktop primary
    // directly. Reduce the new token, never the source or a lower label.
    state.restrictions.filtered = true;
    state.integrity = std::min(state.integrity, 0x1000u);
    if (c.arg(3)) {
        if (!vm.readable(c.arg(3), sizeof(ObjectAttributes))) return st::ACCESS_VIOLATION;
        auto oa = *gp<ObjectAttributes>(c.arg(3));
        if (oa.Length != sizeof(oa) || oa.ObjectName || oa.RootDirectory || oa.SecurityDescriptor ||
            oa.SecurityQualityOfService || oa.Attributes)
            return st::NOT_SUPPORTED;
    }
    if (!vm.readable(c.arg(4), package.sid().size())) return st::ACCESS_VIOLATION;
    std::memcpy(package.package_sid.data(), gp<void>(c.arg(4)), package.sid().size());
    if (!package.active() || !package.valid()) return st::INVALID_PARAMETER;
    auto count = c.arg32(5);
    if (count > package.capabilities.data.size() / 16) return st::INVALID_PARAMETER;
    if (count && !vm.readable(c.arg(6), count * sizeof(TokenGroup))) return st::ACCESS_VIOLATION;
    for (u32 i = 0; i < count; ++i) {
        const auto cap = gp<TokenGroup>(c.arg(6))[i];
        if (cap.attributes != 4) return st::NOT_SUPPORTED;
        if (!vm.readable(cap.sid, 8)) return st::ACCESS_VIOLATION;
        const auto* data = gp<u8>(cap.sid);
        const size_t n = 8 + 4 * data[1];
        if (!vm.readable(cap.sid, n)) return st::ACCESS_VIOLATION;
        if (!package.capabilities.append({data, n})) return st::INVALID_PARAMETER;
    }
    if (!package.valid()) return st::INVALID_PARAMETER;
    std::array<u64, 6> objects;
    if (c.arg32(7) != objects.size()) return st::NOT_SUPPORTED;
    if (!vm.readable(c.arg(8), sizeof(objects))) return st::ACCESS_VIOLATION;
    for (size_t i = 0; i < objects.size(); ++i) {
        HandleEntry entry;
        if (!handles().entry(gp<u64>(c.arg(8))[i], entry) || !entry.obj->server_obj) return st::INVALID_HANDLE;
        auto type = i < 3 ? ObjType::Directory : i < 5 ? ObjType::SymbolicLink : ObjType::File;
        if (entry.obj->type != type) return st::OBJECT_TYPE_MISMATCH;
        if (type == ObjType::File) {
            auto& file = static_cast<File&>(*entry.obj);
            if (file.dev != File::Dev::Pipe || !file.directory) return st::OBJECT_TYPE_MISMATCH;
        }
        u32 required = i < 3 ? 0xf : i < 5 ? 1 : 6;
        if ((entry.access & required) != required) return st::ACCESS_DENIED;
        objects[i] = entry.obj->server_obj;
    }
    // The caller closes the six input handles immediately. Retain a single
    // broker reference set shared across token duplicates until last close.
    s = client().bind_package(package, objects);
    if (!ok(s)) return s;
    state.package_objects.reset(new std::array<u64, 6>(objects), [](auto* ids) {
        for (auto id : *ids) client().release_object(id);
        delete ids;
    });
    state.available_privileges &= 1u << 23;
    state.privileges &= state.available_privileges;
    auto copy = std::make_shared<Token>(client().allocate_luid());
    copy->user_sid_len = source->user_sid_len;
    std::memcpy(copy->user_sid, source->user_sid, source->user_sid_len);
    std::memcpy(copy->logon_sid, source->logon_sid, sizeof(copy->logon_sid));
    copy->session_id = source->session_id;
    copy->authentication_id = source->authentication_id;
    {
        std::lock_guard lock(source->mu);
        copy->logon_reference = source->logon_reference;
    }
    copy->state = std::move(state);
    copy->kind = 1;
    u32 access = c.arg32(2);
    if (!duplicate_access(ObjType::Token, 0xf01ff, access)) return st::ACCESS_DENIED;
    auto handle = handles().insert(copy, access, 0);
    if (!handle) return st::INSUFFICIENT_RESOURCES;
    *gp<u64>(c.arg(0)) = handle;
    return st::SUCCESS;
}

NTSYS(NtFilterToken) {
    constexpr u32 disable_max = 1, lua_token = 4, write_restricted = 8;
    const auto flags = c.arg32(1);
    if (flags & ~(disable_max | lua_token | write_restricted)) return st::NOT_SUPPORTED;
    NTSTATUS s;
    u32 source_access = 0;
    auto tok = token_of(c.arg(0), s, 2, &source_access); // TOKEN_DUPLICATE
    if (!tok) return s;
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(5), sizeof(u64))) return st::ACCESS_VIOLATION;
    auto next = tok->snapshot();
    auto& restrictions = next.restrictions;
    // Never replace an existing restricting set or turn full restrictions
    // into write-only restrictions on a subsequent filter.
    if (restrictions.filtered) return st::NOT_SUPPORTED;
    restrictions.filtered = true;
    restrictions.write_only = flags & write_restricted;
    for (auto index : {2, 4}) {
        const auto ptr = c.arg(index);
        if (!ptr) continue;
        if (!vm.readable(ptr, 4)) return st::ACCESS_VIOLATION;
        const u32 count = *gp<u32>(ptr);
        if (count > 1024) return st::INVALID_PARAMETER;
        if (!vm.readable(ptr, 8 + count * sizeof(TokenGroup))) return st::ACCESS_VIOLATION;
        for (u32 i = 0; i < count; ++i) {
            const auto entry = gp<TokenGroup>(ptr + 8)[i];
            if (!vm.readable(entry.sid, 8)) return st::ACCESS_VIOLATION;
            const auto* bytes = gp<const u8>(entry.sid);
            if (bytes[0] != 1 || bytes[1] > 15) return st::INVALID_PARAMETER;
            const size_t size = 8 + 4 * bytes[1];
            if (!vm.readable(entry.sid, size)) return st::ACCESS_VIOLATION;
            const std::span sid(bytes, size);
            if (index == 4) {
                if (entry.attributes || !restrictions.append(sid)) return st::INVALID_PARAMETER;
                continue;
            }
            u32 bit = 0;
            for (u32 j = 0; j < std::size(cm::group_sids); ++j)
                if (std::ranges::equal(sid, cm::group_sids[j])) bit = 1u << j;
            if (std::ranges::equal(sid, tok->logon_sid)) bit = cm::logon_group;
            if (!bit) bit = cm::service_sid_bit(next.service_sid, next.extra_sids, sid);
            if (!(bit & next.available_groups)) return st::INVALID_PARAMETER;
            restrictions.deny_only |= bit;
            next.groups &= ~bit;
        }
    }
    if (c.arg(3)) {
        auto ptr = c.arg(3);
        if (!vm.readable(ptr, 4)) return st::ACCESS_VIOLATION;
        const u32 count = *gp<u32>(ptr);
        if (count > 1024) return st::INVALID_PARAMETER;
        if (!vm.readable(ptr, 4 + count * sizeof(TokenPrivilege))) return st::ACCESS_VIOLATION;
        for (u32 i = 0; i < count; ++i) {
            auto entry = gp<TokenPrivilege>(ptr + 4)[i];
            if (!entry.high && entry.low < 32) next.available_privileges &= ~(1u << entry.low);
        }
    }
    if (flags & lua_token) {
        // Administrators is the privileged group in the desktop projection.
        // Even a disabled membership must not be re-enabled after filtering.
        constexpr u32 administrators = 1u << 3;
        restrictions.deny_only |= next.available_groups & administrators;
        next.groups &= ~administrators;
        // Keep only existing standard-user privileges (Shutdown, ChangeNotify,
        // Undock), without enabling any or undoing explicit deletions.
        next.available_privileges &= (1u << 19) | (1u << 23) | (1u << 25);
        next.integrity = std::min(next.integrity, 0x2000u); // at most Medium
    }
    if (flags & disable_max) next.available_privileges &= 1u << 23; // SeChangeNotifyPrivilege
    next.privileges &= next.available_privileges;

    auto copy = std::make_shared<Token>(client().allocate_luid());
    copy->user_sid_len = tok->user_sid_len;
    std::memcpy(copy->user_sid, tok->user_sid, tok->user_sid_len);
    std::memcpy(copy->logon_sid, tok->logon_sid, sizeof(copy->logon_sid));
    copy->session_id = tok->session_id;
    copy->authentication_id = tok->authentication_id;
    {
        std::lock_guard lock(tok->mu);
        copy->logon_reference = tok->logon_reference;
    }
    copy->state = next;
    copy->kind = tok->kind;
    copy->level = tok->level;
    // Preserve the source handle's granted access (token_of() returned the
    // source handle's access mask via source_access), not a fixed mask.
    *gp<u64>(c.arg(5)) = handles().insert(copy, source_access, 0);
    return st::SUCCESS;
}

// S-1-5-5-X-Y: the logon-session SID shape. The captured value itself is
// preserved verbatim; this only distinguishes it from ordinary groups.
static bool is_logon_sid(const u8* sid, size_t size) {
    return size == 20 && !std::memcmp(sid, cm::logon_prefix, sizeof(cm::logon_prefix));
}

static NTSTATUS capture_sid(u64 ptr, u8* out, size_t capacity, size_t& size) {
    auto& vm = AddressSpace::get();
    if (!ptr || !vm.readable(ptr, 8)) return st::ACCESS_VIOLATION;
    auto hdr = gp<u8>(ptr);
    if (hdr[0] != 1 || hdr[1] > 15) return st::INVALID_PARAMETER;
    size = 8 + 4u * hdr[1];
    if (size > capacity) return st::INVALID_PARAMETER;
    if (!vm.readable(ptr, size)) return st::ACCESS_VIOLATION;
    std::memcpy(out, gp<void>(ptr), size);
    return st::SUCCESS;
}

NTSYS(NtCreateTokenEx) {
    // Only the System host (LSASS) may mint tokens. The broker separately
    // checks that the authentication LUID names a live logon session, so a
    // caller cannot forge a token for an arbitrary user.
    if (!g_config.local_system) return st::ACCESS_DENIED;
    auto& vm = AddressSpace::get();
    if (!c.arg(0) || !vm.writable(c.arg(0), sizeof(u64))) return st::ACCESS_VIOLATION;
    u32 kind = c.arg32(3);
    if (kind != 1 && kind != 2) return st::INVALID_PARAMETER;
    // Only the default no-write-up policy is currently representable.
    if (c.arg(9) || c.arg(10) || c.arg(11)) {
        LOG_TRACE("[logon] unsupported claims: user=%d device=%d groups=%d", !!c.arg(9), !!c.arg(10), !!c.arg(11));
        return st::NOT_SUPPORTED;
    }
    if (c.arg(12)) {
        if (!vm.readable(c.arg(12), 4)) return st::ACCESS_VIOLATION;
        if (*gp<u32>(c.arg(12)) != 1) {
            LOG_TRACE("[logon] unsupported token mandatory policy=%x", *gp<u32>(c.arg(12)));
            return st::NOT_SUPPORTED;
        }
    }
    u32 level = 0;
    if (c.arg(2)) {
        if (!vm.readable(c.arg(2), sizeof(ObjectAttributes))) return st::ACCESS_VIOLATION;
        auto attrs = gp<ObjectAttributes>(c.arg(2));
        if (attrs->Length != sizeof(ObjectAttributes)) return st::INVALID_PARAMETER;
        // Token objects are unnamed. The creating handle is private to
        // LSASS; duplication is gated by the broker and the granted mask.
        if (attrs->SecurityDescriptor) {
            std::vector<u8> security;
            auto status = cm::capture_security(attrs->SecurityDescriptor, security);
            if (!ok(status)) return status;
        }
        if (kind == 2) {
            if (!attrs->SecurityQualityOfService || !vm.readable(attrs->SecurityQualityOfService, 8))
                return st::INVALID_PARAMETER;
            auto qos = gp<u32>(attrs->SecurityQualityOfService);
            if (qos[0] != 12) return st::INVALID_PARAMETER;
            level = qos[1];
            if (level < 1 || level > 3) return 0xc00000a5; // STATUS_BAD_IMPERSONATION_LEVEL
        }
    } else if (kind == 2) {
        return st::INVALID_PARAMETER;
    }
    if (!c.arg(4) || !vm.readable(c.arg(4), 8)) return st::ACCESS_VIOLATION;
    LogonToken data{};
    data.mandatory_policy = 1;
    data.authentication_id = *gp<u64>(c.arg(4));
    if (!data.authentication_id) return st::INVALID_PARAMETER;
    if (c.arg(5) && !vm.readable(c.arg(5), 8)) return st::ACCESS_VIOLATION;
    size_t user_len = 0;
    if (!c.arg(6) || !vm.readable(c.arg(6), 8)) return st::ACCESS_VIOLATION;
    auto s = capture_sid(*gp<u64>(c.arg(6)), data.sid, sizeof(data.sid), user_len);
    if (!ok(s)) return s;
    const u32 prefix[] = {0x501, 0x05000000, 21};
    data.kind = kind;
    if (!(user_len == 12 && (data.system_account() || data.service_account())) &&
        (user_len != sizeof(data.sid) || std::memcmp(data.sid, prefix, sizeof(prefix)))) return st::NOT_SUPPORTED;
    if (!c.arg(7) || !vm.readable(c.arg(7), 4)) return st::ACCESS_VIOLATION;
    u32 group_count = *gp<u32>(c.arg(7));
    if (group_count > 1024 || !vm.readable(c.arg(7), 8 + group_count * sizeof(TokenGroup)))
        return st::INVALID_PARAMETER;
    auto entries = gp<TokenGroup>(c.arg(7) + 8);
    data.integrity = 0x2000;
    u32 service_count = 0;
    for (u32 i = 0; i < group_count; ++i) {
        u8 sid_buf[68];
        size_t sid_len = 0;
        s = capture_sid(entries[i].sid, sid_buf, sizeof(sid_buf), sid_len);
        if (!ok(s)) return s;
        if ((entries[i].attributes & 0x20) && sid_len == 12 && !std::memcmp(sid_buf, kIntegritySid, 8))
            std::memcpy(&data.integrity, sid_buf + 8, sizeof(data.integrity));
        u32 mapped = 0;
        for (u32 g = 0; g < std::size(cm::group_sids); ++g) {
            auto known = cm::group_sids[g];
            if (sid_len == known.size() && !std::memcmp(sid_buf, known.data(), sid_len)) {
                mapped = 1u << g;
                break;
            }
        }
        if (is_logon_sid(sid_buf, sid_len) && (entries[i].attributes & 0xc0000000) == 0xc0000000) {
            std::memcpy(data.logon_sid, sid_buf, sid_len);
            mapped = cm::logon_group;
        }
        constexpr u8 service_prefix[] = {1, 6, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0};
        if (sid_len == sizeof(ServiceSid) && !std::memcmp(sid_buf, service_prefix, sizeof(service_prefix))) {
            if (service_count > kMaxExtraServiceSids || (entries[i].attributes & 0x10) ||
                cm::service_sid_bit(data.service_sid, data.extra_sids, {sid_buf, sid_len})) return st::NOT_SUPPORTED;
            auto& dest = service_count ? data.extra_sids[service_count - 1] : data.service_sid;
            std::memcpy(dest.data(), sid_buf, sid_len);
            mapped = cm::service_group << service_count++;
        }
        if (!mapped) continue;
        data.available_groups |= mapped;
        if (entries[i].attributes & 4) data.groups |= mapped;
    }
    if (!c.arg(8) || !vm.readable(c.arg(8), 4)) return st::ACCESS_VIOLATION;
    u32 priv_count = *gp<u32>(c.arg(8));
    if (priv_count > 1024 || !vm.readable(c.arg(8), 4 + priv_count * sizeof(TokenPrivilege)))
        return st::INVALID_PARAMETER;
    auto privs = gp<TokenPrivilege>(c.arg(8) + 4);
    for (u32 i = 0; i < priv_count; ++i) {
        // Do not grant privileges outside the supported mask.
        u32 bit = privs[i].bit();
        data.available_privileges |= bit;
        if (privs[i].attributes & 2) data.privileges |= bit;
    }
    // Owner and primary group are validated but not stored in the projection.
    if (c.arg(13)) {
        if (!vm.readable(c.arg(13), 8)) return st::ACCESS_VIOLATION;
        u8 scratch[28];
        size_t n = 0;
        s = capture_sid(*gp<u64>(c.arg(13)), scratch, sizeof(scratch), n);
        if (!ok(s)) return s;
    }
    if (!c.arg(14) || !vm.readable(c.arg(14), 8)) return st::ACCESS_VIOLATION;
    {
        u8 scratch[28];
        size_t n = 0;
        s = capture_sid(*gp<u64>(c.arg(14)), scratch, sizeof(scratch), n);
        if (!ok(s)) return s;
    }
    if (c.arg(15) && !vm.readable(c.arg(15), 8)) return st::ACCESS_VIOLATION;
    if (!c.arg(16) || !vm.readable(c.arg(16), 16)) return st::ACCESS_VIOLATION;
    data.token_id = client().allocate_luid();
    data.level = kind == 2 ? level : 0;
    u64 id = 0;
    s = client().issue_logon(data, id);
    if (!ok(s)) return s;
    auto tok = make_logon_token(data, process().session_id);
    tok->server_obj = id;
    u64 handle = handles().insert(tok, token_access(c.arg32(1)), handle_attributes(c.arg(2)));
    if (!handle) return st::UNSUCCESSFUL;
    *gp<u64>(c.arg(0)) = handle;
    return st::SUCCESS;
}

NTSYS(NtImpersonateThread) { return st::NOT_SUPPORTED; }

}  // namespace nt
