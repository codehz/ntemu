#include <bit>
#include <cstring>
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

using cm::kUserSid;
static const u8 kIntegritySid[] = {1, 1, 0, 0, 0, 0, 0, 0x10, 0, 0x20, 0, 0}; // Medium


std::shared_ptr<Token> current_primary_token() {
    static std::shared_ptr<Token> tok = [] {
        auto t = std::make_shared<Token>(client().allocate_luid());
        // Native service hosts also request a registry subject without a guest TEB.
        if (auto owner = process_ref()) {
            t->session_id = owner->session_id;
            t->authentication_id = owner->authentication_id;
        }
        t->user_sid_len = g_config.local_system ? sizeof(kLocalSystemSid) : sizeof(kUserSid);
        std::memcpy(t->user_sid, g_config.local_system ? kLocalSystemSid : kUserSid, t->user_sid_len);
        t->logon_reference = std::make_shared<const u64>(t->authentication_id);
        if (g_config.local_system) {
            constexpr u32 service_privileges = (1u << 7) | (1u << 21); // SeTcb, SeAudit
            t->state.privileges |= service_privileges;
            t->state.available_privileges |= service_privileges;
        } else {
            t->state.groups |= cm::logon_group;
            t->state.available_groups |= cm::logon_group;
        }
        return t;
    }();
    return tok;
}
static cm::Subject subject_of(Token& token) {
    auto state = token.snapshot();
    return {state.groups, state.privileges, token.user_sid_len == sizeof(kLocalSystemSid) &&
            !std::memcmp(token.user_sid, kLocalSystemSid, sizeof(kLocalSystemSid))};
}

cm::Subject cm::effective_subject() {
    if (auto thread = thread_ref()) {
        if (auto token = thread->impersonation.load()) return subject_of(*token);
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

static NTSTATUS put_privileges(u64 buf, u32 len, u32* ret, u32 mask, u32 enabled) {
    u32 count = std::popcount(mask);
    u32 need = 4 + count * sizeof(TokenPrivilege);
    if (ret) *ret = need;
    if (len < need) return st::BUFFER_TOO_SMALL;
    if (!buf) return st::ACCESS_VIOLATION;
    *gp<u32>(buf) = count;
    auto out = gp<TokenPrivilege>(buf + 4);
    for (; mask; mask &= mask - 1) {
        u32 id = std::countr_zero(mask);
        *out++ = {id, 0, (id == 23 ? 1u : 0u) | ((enabled & (1u << id)) ? 2u : 0u)};
    }
    return st::SUCCESS;
}

static NTSTATUS put_groups(u64 buf, u32 len, u32* ret, u32 mask, u32 enabled) {
    u32 count = std::popcount(mask);
    u32 offset = 8 + count * sizeof(TokenGroup);
    u32 need = offset;
    for (u32 bits = mask; bits; bits &= bits - 1) need += cm::group_sids[std::countr_zero(bits)].size();
    auto& vm = AddressSpace::get();
    if (ret && !vm.writable(reinterpret_cast<u64>(ret), sizeof(*ret))) return st::ACCESS_VIOLATION;
    if (ret) *ret = need;
    if (len < need) return st::BUFFER_TOO_SMALL;
    if (!vm.writable(buf, need)) return st::ACCESS_VIOLATION;
    *gp<u64>(buf) = count;
    auto out = gp<TokenGroup>(buf + 8);
    for (; mask; mask &= mask - 1) {
        u32 index = std::countr_zero(mask);
        auto sid = cm::group_sids[index];
        // Administrators is owner-eligible, enabled by default and not mandatory.
        u32 attrs = index == 3 ? 0xau : 3u;
        if ((1u << index) == cm::logon_group) attrs |= 0xc0000000; // SE_GROUP_LOGON_ID
        if (enabled & (1u << index)) attrs |= 4;
        *out++ = {buf + offset, attrs, 0};
        std::memcpy(gp<void>(buf + offset), sid.data(), sid.size());
        offset += sid.size();
    }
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
    if (!out) return st::ACCESS_VIOLATION;
    *gp<u64>(out) = handles().insert(std::move(t), token_access(access), (attrs & 2) ? 2 : 0);
    return st::SUCCESS;
}

NTSYS(NtOpenProcessToken) {
    if (!is_self_process(c.arg(0))) return st::INVALID_HANDLE;
    return open_token(c.arg(2), c.arg32(1), 0, current_primary_token());
}
NTSYS(NtOpenProcessTokenEx) {
    if (!is_self_process(c.arg(0))) return st::INVALID_HANDLE;
    return open_token(c.arg(3), c.arg32(1), c.arg32(2), current_primary_token());
}

static NTSTATUS open_thread_token(u64 h, u32 access, u32 attrs, u64 out) {
    auto th = thread_ref();
    if (h != kCurrentThread) {
        HandleEntry e;
        if (!handles().entry(h, e)) return st::INVALID_HANDLE;
        if (e.obj->type != ObjType::Thread) return st::OBJECT_TYPE_MISMATCH;
        if (!(e.access & 0x840)) return st::ACCESS_DENIED;
        th = std::static_pointer_cast<Thread>(e.obj);
        if (th->pid != process().pid) return st::NOT_SUPPORTED;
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
            return put_groups(buf, len, ret, mask, state.groups);
        }
        case 3: {
            auto state = tok->snapshot();
            return put_privileges(buf, len, ret, state.available_privileges, state.privileges);
        }
        case 4:  // TokenOwner
        case 5:  // TokenPrimaryGroup
            return put_sid_info(buf, len, ret, tok->user_sid, tok->user_sid_len, 0, false, 8);
        case 6: { // TokenDefaultDacl: one GENERIC_ALL ACE for the token user.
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
        case 18: return put_fixed<u32>(buf, len, ret, 1);  // TokenElevationTypeDefault
        case 20: return put_fixed<u32>(buf, len, ret, 0);  // TokenElevation
        case 21: return put_fixed<u32>(buf, len, ret, 0);  // TokenHasRestrictions
        case 23: return put_fixed<u32>(buf, len, ret, 0);  // TokenVirtualizationAllowed
        case 24: return put_fixed<u32>(buf, len, ret, 0);  // TokenVirtualizationEnabled
        case 25:  // TokenIntegrityLevel
            return put_sid_info(buf, len, ret, kIntegritySid, sizeof(kIntegritySid), 0x20, true, 16);
        case 26: return put_fixed<u32>(buf, len, ret, 0);  // TokenUIAccess
        case 27: return put_fixed<u32>(buf, len, ret, 1);  // TokenMandatoryPolicy
        case 29: return put_fixed<u32>(buf, len, ret, 0);  // TokenIsAppContainer
        case 30: {  // TokenCapabilities: empty
            if (ret) *ret = 4;
            if (len < 4) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = 0;
            return st::SUCCESS;
        }
        case 31: return put_fixed<u64>(buf, len, ret, 0); // TokenAppContainerSid
        case 42: return put_fixed<u32>(buf, len, ret, 0);  // TokenPrivateNameSpace
        case 0x2c: {  // TokenBnoIsolation: isolation disabled
            if (len < 0x120) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, 0x120);
            if (ret) *ret = 0x120;
            return st::SUCCESS;
        }
        case 39: return empty_attributes(buf, len, c.arg(4));  // TokenSecurityAttributes
        case 0x11: return put_fixed<u32>(buf, len, ret, 0);
    }
    LOG_TRACE("[token] NtQueryInformationToken class %u not supported", cls);
    return st::INVALID_INFO_CLASS;
}

NTSYS(NtSetInformationToken) {
    NTSTATUS s;
    auto cls = c.arg32(1);
    auto tok = token_of(c.arg(0), s, cls == 12 || cls == 14 ? 0x100 : 0x80);
    if (!tok) return s;
    if (cls != 14) return st::NOT_SUPPORTED; // TokenSessionReference
    if (c.arg32(3) != sizeof(u32)) return st::INFO_LENGTH_MISMATCH;
    if (!AddressSpace::get().readable(c.arg(2), sizeof(u32))) return st::ACCESS_VIOLATION;
    if (!(cm::effective_subject().privileges & (1u << 7))) return st::PRIVILEGE_NOT_HELD;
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
        next = tok->state.available_groups;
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
            if (!(tok->state.available_groups & bit)) s = not_all_assigned;
            else if (entry.attributes & 4) next |= bit;
            else if (bit != 8) return 0xc000005d;  // STATUS_CANT_DISABLE_MANDATORY
            else next &= ~bit;
        }
    }
    if (previous) {
        if (!c.arg(5)) return st::ACCESS_VIOLATION;
        auto status = put_groups(previous, c.arg32(3), gp<u32>(c.arg(5)), next ^ tok->state.groups, tok->state.groups);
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
    s = cm::access_check(sd, desired, granted, subject, mapping, cm::subject_sid(subject));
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
    s = cm::access_check(sd, desired, granted, subject, *gp<cm::Mapping>(c.arg(base)), cm::subject_sid(subject));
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
    auto copy = std::make_shared<Token>(client().allocate_luid());
    copy->user_sid_len = tok->user_sid_len;
    std::memcpy(copy->user_sid, tok->user_sid, tok->user_sid_len);
    copy->session_id = tok->session_id;
    copy->authentication_id = tok->authentication_id;
    {
        std::lock_guard lock(tok->mu);
        copy->logon_reference = tok->logon_reference;
        copy->state = tok->state;
    }
    if (c.flag(3)) {  // EffectiveOnly
        copy->state.available_groups = copy->state.groups;
        copy->state.available_privileges = copy->state.privileges;
    }
    copy->kind = kind;
    copy->level = kind == 2 ? level : 0;
    u32 access = c.arg32(1) ? token_access(c.arg32(1)) : original;
    *gp<u64>(c.arg(5)) = handles().insert(copy, access, handle_attributes(c.arg(2)));
    return st::SUCCESS;
}

NTSYS(NtImpersonateThread) { return st::NOT_SUPPORTED; }

}  // namespace nt
