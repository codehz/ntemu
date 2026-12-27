#include <sched.h>
#include <signal.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/futex.h>
#include <sys/mman.h>

#include <poll.h>
#include <algorithm>
#include <fcntl.h>
#include <cstring>
#include <cerrno>
#include <cstdio>
#include <chrono>
#include <set>

#include "key_security.hpp"
#include "boot.hpp"
#include "fs.hpp"
#include "console.hpp"
#include "kernel_client.hpp"
#include "image.hpp"
#include "log.hpp"
#include "object.hpp"
#include "ntsync.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "process_internal.hpp"

namespace nt {

using cm::kUserSid;
static const u8 kIntegritySid[] = {1, 1, 0, 0, 0, 0, 0, 0x10, 0, 0x20, 0, 0}; // Medium


static std::shared_ptr<Token> current_primary_token() {
    static std::shared_ptr<Token> tok = [] {
        auto t = std::make_shared<Token>();
        std::memcpy(t->user_sid, kUserSid, sizeof(kUserSid));
        t->user_sid_len = static_cast<u32>(sizeof(kUserSid));
        return t;
    }();
    return tok;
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
        case 2: {  // TokenGroups: empty
            if (ret) *ret = 8;
            if (len < 8) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, 8);
            return st::SUCCESS;
        }
        case 3: {  // TokenPrivileges: empty
            if (ret) *ret = 4;
            if (len < 4) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = 0;
            return st::SUCCESS;
        }
        case 4:  // TokenOwner
            return put_sid_info(buf, len, ret, kUserSid, sizeof(kUserSid), 0, false, 8);
        case 5:  // TokenPrimaryGroup
            return put_sid_info(buf, len, ret, kUserSid, sizeof(kUserSid), 0, false, 8);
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
            st.PrivilegeCount = 0;
            static_assert(sizeof(st) == 0x38);
            return put_fixed(buf, len, ret, st);
        }
        case 12: return put_fixed<u32>(buf, len, ret, 1);  // TokenSessionId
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
        case 42: return put_fixed<u32>(buf, len, ret, 0);  // TokenPrivateNameSpace
        case 0x2c: {  // TokenBnoIsolation: isolation disabled
            if (len < 0x120) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, 0x120);
            if (ret) *ret = 0x120;
            return st::SUCCESS;
        }
        case 0x27: return put_fixed<u32>(buf, len, ret, 1);
        case 0x11: return put_fixed<u32>(buf, len, ret, 0);
    }
    LOG_TRACE("[token] NtQueryInformationToken class %u not supported", cls);
    return st::INVALID_INFO_CLASS;
}

NTSYS(NtSetInformationToken) { return st::SUCCESS; }

NTSYS(NtAdjustPrivilegesToken) {
    if (c.arg(1) && c.arg32(2) >= 16) *gp<u32>(c.arg(1)) = 0;
    if (c.arg(5)) *gp<u32>(c.arg(5)) = 4;
    if (c.arg(4) && c.arg32(3) >= 4) *gp<u32>(c.arg(4)) = 0;
    return st::SUCCESS;
}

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
    auto copy = std::make_shared<Token>(*tok);
    copy->kind = kind;
    copy->level = kind == 2 ? level : 0;
    u32 access = c.arg32(1) ? token_access(c.arg32(1)) : original;
    *gp<u64>(c.arg(5)) = handles().insert(copy, access, handle_attributes(c.arg(2)));
    return st::SUCCESS;
}

NTSYS(NtImpersonateThread) { return st::NOT_SUPPORTED; }

}  // namespace nt
