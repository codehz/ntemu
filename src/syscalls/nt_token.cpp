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

static const u8 kUserSid[] = {
    1, 5,                          // revision, subauthority count
    0, 0, 0, 0, 0, 5,              // SECURITY_NT_AUTHORITY
    21, 0, 0, 0,                   // SECURITY_NT_NON_UNIQUE
    0x73, 0xA5, 0x90, 0x52,        // 1385281523
    0xD7, 0x4E, 0x9C, 0xB3,        // 3014575127
    0x84, 0x2B, 0xE1, 0x8D,        // 2380912836
    0xE8, 0x03, 0x00, 0x00,        // 1000
};
static const u8 kSystemSid[] = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
static const u8 kIntegritySid[] = {1, 2, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0x20, 0};  // S-1-16-8192 (Medium)


static std::shared_ptr<Token> current_primary_token() {
    static std::shared_ptr<Token> tok = [] {
        auto t = std::make_shared<Token>();
        std::memcpy(t->user_sid, kUserSid, sizeof(kUserSid));
        t->user_sid_len = static_cast<u32>(sizeof(kUserSid));
        return t;
    }();
    return tok;
}

static std::shared_ptr<Token> token_of(u64 h, NTSTATUS& s) {
    s = st::SUCCESS;
    if (h == kCurrentProcessToken || h == kCurrentThreadEffectiveToken) return current_primary_token();
    if (h == kCurrentThreadToken) {
        s = st::NO_TOKEN;
        return nullptr;
    }
    return ref_as<Token>(h, ObjType::Token, s);
}
static NTSTATUS open_token(u64 out, u32 access, u64 attrs, bool system) {
    if (!out) return st::ACCESS_VIOLATION;
    auto t = std::make_shared<Token>();
    const u8* sid = system ? kSystemSid : kUserSid;
    size_t n = sid[1] == 5 ? sizeof(kUserSid) : sizeof(kSystemSid);
    std::memcpy(t->user_sid, sid, n);
    t->user_sid_len = static_cast<u32>(n);
    *gp<u64>(out) = handles().insert(t, access, handle_attributes(attrs));
    return st::SUCCESS;
}

NTSYS(NtOpenProcessToken) {
    if (!is_self_process(c.arg(0))) return st::INVALID_HANDLE;
    return open_token(c.arg(2), c.arg32(1), 0, false);
}
NTSYS(NtOpenProcessTokenEx) {
    if (!is_self_process(c.arg(0))) return st::INVALID_HANDLE;
    return open_token(c.arg(2), c.arg32(1), c.arg(3), false);
}
NTSYS(NtOpenThreadToken) {
    // No impersonation is active on our threads.
    return st::NO_TOKEN;
}
NTSYS(NtOpenThreadTokenEx) {
    return st::NO_TOKEN;
}

static NTSTATUS put_sid_info(u64 buf, u32 len, u32* ret, const u8* sid, size_t sid_len, u32 attrs, bool with_attributes,
                             size_t header) {
    u32 need = static_cast<u32>(header + sid_len);
    if (ret) *ret = need;
    if (len < need) return st::INFO_LENGTH_MISMATCH;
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
        case 8: return put_fixed<u32>(buf, len, ret, 1);  // TokenType = TokenPrimary
        case 10: {  // TokenStatistics (TOKEN_STATISTICS, 0x38 bytes)
            struct {
                u64 TokenId, AuthenticationId, ExpirationTime;
                u32 TokenType, ImpersonationLevel;
                u32 DynamicCharged, DynamicAvailable, GroupCount, PrivilegeCount;
                u64 ModifiedId;
            } st{};
            st.TokenType = 1;
            st.GroupCount = 1;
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
    auto tok = token_of(c.arg(0), s);
    if (!tok) return s;
    if (!c.arg(3)) return st::ACCESS_VIOLATION;
    auto copy = std::make_shared<Token>(*tok);
    *gp<u64>(c.arg(3)) = handles().insert(copy, c.arg32(2), 0);
    return st::SUCCESS;
}

NTSYS(NtImpersonateThread) { return st::SUCCESS; }

}  // namespace nt
