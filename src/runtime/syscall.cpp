#include "syscall.hpp"

#include <algorithm>
#include <deque>
#include <string>
#include <unordered_map>
#include <sys/ucontext.h>

#include "image.hpp"
#include "log.hpp"

namespace nt {

namespace {
struct Slot {
    const char* name = nullptr;
    Handler fn = nullptr;
};

std::unordered_map<std::string, Handler>& registry() {
    static std::unordered_map<std::string, Handler> r;
    return r;
}

Slot g_table[0x10000];
std::deque<std::string> g_names;

// Returns the service number encoded in a Windows x64 ntdll Nt* stub.
bool stub_ssn(u64 va, u32& ssn, int depth = 0) {
    if (depth > 4) return false;
    const u8* p = gp<const u8>(va);
    int sys_off = -1;
    for (int i = 0; i < 32; ++i) {
        if (p[i] == 0x0F && p[i + 1] == 0x05) {
            sys_off = i;
            break;
        }
    }
    if (sys_off < 0) {
        // A jump to a shared stub.
        if (p[0] == 0xE9) {
            i32 rel;
            std::memcpy(&rel, p + 1, 4);
            return stub_ssn(va + 5 + rel, ssn, depth + 1);
        }
        return false;
    }
    // mov r10, rcx; mov eax, imm32
    if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8) {
        std::memcpy(&ssn, p + 4, 4);
        return ssn < 0x10000;
    }
    // mov eax, imm32 (some builds omit the r10 move)
    if (p[0] == 0xB8) {
        std::memcpy(&ssn, p + 1, 4);
        return ssn < 0x10000;
    }
    return false;
}
}  // namespace

SyscallRegistration::SyscallRegistration(const char* name, Handler h) { registry()[name] = h; }

void bind_syscalls(u64 base, const char* image_name) {
    int bound = 0, total = 0;
    const bool user_services = std::strcmp(image_name, "win32u.dll") == 0;
    pe_exports(base, [&](const char* name, u64 va) {
        if (name[0] != 'N' || name[1] != 't') return;
        u32 ssn = 0;
        if (!stub_ssn(va, ssn)) return;
        if ((ssn >> 12) != static_cast<u32>(user_services)) return;
        ++total;
        Slot& s = g_table[ssn];
        auto it = registry().find(name);
        if (it != registry().end()) {
            s.name = it->first.c_str();
            s.fn = it->second;
            ++bound;
        } else if (!s.name) {
            g_names.emplace_back(name);
            s.name = g_names.back().c_str();
        }
    });
    LOG_INFO("[syscall] %s: %d services, %d implemented", image_name, total, bound);
}

const char* syscall_name(u32 ssn) {
    return ssn < 0x10000 && g_table[ssn].name ? g_table[ssn].name : "unknown";
}

void dispatch_syscall(u32 ssn, Call& c) {
    const Slot& s = g_table[ssn & 0xFFFF];
    u64 r;
    if (s.fn) {
        if (g_verbose >= 2) {
            u64 caller = guest_caller(c);
            logf("[sys] %s(%llx, %llx, %llx, %llx, %llx, %llx) from %s", s.name, (unsigned long long)c.arg(0),
                 (unsigned long long)c.arg(1), (unsigned long long)c.arg(2), (unsigned long long)c.arg(3),
                 (unsigned long long)c.arg(4), (unsigned long long)c.arg(5),
                 (describe_addr(caller) + " rip=" + describe_addr(static_cast<u64>(c.uc->uc_mcontext.gregs[REG_RIP]))).c_str());
        }
        r = s.fn(c);
        if (g_verbose >= 2 && !c.replaced) logf("    -> %08llx", (unsigned long long)r);
    } else {
        // Log each unimplemented service once, then keep quiet about it.
        static bool warned[0x10000] = {};
        if (!warned[ssn & 0xFFFF]) {
            warned[ssn & 0xFFFF] = true;
            if (g_verbose >= 1)
                logf("[sys] %s (0x%x) is not implemented (%llx, %llx, %llx, %llx)", s.name ? s.name : "unknown service",
                     ssn, (unsigned long long)c.arg(0), (unsigned long long)c.arg(1), (unsigned long long)c.arg(2),
                     (unsigned long long)c.arg(3));
        }
        r = st::NOT_IMPLEMENTED;
    }
    if (!c.replaced) c.set_ret(r);
}

}  // namespace nt
