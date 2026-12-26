#include "syscall.hpp"

#include <asm/prctl.h>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/ucontext.h>
#include <unistd.h>

#include <string>
#include <vector>

#include "log.hpp"
#include "vm.hpp"

extern "C" [[noreturn]] void nt_enter_guest(uint64_t context, uint64_t ntdll_base, uint64_t rsp, uint64_t entry);

asm(R"(
.text
.global nt_enter_guest
.type nt_enter_guest, @function
nt_enter_guest:
    mov %rcx, %rax        # entry (4th SysV argument)
    mov %rdx, %rsp        # Windows stack, with a fake return address at [rsp]
    mov %rdi, %rcx        # LdrInitializeThunk argument 1: CONTEXT*
    mov %rsi, %rdx        # argument 2: ntdll base
    xor %r8d, %r8d
    xor %r9d, %r9d
    xor %r10d, %r10d
    xor %r11d, %r11d
    xor %ebx, %ebx
    xor %ebp, %ebp
    xor %esi, %esi
    xor %edi, %edi
    jmp *%rax
.size nt_enter_guest, .-nt_enter_guest
)");

namespace nt {

thread_local Thread* t_self = nullptr;
static std::shared_ptr<Process> g_process = std::make_shared<Process>();
static std::shared_ptr<Thread> g_thread;
Process& process() { return *g_process; }
std::shared_ptr<Process> process_ref() { return g_process; }
std::shared_ptr<Thread> thread_ref() { return g_thread; }
void set_thread_ref(std::shared_ptr<Thread> th) { g_thread = std::move(th); }

static std::vector<std::pair<u64, u64>> g_host_text;  // executable host code ranges

namespace {
struct Module { u64 base, size; std::string name; };
std::mutex g_mod_mu;
std::vector<Module> g_modules;
}  // namespace

void note_module(u64 base, u64 size, const std::u16string& name) {
    std::string n = narrow(name);
    auto p = n.find_last_of("\\");
    if (p != std::string::npos) n = n.substr(p + 1);
    std::lock_guard lk(g_mod_mu);
    for (auto& m : g_modules)
        if (m.base == base) { m.size = size; m.name = n; return; }
    g_modules.push_back({base, size, n});
}

std::string describe_addr(u64 addr) {
    std::lock_guard lk(g_mod_mu);
    for (auto& m : g_modules)
        if (addr >= m.base && addr < m.base + m.size) {
            char buf[128];
            std::snprintf(buf, sizeof(buf), "%s+0x%llx", m.name.c_str(), (unsigned long long)(addr - m.base));
            return buf;
        }
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx", (unsigned long long)addr);
    return buf;
}

u64 guest_caller(Call& c) {
    u64 sp = c.rsp();
    if (!AddressSpace::get().readable(sp, 8)) return 0;
    return *reinterpret_cast<const u64*>(sp);
}

static bool host_pc(u64 pc) {
    for (auto& [a, b] : g_host_text)
        if (pc >= a && pc < b) return true;
    return false;
}

// ---- register state -------------------------------------------------------------------

void context_from_uc(const ucontext_t* ucc, Context& c) {
    auto* uc = const_cast<ucontext_t*>(ucc);
    std::memset(&c, 0, sizeof(c));
    c.ContextFlags = CONTEXT_ALL;
    c.MxCsr = 0x1F80;
    c.SegCs = 0x33;
    c.SegDs = 0x2B;
    c.SegEs = 0x2B;
    c.SegFs = 0x53;
    c.SegGs = 0x2B;
    c.SegSs = 0x2B;
    c.EFlags = static_cast<u32>(uc->uc_mcontext.gregs[REG_EFL]);
    c.Rax = static_cast<u64>(uc->uc_mcontext.gregs[REG_RAX]);
    c.Rcx = static_cast<u64>(uc->uc_mcontext.gregs[REG_RCX]);
    c.Rdx = static_cast<u64>(uc->uc_mcontext.gregs[REG_RDX]);
    c.Rbx = static_cast<u64>(uc->uc_mcontext.gregs[REG_RBX]);
    c.Rsp = static_cast<u64>(uc->uc_mcontext.gregs[REG_RSP]);
    c.Rbp = static_cast<u64>(uc->uc_mcontext.gregs[REG_RBP]);
    c.Rsi = static_cast<u64>(uc->uc_mcontext.gregs[REG_RSI]);
    c.Rdi = static_cast<u64>(uc->uc_mcontext.gregs[REG_RDI]);
    c.R8 = static_cast<u64>(uc->uc_mcontext.gregs[REG_R8]);
    c.R9 = static_cast<u64>(uc->uc_mcontext.gregs[REG_R9]);
    c.R10 = static_cast<u64>(uc->uc_mcontext.gregs[REG_R10]);
    c.R11 = static_cast<u64>(uc->uc_mcontext.gregs[REG_R11]);
    c.R12 = static_cast<u64>(uc->uc_mcontext.gregs[REG_R12]);
    c.R13 = static_cast<u64>(uc->uc_mcontext.gregs[REG_R13]);
    c.R14 = static_cast<u64>(uc->uc_mcontext.gregs[REG_R14]);
    c.R15 = static_cast<u64>(uc->uc_mcontext.gregs[REG_R15]);
    c.Rip = static_cast<u64>(uc->uc_mcontext.gregs[REG_RIP]);
}

void context_to_uc(const Context& c, ucontext_t* uc) {
    u32 fl = c.ContextFlags;
    if ((fl & CONTEXT_INTEGER) == CONTEXT_INTEGER) {
        uc->uc_mcontext.gregs[REG_RAX] = static_cast<greg_t>(c.Rax);
        uc->uc_mcontext.gregs[REG_RCX] = static_cast<greg_t>(c.Rcx);
        uc->uc_mcontext.gregs[REG_RDX] = static_cast<greg_t>(c.Rdx);
        uc->uc_mcontext.gregs[REG_RBX] = static_cast<greg_t>(c.Rbx);
        uc->uc_mcontext.gregs[REG_RBP] = static_cast<greg_t>(c.Rbp);
        uc->uc_mcontext.gregs[REG_RSI] = static_cast<greg_t>(c.Rsi);
        uc->uc_mcontext.gregs[REG_RDI] = static_cast<greg_t>(c.Rdi);
        uc->uc_mcontext.gregs[REG_R8] = static_cast<greg_t>(c.R8);
        uc->uc_mcontext.gregs[REG_R9] = static_cast<greg_t>(c.R9);
        uc->uc_mcontext.gregs[REG_R10] = static_cast<greg_t>(c.R10);
        uc->uc_mcontext.gregs[REG_R11] = static_cast<greg_t>(c.R11);
        uc->uc_mcontext.gregs[REG_R12] = static_cast<greg_t>(c.R12);
        uc->uc_mcontext.gregs[REG_R13] = static_cast<greg_t>(c.R13);
        uc->uc_mcontext.gregs[REG_R14] = static_cast<greg_t>(c.R14);
        uc->uc_mcontext.gregs[REG_R15] = static_cast<greg_t>(c.R15);
    }
    if ((fl & CONTEXT_CONTROL) == CONTEXT_CONTROL) {
        uc->uc_mcontext.gregs[REG_RSP] = static_cast<greg_t>(c.Rsp);
        uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(c.Rip);
        // Only user-settable flags.
        uc->uc_mcontext.gregs[REG_EFL] = static_cast<greg_t>((c.EFlags & 0x00000DD5u) | 0x202u);
    }
}

void apply_context(Call& c, const Context& ctx) {
    context_to_uc(ctx, c.uc);
    c.replaced = true;
}

void dump_state(ucontext_t* uc, u64 addr) {
    MemInfo mi;
    if (addr && AddressSpace::get().query(addr, mi))
        logf("  memory at %llx: base %llx alloc %llx size %llx state %x protect %x type %x",
             (unsigned long long)addr, (unsigned long long)mi.BaseAddress,
             (unsigned long long)mi.AllocationBase, (unsigned long long)mi.RegionSize, mi.State, mi.Protect, mi.Type);
    auto& m = uc->uc_mcontext;
    logf("  rip=%llx rsp=%llx rbp=%llx%s", (unsigned long long)m.gregs[REG_RIP], (unsigned long long)m.gregs[REG_RSP],
         (unsigned long long)m.gregs[REG_RBP], host_pc(static_cast<u64>(m.gregs[REG_RIP])) ? " (host)" : " (Windows)");
    logf("  rax=%016llx rbx=%016llx rcx=%016llx rdx=%016llx", (unsigned long long)m.gregs[REG_RAX],
         (unsigned long long)m.gregs[REG_RBX], (unsigned long long)m.gregs[REG_RCX], (unsigned long long)m.gregs[REG_RDX]);
    logf("  rsi=%016llx rdi=%016llx r8 =%016llx r9 =%016llx", (unsigned long long)m.gregs[REG_RSI],
         (unsigned long long)m.gregs[REG_RDI], (unsigned long long)m.gregs[REG_R8], (unsigned long long)m.gregs[REG_R9]);
    logf("  r10=%016llx r11=%016llx r12=%016llx r13=%016llx", (unsigned long long)m.gregs[REG_R10],
         (unsigned long long)m.gregs[REG_R11], (unsigned long long)m.gregs[REG_R12], (unsigned long long)m.gregs[REG_R13]);
    logf("  r14=%016llx r15=%016llx efl=%08llx", (unsigned long long)m.gregs[REG_R14],
         (unsigned long long)m.gregs[REG_R15], (unsigned long long)m.gregs[REG_EFL]);
    // Frame-pointer backtrace if it stays in readable memory.
    u64 fp = static_cast<u64>(m.gregs[REG_RBP]);
    std::string bt;
    for (int k = 0; k < 24 && fp && AddressSpace::get().readable(fp, 16); ++k) {
        u64 ret = *gp<u64>(fp + 8);
        char b[32];
        std::snprintf(b, sizeof(b), " %llx", (unsigned long long)ret);
        bt += b;
        if (ret == 0) break;
        u64 next = *gp<u64>(fp);
        if (next <= fp) break;
        fp = next;
    }
    logf("  backtrace: %s", bt.c_str());
    if (g_verbose >= 2) {
        for (int n : {0, 1}) {
            u64 p = static_cast<u64>(m.gregs[n == 0 ? REG_RCX : REG_RDX]);
            if (!AddressSpace::get().readable(p, 0x40)) continue;
            for (u64 o = 0; o < 0x40; o += 0x20) {
                const auto* q = gp<u32>(p + o);
                logf("  [%s+%02llx] %08x %08x %08x %08x %08x %08x %08x %08x", n == 0 ? "rcx" : "rdx",
                     (unsigned long long)o, q[0], q[1], q[2], q[3], q[4], q[5], q[6], q[7]);
            }
        }
    }
}




void exit_process(u32 status) {
    LOG_INFO("[process] exit status 0x%x", status);
    _exit(static_cast<int>(status));
}

void exit_current_thread(u32 status) {
    if (t_self) {
        t_self->exited = true;
        t_self->exit_status = status;
    }
    _exit(static_cast<int>(status));
}

// ---- signal handlers ---------------------------------------------------------------------

static void on_sigsys(int, siginfo_t* si, void* ucv) {
    auto* uc = static_cast<ucontext_t*>(ucv);
    u64 pc = static_cast<u64>(uc->uc_mcontext.gregs[REG_RIP]);
    u32 ssn = static_cast<u32>(uc->uc_mcontext.gregs[REG_RAX]) & 0xFFFFu;
    (void)pc;
    (void)si;
    Call c{uc};
    dispatch_syscall(ssn, c);
}

static const char* signal_name(int sig) {
    switch (sig) {
        case SIGSEGV: return "SIGSEGV";
        case SIGBUS: return "SIGBUS";
        case SIGILL: return "SIGILL";
        case SIGTRAP: return "SIGTRAP";
        case SIGFPE: return "SIGFPE";
        case SIGSYS: return "SIGSYS";
    }
    return "signal";
}

static void on_fault(int sig, siginfo_t* si, void* ucv) {
    auto* uc = static_cast<ucontext_t*>(ucv);
    LOG_WARN("[crash] %s in %s code: addr=%llx", signal_name(sig),
             host_pc(static_cast<u64>(uc->uc_mcontext.gregs[REG_RIP])) ? "host" : "Windows",
             (unsigned long long)si->si_addr);
    dump_state(uc, reinterpret_cast<u64>(si->si_addr));
    _exit(128 + sig);
}

// ---- seccomp -----------------------------------------------------------------------------

static void install_seccomp() {
    FILE* f = std::fopen("/proc/self/maps", "re");
    if (!f) {
        logf("fatal: cannot read /proc/self/maps");
        _exit(70);
    }
    char line[512];
    while (std::fgets(line, sizeof(line), f)) {
        unsigned long long a, b;
        char perms[8] = {};
        if (std::sscanf(line, "%llx-%llx %7s", &a, &b, perms) == 3 && perms[2] == 'x') {
            // Ignore mappings above the 47-bit user range (e.g. the x86_64 vsyscall page),
            // whose addresses would overflow the 4 GiB window split below.
            if (b <= (1ull << 47)) g_host_text.emplace_back(a, b);
        }
    }
    std::fclose(f);

    std::vector<std::pair<u64, u64>> parts;
    for (auto [a, b] : g_host_text) {
        while (a < b) {
            u64 win_end = (a | 0xFFFFFFFFull) + 1;
            u64 e = std::min<u64>(b, win_end);
            parts.emplace_back(a, e);
            a = e;
        }
    }
    constexpr u32 kIpLo = offsetof(seccomp_data, instruction_pointer);
    constexpr u32 kIpHi = kIpLo + 4;
    std::vector<sock_filter> prog;
    prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)));
    prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0));
    prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kIpHi));
    for (auto [a, e] : parts) {
        u32 hi = static_cast<u32>(a >> 32);
        u32 lo = static_cast<u32>(a);
        u32 last = static_cast<u32>(e - 1);
        prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, hi, 0, 5));
        prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kIpLo));
        prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo, 0, 2));
        prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, last, 1, 0));
        prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kIpHi));
    }
    prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));
    sock_fprog fp{static_cast<unsigned short>(prog.size()), prog.data()};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        logf("fatal: PR_SET_NO_NEW_PRIVS failed: %s", strerror(errno));
        _exit(70);
    }
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &fp) != 0) {
        logf("fatal: seccomp filter rejected: %s", strerror(errno));
        _exit(70);
    }
    LOG_INFO("[trap] seccomp active: %zu host code ranges pass, every other syscall traps", g_host_text.size());
}

void trap_init() {
    struct sigaction sa{};
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sigemptyset(&sa.sa_mask);
    sa.sa_sigaction = on_sigsys;
    sigaction(SIGSYS, &sa, nullptr);
    sa.sa_sigaction = on_fault;
    for (int s : {SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE}) sigaction(s, &sa, nullptr);
    install_seccomp();
}

void trap_thread_init(Thread* th) {
    void* p = mmap(nullptr, 1u << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        logf("fatal: no memory for signal stack");
        _exit(70);
    }
    stack_t ss{};
    ss.ss_sp = p;
    ss.ss_size = 1u << 20;
    ss.ss_flags = 0;
    sigaltstack(&ss, nullptr);
    (void)th;
}

}  // namespace nt
