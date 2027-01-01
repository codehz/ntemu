#include "abi/environment.hpp"
#include "syscall.hpp"

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <linux/audit.h>
#include <linux/futex.h>
#include <linux/prctl.h>
#include <pthread.h>
#include <setjmp.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ucontext.h>
#include <unistd.h>

#include <string>
#include <vector>

#include "boot.hpp"
#include "log.hpp"
#include "vm.hpp"
#include "console.hpp"
#include "kernel_client.hpp"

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

asm(R"(
.text
)");


namespace nt {

// One-byte thread-local switch read by the kernel: BLOCK traps Windows syscalls, ALLOW lets host
// libc make its own syscalls while a handler or setup code runs.
static thread_local constinit volatile u8 t_dispatch = SYSCALL_DISPATCH_FILTER_ALLOW;
// Always-allowed executable range containing the installed SIGSYS restorer, for rt_sigreturn.
static unsigned long g_direct_start, g_direct_len;

static thread_local sigjmp_buf t_host_stack;
static thread_local volatile sig_atomic_t t_exit_requested = 0;

bool thread_terminating() {
    return t_exit_requested || (t_self && t_self->suspend_gate &&
        __atomic_load_n(&t_self->suspend_gate->terminate, __ATOMIC_ACQUIRE));
}

static void resume_guest_dispatch() {
    // Arm first: a kill arriving after the check must see guest mode.
    t_dispatch = SYSCALL_DISPATCH_FILTER_BLOCK;
    if (thread_terminating()) {
        t_dispatch = SYSCALL_DISPATCH_FILTER_ALLOW;
        siglongjmp(t_host_stack, 1);
    }
}

void enter_guest(u64 context_ptr, u64 ntdll_base, u64 stack_rsp, u64 entry) {
    // The Windows stack and SIGSYS altstack are separate from the pthread
    // stack. Resume here on thread exit so neither stack is freed in use.
    if (sigsetjmp(t_host_stack, 1)) return;
    resume_guest_dispatch();
    nt_enter_guest(context_ptr, ntdll_base, stack_rsp, entry);
}

thread_local Thread* t_self = nullptr;
static thread_local std::shared_ptr<Process> t_process;
static thread_local std::shared_ptr<Thread> t_thread;
Process& process() { return *t_process; }
std::shared_ptr<Process> process_ref() { return t_process; }
std::shared_ptr<Thread> thread_ref() { return t_thread; }
void set_process_ref(std::shared_ptr<Process> p) { t_process = std::move(p); }

static thread_local ThreadControl* t_suspend_page = nullptr;

ThreadControl* map_thread_gate(int fd) {
    if (fd < 0) return nullptr;
    void* p = mmap(nullptr, 0x1000, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    ::close(fd);
    if (p == MAP_FAILED) return nullptr;
    return static_cast<ThreadControl*>(p);
}

static void gate_wait(ThreadControl* page) {
    if (!page) return;
    while (__atomic_load_n(&page->suspended, __ATOMIC_ACQUIRE) != 0) {
        long r = ::syscall(SYS_futex, &page->suspended, FUTEX_WAIT, 1u, nullptr, nullptr, 0);
        if (r != 0 && errno != EAGAIN && errno != EINTR) break;
    }
}

void wait_thread_gate(ThreadControl* page) { gate_wait(page); }
void set_thread_suspend_gate(ThreadControl* page) { t_suspend_page = page; }
void set_thread_ref(std::shared_ptr<Thread> th) {
    t_thread = std::move(th);
    t_self = t_thread.get();
}

static std::vector<std::pair<u64, u64>> g_host_text;  // executable host code ranges
// Collect the executable host mappings, used to recognise host PCs and the SIGSYS restorer.
static void collect_host_text() {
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
            // Ignore mappings above the 47-bit user range (e.g. the x86_64 vsyscall page).
            if (b <= (1ull << 47)) g_host_text.emplace_back(a, b);
        }
    }
    std::fclose(f);
}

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
    if (auto* fp = uc->uc_mcontext.fpregs) {
        c.MxCsr = fp->mxcsr;
        // Only the FXSAVE registers, not Linux's reserved XSAVE metadata.
        std::memcpy(c.FltSave, fp, 0x1A0);
    }
}

void context_to_uc(const Context& c, ucontext_t* uc) {
    u32 fl = c.ContextFlags;
    if (auto* fp = uc->uc_mcontext.fpregs; fp && (fl & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT) {
        u32 mask = fp->mxcr_mask;
        std::memcpy(fp, c.FltSave, 0x1A0);
        fp->mxcr_mask = mask;
        fp->mxcsr = c.MxCsr & (mask ? mask : 0xFFBF);
    }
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
    console_shutdown_process();
    if (auto p = process_ref(); p && p->server_obj) client().terminate_process(p->server_obj, status);
    LOG_INFO("[process] exit status 0x%x", status);
    _exit(static_cast<int>(status));
}

void exit_current_thread(u32 status) {
    auto* th = t_self;
    if (!th) _exit(static_cast<int>(status));
    // The self RPC publishes exit (and elects the last thread). Drain on
    // the issuer first, while its guest stack and connection are still live.
    th->rundown_io();
    worker_exit(*th);
    bool last = true;
    if (th->server_obj) last = client().terminate_thread(th->server_obj, status);
    if (last) {
        console_shutdown_process();
        LOG_INFO("[process] exit status 0x%x", status);
        _exit(static_cast<int>(status));
    }
    // Let the syscall handler unwind its C++ locals before switching stacks.
    t_exit_requested = true;
}

void trap_thread_cleanup() {
    stack_t disable{}, old{};
    disable.ss_flags = SS_DISABLE;
    if (sigaltstack(&disable, &old) == 0 && !(old.ss_flags & SS_DISABLE))
        ::munmap(old.ss_sp, old.ss_size);
    auto* th = t_self;
    set_thread_suspend_gate(nullptr);
    // Forced exits bypass NtTerminateThread on the victim. No more guest
    // submissions are possible here; keep its stack mapped through the CQEs.
    th->rundown_io();
    worker_exit(*th);
    release_thread_desktop(th->tid);
    {
        std::lock_guard lk(process().threads_mu);
        process().local_threads.erase(th->tid);
    }
    auto& as = AddressSpace::get();
    for (u64 base : {th->stack_alloc, th->teb}) {
        u64 size = 0;
        as.free(base, size, MEM_RELEASE);
    }
    th->close_alerts();
    client().disconnect();
}

// ---- signal handlers ---------------------------------------------------------------------

#ifndef SYS_USER_DISPATCH
static constexpr int SYS_USER_DISPATCH = 2;
#endif

static void on_sigsys(int, siginfo_t* si, void* ucv) {
    u8 prev = t_dispatch;
    t_dispatch = SYSCALL_DISPATCH_FILTER_ALLOW;
    if (prev != SYSCALL_DISPATCH_FILTER_BLOCK || !si || si->si_code != SYS_USER_DISPATCH ||
        si->si_arch != AUDIT_ARCH_X86_64) {
        static constexpr char msg[] = "fatal: unexpected SIGSYS\n";
        ssize_t n = write(diagnostic_fd, msg, sizeof(msg) - 1);
        (void)n;
        _exit(128 + SIGSYS);
    }
    auto* uc = static_cast<ucontext_t*>(ucv);
    u32 ssn = static_cast<u32>(si->si_syscall) & 0xFFFFu;
    Call c{uc};
    dispatch_syscall(ssn, c);
    resume_guest_dispatch();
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

// KiUserExceptionDispatcher consumes a stack frame, not a normal function call.
struct ExceptionFrame {
    Context context;
    u8 extension[0x20];
    ExceptionRecord record;
    u64 padding;
    u64 rip, cs, flags, rsp, ss;
};
static_assert(offsetof(ExceptionFrame, record) == 0x4F0);
static_assert(offsetof(ExceptionFrame, rip) == 0x590);
static_assert(sizeof(ExceptionFrame) == 0x5C0);

NTSTATUS dispatch_exception(Call& c, const ExceptionRecord& record, const Context& ctx) {
    if (!g_ntdll.KiUserExceptionDispatcher) return st::NOT_IMPLEMENTED;
    u64 top = align_down(ctx.Rsp, 16);
    if (top < sizeof(ExceptionFrame)) return st::STACK_OVERFLOW;
    u64 sp = top - sizeof(ExceptionFrame);
    if (!AddressSpace::get().writable(sp, sizeof(ExceptionFrame))) return st::STACK_OVERFLOW;
    *gp<ExceptionFrame>(sp) = {ctx, {}, record, 0, ctx.Rip, ctx.SegCs, ctx.EFlags, ctx.Rsp, ctx.SegSs};
    apply_context(c, ctx);
    c.reg(REG_RSP) = sp;
    c.reg(REG_RIP) = g_ntdll.KiUserExceptionDispatcher;
    c.reg(REG_EFL) &= ~0x500ull;  // clear TF and DF only for the dispatcher
    return st::SUCCESS;
}

static bool guest_fault(int sig, siginfo_t* si, ucontext_t* uc) {
    Context ctx;
    context_from_uc(uc, ctx);
    ExceptionRecord record{};
    switch (sig) {
        case SIGSEGV:
        case SIGBUS: {
            auto& regs = uc->uc_mcontext.gregs;
            u64 error = regs[REG_TRAPNO] == 14 ? regs[REG_ERR] : 0;
            record.ExceptionCode = st::ACCESS_VIOLATION;
            record.NumberParameters = 2;
            record.ExceptionInformation[0] = (error & 16) ? 8 : (error & 2) ? 1 : 0;
            record.ExceptionInformation[1] = reinterpret_cast<u64>(si->si_addr);
            if (sig == SIGSEGV && si->si_code == SEGV_ACCERR && t_self) {
                auto& limit = *gp<u64>(t_self->teb + teb::StackLimit);
                record.ExceptionCode = AddressSpace::get().guard_fault(record.ExceptionInformation[1],
                                                                        t_self->stack_alloc, limit);
                if (record.ExceptionCode == st::SUCCESS) return true;
            }
            break;
        }
        case SIGILL: record.ExceptionCode = st::ILLEGAL_INSTRUCTION; break;
        case SIGFPE:
            switch (si->si_code) {
                case FPE_INTDIV: record.ExceptionCode = st::INTEGER_DIVIDE_BY_ZERO; break;
                case FPE_FLTDIV: record.ExceptionCode = st::FLOAT_DIVIDE_BY_ZERO; break;
                case FPE_FLTOVF: record.ExceptionCode = st::FLOAT_OVERFLOW; break;
                case FPE_FLTRES: record.ExceptionCode = st::FLOAT_INEXACT_RESULT; break;
                case FPE_FLTINV:
                case FPE_FLTUND: {
                    // Linux folds denormal operands into underflow and x87 stack faults into invalid.
                    auto* fp = uc->uc_mcontext.fpregs;
                    bool x87 = uc->uc_mcontext.gregs[REG_TRAPNO] == 16;
                    if (si->si_code == FPE_FLTINV) {
                        record.ExceptionCode = x87 && fp && (fp->swd & 0x40) ? st::FLOAT_STACK_CHECK
                                                                              : st::FLOAT_INVALID_OPERATION;
                    } else {
                        u32 active = fp ? (x87 ? fp->swd & ~fp->cwd : fp->mxcsr & ~(fp->mxcsr >> 7)) : 0;
                        record.ExceptionCode = (active & 2) ? st::FLOAT_DENORMAL_OPERAND : st::FLOAT_UNDERFLOW;
                    }
                    break;
                }
                default: return false;
            }
            break;
        case SIGTRAP:
            if (uc->uc_mcontext.gregs[REG_TRAPNO] == 3) {
                --ctx.Rip;  // INT3 saves the following PC on Linux.
                record.ExceptionCode = st::BREAKPOINT;
                record.NumberParameters = 1;
            } else {
                record.ExceptionCode = st::SINGLE_STEP;
            }
            break;
        default: return false;
    }
    record.ExceptionAddress = ctx.Rip;
    Call call{uc};
    return ok(dispatch_exception(call, record, ctx));
}

static void on_fault(int sig, siginfo_t* si, void* ucv) {
    u8 prev = t_dispatch;
    t_dispatch = SYSCALL_DISPATCH_FILTER_ALLOW;
    auto* uc = static_cast<ucontext_t*>(ucv);
    if (prev == SYSCALL_DISPATCH_FILTER_BLOCK && si->si_code > 0 &&
        !host_pc(uc->uc_mcontext.gregs[REG_RIP]) && guest_fault(sig, si, uc)) {
        resume_guest_dispatch();
        return;
    }
    LOG_WARN("[crash] %s in %s code: addr=%llx", signal_name(sig),
             host_pc(static_cast<u64>(uc->uc_mcontext.gregs[REG_RIP])) ? "host" : "Windows",
             (unsigned long long)si->si_addr);
    dump_state(uc, reinterpret_cast<u64>(si->si_addr));
    _exit(128 + sig);
}

static void on_thread_kill(int, siginfo_t*, void*) {
    // Never jump out of C++ code holding locks. SIGSYS will finish its
    // dispatch and unwind locals before returning to the host stack.
    t_exit_requested = 1;
    if (t_dispatch == SYSCALL_DISPATCH_FILTER_BLOCK) {
        t_dispatch = SYSCALL_DISPATCH_FILTER_ALLOW;
        siglongjmp(t_host_stack, 1);
    }
}

static void on_thread_suspend(int, siginfo_t*, void* ucv) {
    u8 prev = t_dispatch;
    t_dispatch = SYSCALL_DISPATCH_FILTER_ALLOW;
    if (ThreadControl* page = t_suspend_page) {
        auto* uc = static_cast<ucontext_t*>(ucv);
        context_from_uc(uc, page->context);
        __atomic_store_n(&page->parked, 1u, __ATOMIC_RELEASE);
        ::syscall(SYS_futex, &page->parked, FUTEX_WAKE, 1u, nullptr, nullptr, 0);
        while (__atomic_load_n(&page->suspended, __ATOMIC_ACQUIRE) != 0) {
            long r = ::syscall(SYS_futex, &page->suspended, FUTEX_WAIT, 1u, nullptr, nullptr, 0);
            if (r != 0 && errno != EAGAIN && errno != EINTR) break;
        }
        if (__atomic_load_n(&page->apply, __ATOMIC_ACQUIRE) != 0) {
            context_to_uc(page->context, uc);
            __atomic_store_n(&page->apply, 0u, __ATOMIC_RELEASE);
        }
        __atomic_store_n(&page->parked, 0u, __ATOMIC_RELEASE);
        ::syscall(SYS_futex, &page->parked, FUTEX_WAKE, 1u, nullptr, nullptr, 0);
    }
    if (prev == SYSCALL_DISPATCH_FILTER_BLOCK) resume_guest_dispatch();
}


[[noreturn]] static void fatal_syscall(const char* operation, int error) {
    logf("fatal: %s failed: %s", operation, strerror(error));
    _exit(70);
}

void trap_init() {
    collect_host_text();

    struct sigaction sa{};
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    sa.sa_sigaction = on_sigsys;
    if (sigaction(SIGSYS, &sa, nullptr) != 0) {
        int e = errno;
        fatal_syscall("sigaction", e);
    }

    struct sigaction installed{};
    if (sigaction(SIGSYS, nullptr, &installed) != 0) {
        int e = errno;
        fatal_syscall("sigaction query SIGSYS", e);
    }
    u64 restorer = reinterpret_cast<u64>(installed.sa_restorer);
    bool found = false;
    if (restorer) {
        for (auto& [a, b] : g_host_text) {
            if (a <= restorer && restorer < b) {
                g_direct_start = a;
                g_direct_len = b - a;
                found = true;
                break;
            }
        }
    }
    if (!found) {
        logf("fatal: cannot locate SIGSYS restorer in host executable mappings");
        _exit(70);
    }

    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sa.sa_sigaction = on_fault;
    for (int s : {SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE}) {
        if (sigaction(s, &sa, nullptr) != 0) {
            int e = errno;
            fatal_syscall("sigaction", e);
        }
    }
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sa.sa_sigaction = on_thread_kill;
    if (sigaction(SIGUSR1, &sa, nullptr) != 0) {
        int e = errno;
        fatal_syscall("sigaction SIGUSR1", e);
    }
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sa.sa_sigaction = on_thread_suspend;
    if (sigaction(SIGUSR2, &sa, nullptr) != 0) {
        int e = errno;
        fatal_syscall("sigaction SIGUSR2", e);
    }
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
    if (sigaltstack(&ss, nullptr) != 0) {
        int e = errno;
        fatal_syscall("sigaltstack", e);
    }

    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGSYS);
    int err = pthread_sigmask(SIG_UNBLOCK, &set, nullptr);
    if (err != 0) fatal_syscall("pthread_sigmask", err);

    t_dispatch = SYSCALL_DISPATCH_FILTER_ALLOW;
    if (prctl(PR_SET_SYSCALL_USER_DISPATCH, static_cast<unsigned long>(PR_SYS_DISPATCH_ON), g_direct_start,
              g_direct_len, reinterpret_cast<unsigned long>(const_cast<u8*>(&t_dispatch))) != 0) {
        int e = errno;
        fatal_syscall("PR_SET_SYSCALL_USER_DISPATCH", e);
    }
    LOG_INFO("[trap] syscall user dispatch active");
    (void)th;
}

}  // namespace nt
