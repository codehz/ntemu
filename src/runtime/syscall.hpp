// System call registration and dispatch.
//
// Handlers register by their exported Nt* name. At startup the kernel reads the
// `mov eax, imm32` of each Nt* stub exported by ntdll.dll to learn the service numbers of
// the Windows build it runs, so no build-specific number is hardcoded.
#pragma once
#include <ucontext.h>

#include "nt.hpp"
#include "object.hpp"

namespace nt {

// A Windows system call in progress, as seen in the SIGSYS ucontext.
struct Call {
    ucontext_t* uc;
    bool replaced = false;  // handler loaded a new context; return value must not overwrite RAX

    u64& reg(int which) { return reinterpret_cast<u64*>(uc->uc_mcontext.gregs)[which]; }
    u64 rsp() const { return static_cast<u64>(uc->uc_mcontext.gregs[REG_RSP]); }
    // x64 Windows syscall convention: rcx was moved to r10 by the ntdll stub; stack args after
    // return address + 0x20 shadow space.
    u64 arg(int i) {
        switch (i) {
            case 0: return static_cast<u64>(uc->uc_mcontext.gregs[REG_R10]);
            case 1: return static_cast<u64>(uc->uc_mcontext.gregs[REG_RDX]);
            case 2: return static_cast<u64>(uc->uc_mcontext.gregs[REG_R8]);
            case 3: return static_cast<u64>(uc->uc_mcontext.gregs[REG_R9]);
            default: {
                u64 sp = rsp();
                u64 v = 0;
                std::memcpy(&v, reinterpret_cast<const void*>(sp + 0x28 + 8ull * (i - 4)), 8);
                return v;
            }
        }
    }
    u32 arg32(int i) { return static_cast<u32>(arg(i)); }
    bool flag(int i) { return static_cast<u8>(arg(i)) != 0; }
    void set_ret(u64 v) { uc->uc_mcontext.gregs[REG_RAX] = static_cast<greg_t>(v); }
};

using Handler = u64 (*)(Call&);

struct SyscallRegistration {
    SyscallRegistration(const char* name, Handler h);
};

#define NTSYS(Name)                                                     \
    static u64 sys_##Name(::nt::Call& c);                               \
    static ::nt::SyscallRegistration reg_##Name(#Name, sys_##Name);     \
    static u64 sys_##Name([[maybe_unused]] ::nt::Call& c)

void bind_syscalls(u64 image_base, const char* image_name);
void dispatch_syscall(u32 ssn, Call& c);
const char* syscall_name(u32 ssn);

template <typename T>
inline T* out_ptr(u64 p) { return p ? reinterpret_cast<T*>(p) : nullptr; }

inline void put_iosb(u64 iosb, NTSTATUS s, u64 info) {
    if (!iosb) return;
    auto* io = reinterpret_cast<IoStatusBlock*>(iosb);
    io->Information = info;
    // Pollers can reuse the IOSB as soon as they observe the final status.
    __atomic_store_n(&io->Status, static_cast<u64>(s), __ATOMIC_RELEASE);
}

// Runtime state, defined in trap.cpp.
extern thread_local Thread* t_self;
Process& process();
std::shared_ptr<Process> process_ref();
std::shared_ptr<Thread> thread_ref();
void set_process_ref(std::shared_ptr<Process> p);
void set_thread_ref(std::shared_ptr<Thread> th);

// Register state conversion.
void context_from_uc(const ucontext_t* uc, Context& c);
void context_to_uc(const Context& c, ucontext_t* uc);
void apply_context(Call& c, const Context& ctx);
NTSTATUS dispatch_exception(Call& c, const ExceptionRecord& record, const Context& ctx);
NTSTATUS deliver_alert(Call& c, NTSTATUS resume_status);
NTSTATUS enqueue_apc(Thread& th, const UserApc& apc);
int prepare_alert_wait(bool timer = false);
int prepare_stop_wait();
bool thread_terminating();

void trap_init();
void trap_thread_init(Thread* th);
void trap_thread_cleanup();
void enter_guest(u64 context_ptr, u64 ntdll_base, u64 stack_rsp, u64 entry);
[[noreturn]] void exit_process(u32 status);
void release_thread_desktop(u64 tid);
void exit_current_thread(u32 status);
void dump_state(ucontext_t* uc, u64 addr);
ThreadControl* map_thread_gate(int fd);
void set_thread_suspend_gate(ThreadControl* page);
void wait_thread_gate(ThreadControl* page);
void note_module(u64 base, u64 size, const std::u16string& name);
std::string describe_addr(u64 addr);
u64 guest_caller(Call& c);

}  // namespace nt
