#include "abi/environment.hpp"
#include "callback.hpp"

#include "boot.hpp"
#include "vm.hpp"

namespace nt {
namespace {

// x64 KiUserCallbackDispatcher calls PEB.KernelCallbackTable[index] with
// the buffer and length after its home space. The machine frame follows.
struct CallbackFrame {
    u64 home[4];
    u64 buffer;
    u32 length, index;
    u64 rip, cs, flags, rsp, ss;
};
static_assert(offsetof(CallbackFrame, buffer) == 0x20 && offsetof(CallbackFrame, rip) == 0x30);

struct PendingCallback {
    Context context;
    CallbackCompletion complete;
};

// Keep the continuation and register image off the guest stack. No signal
// frame (including uc_mcontext.fpregs) survives the first sigreturn.
thread_local std::vector<PendingCallback> pending;

NTSYS(NtCallbackReturn) {
    constexpr NTSTATUS no_callback_active = 0xC0000258;
    if (pending.empty()) return no_callback_active;
    const auto status = c.arg32(2), length = c.arg32(1);
    const auto buffer = c.arg(0);
    auto complete = std::move(pending.back().complete);
    // Resume the parent frame before invoking its continuation: it may
    // immediately dispatch another callback on the restored guest stack.
    context_to_uc(pending.back().context, c.uc);
    pending.pop_back();
    return complete(c, status, buffer, length);
}

}  // namespace

NTSTATUS dispatch_user_callback(Call& c, u32 index, const void* input, u32 size, CallbackCompletion complete) {
    if (!g_ntdll.KiUserCallbackDispatcher) return st::NOT_IMPLEMENTED;
    if (pending.size() == 32) return st::INSUFFICIENT_RESOURCES;
    auto& vm = AddressSpace::get();
    u64 table = *gp<u64>(process().peb + peb::KernelCallbackTable);
    u64 slot = table + sizeof(u64) * index;
    if (!table || slot < table || !vm.readable(slot, sizeof(u64)) || !*gp<u64>(slot)) return st::ACCESS_VIOLATION;

    u64 bytes = align_up(sizeof(CallbackFrame), 16) + size;
    if (c.rsp() < bytes) return st::STACK_OVERFLOW;
    u64 sp = align_down(c.rsp() - bytes, 16);
    if (sp < 8 || !vm.writable(sp - 8, bytes + 8)) return st::STACK_OVERFLOW;
    auto& saved = pending.emplace_back();
    saved.complete = std::move(complete);
    auto& ctx = saved.context;
    context_from_uc(c.uc, ctx);
    u64 buffer = sp + align_up(sizeof(CallbackFrame), 16);
    *gp<CallbackFrame>(sp) = {{}, buffer, size, index, ctx.Rip, ctx.SegCs, ctx.EFlags, ctx.Rsp, ctx.SegSs};
    if (size) std::memcpy(gp<void>(buffer), input, size);
    c.reg(REG_RSP) = sp;
    c.reg(REG_RIP) = g_ntdll.KiUserCallbackDispatcher;
    c.reg(REG_EFL) &= ~0x500ull;
    c.replaced = true;
    return st::SUCCESS;
}

}  // namespace nt
