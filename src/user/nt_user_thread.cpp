#include "boot.hpp"
#include "csr.hpp"
#include "syscall.hpp"
#include "gdi/gdi.hpp"
#include "window_call.hpp"
#include "user_thread.hpp"

namespace nt {
u64 input_state(u32 index);

// USER32 consults Win32ThreadInfo even in console processes. The thread can
// have an identity before its first queue operation; don't allocate it here.
u64 attach_user_thread() {
    auto& info = *gp<u64>(t_self->teb + 0x78);
    if (!info && attach_user_desktop(t_self->teb)) {
        info = t_self->teb + 0x800;
        attach_control_state();
    }
    return info;
}

namespace {
NTSYS(NtUserGetThreadState) {
    switch (c.arg32(0)) {
        case 0: return input_state(0);
        case 1: return input_state(2);
        case 2: return input_state(1);
        case 8: return sent_message_flags(); // InSendMessage[Ex]
        case 9: return last_message_time();
        case 0x0e: return attach_user_thread();
        default: return 0;
    }
}

NTSYS(NtGdiInit2) {
    return init_gdi();
}

}  // namespace
}  // namespace nt
