#include "abi/callbacks.hpp"
#include "abi/environment.hpp"
#include "boot.hpp"
#include "callback.hpp"
#include "user/user_view.hpp"
#include "dpi.hpp"
#include "syscall.hpp"
#include "gdi/gdi.hpp"
#include "window_call.hpp"
#include "user_thread.hpp"

namespace nt {
u64 input_state(u32 index);

// USER32 consults Win32ThreadInfo even in console processes. The thread can
// have an identity before its first queue operation; don't allocate it here.
u64 attach_user_thread() {
    auto& info = *gp<u64>(t_self->teb + teb::Win32ThreadInfo);
    if (!info && attach_user_desktop(t_self->teb)) {
        info = t_self->teb + teb::ClientInfo;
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
        case 0x0e: {
            bool first = !*gp<u64>(t_self->teb + teb::Win32ThreadInfo);
            auto info = attach_user_thread();
            // __ClientThreadSetup runs GdiProcessSetup and registers LPK.
            // Publish Win32ThreadInfo first so nested USER calls see it.
            if (first && info && ok(dispatch_user_callback(c, callback_slot::ThreadSetup, nullptr, 0,
                [info](Call& next, NTSTATUS, u64, u32) { return initialize_dpi_context(next, info); }))) return 0;
            return info;
        }
        default: return 0;
    }
}

NTSYS(NtGdiInit2) {
    return init_gdi();
}

}  // namespace
}  // namespace nt
