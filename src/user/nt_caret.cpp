#include "abi/environment.hpp"
#include "boot.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {
u64 request(WindowRequest req) {
    auto r = client().window(req);
    if (r.error) *gp<u32>(t_self->teb + teb::LastErrorValue) = r.error;
    return r.value;
}

NTSYS(NtUserCreateCaret) {
    WindowRequest req{WindowOp::CreateCaret};
    req.window.hwnd = c.arg(0);
    req.value = c.arg(1);
    req.window.width = c.arg32(2);
    req.window.height = c.arg32(3);
    return request(req);
}
NTSYS(NtUserDestroyCaret) { return request({WindowOp::DestroyCaret}); }
NTSYS(NtUserShowCaret) {
    WindowRequest req{WindowOp::ShowCaret};
    req.window.hwnd = c.arg(0);
    return request(req);
}
NTSYS(NtUserHideCaret) {
    WindowRequest req{WindowOp::HideCaret};
    req.window.hwnd = c.arg(0);
    return request(req);
}
NTSYS(NtUserSetCaretPos) {
    WindowRequest req{WindowOp::SetCaretPos};
    req.window.x = c.arg32(0);
    req.window.y = c.arg32(1);
    return request(req);
}
NTSYS(NtUserGetCaretPos) {
    if (!AddressSpace::get().writable(c.arg(0), 8)) return 0;
    auto r = client().window({WindowOp::GetCaretPos});
    if (r.error) return 0;
    auto point = gp<i32>(c.arg(0));
    point[0] = r.window.x;
    point[1] = r.window.y;
    return 1;
}
NTSYS(NtUserSetCaretBlinkTime) {
    WindowRequest req{WindowOp::SetCaretBlink};
    req.value = c.arg32(0);
    return request(req);
}
NTSYS(NtUserGetCaretBlinkTime) { return request({WindowOp::GetCaretBlink}); }
}  // namespace
}  // namespace nt
