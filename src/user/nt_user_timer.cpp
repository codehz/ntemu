#include "abi/environment.hpp"
#include "boot.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"

namespace nt {
namespace {

u64 timer_request(const QueueRequest& request) {
    auto reply = client().user_queue(request);
    if (ok(reply.status)) return request.op == QueueOp::SetTimer ? reply.msg.wparam : reply.result;
    u32 error = 87;
    if (reply.status == st::INVALID_HANDLE) error = 1400;
    else if (reply.status == st::ACCESS_DENIED) error = 5;
    else if (reply.status == st::INSUFFICIENT_RESOURCES) error = 8;
    *gp<u32>(t_self->teb + teb::LastErrorValue) = error;
    return 0;
}

u64 set_timer(Call& c, bool system) {
    QueueRequest request{QueueOp::SetTimer};
    request.flags = system;
    request.msg.hwnd = c.arg(0);
    request.msg.wparam = c.arg(1);
    request.first = c.arg32(2);
    if (!system) request.msg.lparam = c.arg(3);
    return timer_request(request);
}

u64 kill_timer(Call& c, bool system) {
    QueueRequest request{QueueOp::KillTimer};
    request.flags = system;
    request.msg.hwnd = c.arg(0);
    request.msg.wparam = c.arg(1);
    return timer_request(request);
}

NTSYS(NtUserSetTimer) { return set_timer(c, false); }
NTSYS(NtUserKillTimer) { return kill_timer(c, false); }
NTSYS(NtUserSetSystemTimer) { return set_timer(c, true); }
NTSYS(NtUserKillSystemTimer) { return kill_timer(c, true); }

}  // namespace
}  // namespace nt
