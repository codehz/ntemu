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
    *gp<u32>(t_self->teb + 0x68) = error;
    return 0;
}

NTSYS(NtUserSetTimer) {
    QueueRequest request{QueueOp::SetTimer};
    request.msg.hwnd = c.arg(0);
    request.msg.wparam = c.arg(1);
    request.first = c.arg32(2);
    request.msg.lparam = c.arg(3);
    return timer_request(request);
}

NTSYS(NtUserKillTimer) {
    QueueRequest request{QueueOp::KillTimer};
    request.msg.hwnd = c.arg(0);
    request.msg.wparam = c.arg(1);
    return timer_request(request);
}

}  // namespace
}  // namespace nt
