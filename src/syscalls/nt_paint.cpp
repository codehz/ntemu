#include "boot.hpp"
#include "gdi.hpp"
#include "kernel_client.hpp"
#include "vm.hpp"
#include "window_call.hpp"

namespace nt {
namespace {
NTSYS(NtUserGetDC) { return acquire_dc(c.arg(0), false); }
NTSYS(NtUserGetWindowDC) { return acquire_dc(c.arg(0), true); }
NTSYS(NtUserGetDCEx) {
    if (c.arg32(2) & 0xc0) return 0; // DCX_EXCLUDERGN / DCX_INTERSECTRGN
    return acquire_dc(c.arg(0), c.arg32(2) & 1);
}
NTSYS(NtUserReleaseDC) { return release_dc(c.arg(0)); }
}  // namespace

}  // namespace nt
