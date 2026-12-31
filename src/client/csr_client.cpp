#include "csr.hpp"
#include "log.hpp"
#include "ipc/ipc_attributes.hpp"
#include "kernel_client.hpp"
#include "user/user_view.hpp"
#include "vm.hpp"

namespace nt {
using namespace csr_layout;

NTSTATUS csr_finish(u64 port, Ipc& io) {
    auto m = reinterpret_cast<u64>(io.data.data());
    if (io.data.size() < msg::Data) return st::INFO_LENGTH_MISMATCH;
    LOG_TRACE("[csr] id=%u api=%x result=%x bytes=%llu", io.id, *gp<u32>(m + msg::ApiNumber),
              *gp<u32>(m + msg::ReturnValue), (unsigned long long)io.size);
    if (*gp<u32>(m + msg::ReturnValue) != st::SUCCESS) return st::SUCCESS;
    auto body = m + msg::Data;
    auto api = *gp<u32>(m + msg::ApiNumber);
    if (api == 0 && io.data.size() >= msg::Data + 20 && *gp<u32>(body) == 3) {
        auto info = *gp<u64>(body + 8);
        auto size = *gp<u32>(body + 16);
        if (*gp<u64>(m + 0x28)) {
            u64 local, remote, length;
            if (!ipc_connection_view(port, local, remote, length) || info - remote > length ||
                size > length - (info - remote)) return st::ACCESS_VIOLATION;
            info = local + (info - remote);
        }
        *gp<u32>(m + msg::ReturnValue) = connect_user(info, size);
    } else if (api == 0x1001e) {
        *gp<u32>(m + msg::ReturnValue) = csr_sxs_output(io);
        LOG_TRACE("[csr] ActCtx mapping status=%x", *gp<u32>(m + msg::ReturnValue));
    }
    return st::SUCCESS;
}
} // namespace nt
