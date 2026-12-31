#include "csr.hpp"
#include "object.hpp"
#include <cstring>
#include "log.hpp"
#include "ipc/ipc_attributes.hpp"
#include "kernel_client.hpp"
#include "user/user_view.hpp"
#include "vm.hpp"

namespace nt {
using namespace csr_layout;

NTSTATUS csr_prepare(Ipc& io) {
    if (io.view || io.handle) return st::INVALID_PARAMETER;
    u32 api;
    std::memcpy(&api, io.data.data() + msg::ApiNumber, sizeof(api));
    if (api == 0x1001e) return csr_sxs_input(io);
    if (api != 0x1001d || io.data.size() != msg::Data + 0x218) return st::SUCCESS;
    // The two local handles carry flags in the low bits. Validate them
    // against CLIENT_ID here; the host verifies the actual parent and session.
    u64 fields[4];
    std::memcpy(fields, io.data.data() + msg::Data, sizeof(fields));
    NTSTATUS s;
    auto child = ref_as<Process>(fields[0] & ~3ull, ObjType::Process, s);
    if (!child) return s;
    auto thread = ref_as<Thread>(fields[1] & ~3ull, ObjType::Thread, s);
    if (!thread) return s;
    if (child->pid != fields[2] || thread->pid != fields[2] || thread->tid != fields[3]) return st::INVALID_PARAMETER;
    return st::SUCCESS;
}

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
