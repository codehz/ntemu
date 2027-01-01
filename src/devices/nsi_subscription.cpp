#include "nsi_changes.hpp"
#include "kernel_client.hpp"
#include "vm.hpp"
#include "object.hpp"
#include <unistd.h>

namespace nt {
struct NsiSubscriptions {
    struct Watch {
        NsiTable table;
        int fd = -1;
        ~Watch() { if (fd >= 0) ::close(fd); }
    };
    std::map<u64, Watch> registrations;
    u64 next = 0;
};

NTSTATUS nsi_subscription(File& file, u32 code, u64 input, u32 length) {
    // Nsi[De]RegisterChangeNotificationEx, Win11 x64. Only the opaque
    // cookie crosses back into the caller; no guest pointers are retained.
    struct Request {
        u64 reserved, module;
        u32 table, padding;
        u64 cookie, flags, context, scope, client, result;
    } request{};
    static_assert(sizeof(Request) == 72 && offsetof(Request, context) == 40);
    const bool add = code == 0x12001f;
    if (length != (add ? sizeof(Request) : offsetof(Request, context))) return st::INVALID_PARAMETER;
    auto& vm = AddressSpace::get();
    if (!vm.readable(input, length)) return st::ACCESS_VIOLATION;
    std::memcpy(&request, reinterpret_cast<void*>(input), length);
    NsiTable table{{}, request.table};
    if (!vm.readable(request.module, sizeof(table.module))) return st::ACCESS_VIOLATION;
    std::memcpy(table.module.data(), reinterpret_cast<void*>(request.module), sizeof(table.module));
    std::lock_guard guard(file.mu);
    if (!add) {
        if (!file.nsi_subscriptions) return st::NOT_FOUND;
        auto& watches = file.nsi_subscriptions->registrations;
        auto it = watches.find(request.cookie);
        if (it == watches.end() || it->second.table != table) return st::NOT_FOUND;
        watches.erase(it);
        return st::SUCCESS;
    }
    if (request.cookie) return st::INVALID_PARAMETER;
    if (!vm.writable(request.result, sizeof(u64))) return st::ACCESS_VIOLATION;
    int fd;
    auto status = client().nsi_watch(table, fd);
    if (!ok(status)) return status;
    if (!file.nsi_subscriptions) file.nsi_subscriptions = std::make_shared<NsiSubscriptions>();
    auto& state = *file.nsi_subscriptions;
    do { ++state.next; } while (!state.next || state.registrations.contains(state.next));
    auto& watch = state.registrations[state.next];
    watch.table = table;
    watch.fd = fd;
    std::memcpy(reinterpret_cast<void*>(request.result), &state.next, sizeof(state.next));
    return st::SUCCESS;
}

}  // namespace nt
