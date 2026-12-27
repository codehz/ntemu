#include "host.hpp"
#include "local_rpc.hpp"
#include "ipc.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include <poll.h>
#include <signal.h>
#include <unistd.h>

namespace nt {
namespace {
volatile sig_atomic_t stopping;
void stop(int) { stopping = 1; }

bool serve(u64 listener, pollfd& wait) {
    Ipc io;
    io.action = IpcAction::Receive;
    io.port = listener;
    io.capacity = 56 * 1024;
    int fd;
    auto s = client().ipc(io, fd);
    if (s == st::PENDING) {
        wait = {fd, POLLIN, 0};
        return true;
    }
    if (!ok(s)) return false;
    // No interface dispatch yet. Never reflect transferred attributes.
    using local_rpc::Message;
    if (io.data.size() < sizeof(Message)) return false;
    Message header;
    std::memcpy(&header, io.data.data(), sizeof(header));
    bool connect = header.type == 10;
    io.action = connect ? IpcAction::Accept : IpcAction::Reply;
    io.flags = connect ? 3 : 0;
    io.handle = io.view = 0;
    NTSTATUS unsupported = st::NOT_SUPPORTED;
    header.length = sizeof(unsupported);
    header.total = sizeof(header) + header.length;
    io.data.resize(header.total);
    std::memcpy(io.data.data(), &header, sizeof(header));
    std::memcpy(io.data.data() + sizeof(header), &unsupported, sizeof(unsupported));
    s = client().ipc(io, fd);
    if (connect && ok(s)) LOG_TRACE("[services] accepted port=%llu", (unsigned long long)io.port);
    return true;
}
} // namespace

int run_host(u64 pid, u64 auth) {
    signal(SIGTERM, stop);
    auto ap = client().attach_process(pid, auth, "services");
    if (!ok(ap.status)) return 70;
    if (!ok(client().set_process_ready(ap.proc_obj, 0, 0, 0, 0, 0))) return 70;
    constexpr size_t count = std::size(service_ports);
    u64 ports[count];
    pollfd waits[count];
    for (size_t i = 0; i < count; ++i) {
        Ipc io;
        io.action = IpcAction::Create;
        io.flags = OBJ_CASE_INSENSITIVE;
        io.name = service_ports[i];
        io.size = 56 * 1024;
        int fd;
        if (!ok(client().ipc(io, fd))) return 70;
        ports[i] = io.port;
        waits[i].fd = -1;
    }
    if (!ok(client().publish_host())) return 70;
    while (!stopping) {
        bool busy = false;
        for (size_t i = 0; i < count; ++i) {
            auto& w = waits[i];
            if (w.fd >= 0 && !w.revents) continue;
            if (w.fd >= 0) ::close(w.fd);
            w.fd = -1;
            if (!serve(ports[i], w)) return 70;
            busy |= w.fd < 0;
        }
        if (::poll(waits, count, busy ? 0 : 100) < 0 && errno != EINTR) return 70;
    }
    return 0;
}
} // namespace nt
