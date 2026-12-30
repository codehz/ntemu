#include "worker_factory.hpp"

#include <cerrno>
#include <algorithm>
#include <utility>
#include <poll.h>
#include <sys/eventfd.h>
#include <unistd.h>
#include "kernel_client.hpp"
#include "log.hpp"
#include "syscall.hpp"

namespace nt {
// A process has one management connection, never a guest worker for each
// outstanding subscription. Port generations are broadcast (poll, don't read).
// Only the local wake event is consumed by this manager.
struct WorkerManager {
    int wake = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    std::mutex mu;
    std::vector<std::weak_ptr<WorkerFactory>> factories;
    bool running = false;
    ~WorkerManager() { if (wake >= 0) ::close(wake); }
    void run();
};

void WorkerFactory::changed() {
    if (dirty) return;
    dirty = true;
    while (eventfd_write(manager->wake, 1) < 0 && errno == EINTR) {}
}

NTSTATUS WorkerFactory::monitor() {
    auto proc = process_ref();
    {
        std::lock_guard lk(proc->threads_mu);
        if (!proc->worker_manager) proc->worker_manager = std::make_shared<WorkerManager>();
        manager = proc->worker_manager;
    }
    if (manager->wake < 0) return st::INSUFFICIENT_RESOURCES;
    std::lock_guard lk(manager->mu);
    if (!manager->running) {
        try {
            std::thread([proc, m = manager] {
                set_process_ref(proc);
                m->run();
            }).detach();
        } catch (const std::system_error&) {
            return st::INSUFFICIENT_RESOURCES;
        }
        manager->running = true;
    }
    manager->factories.push_back(weak_from_this());
    changed();
    return st::SUCCESS;
}

WorkerFactory::~WorkerFactory() {
    if (watch >= 0) ::close(watch);
}

void WorkerFactory::evaluate() {
    std::unique_lock lk(mu);
    if (!dirty) return;
    dirty = false;
    if (watch >= 0) ::close(std::exchange(watch, -1));
    if (shutdown || waiting || pending || launching || entering || counted >= maximum ||
        (!bindings && !release_pending)) return;
    proto::CompletionSnapshot state{};
    int fd = -1;
    bool bindings_at_start = bindings != 0;
    lk.unlock();
    u32 outstanding = 0;
    if (!bindings_at_start) {
        NTSTATUS status = client().factory_packet(port->server_obj, cookie, proto::FactoryPacket::Query, outstanding);
        if (!ok(status) || !outstanding) {
            lk.lock();
            if (!dirty) release_pending = false;
            return;
        }
    }
    NTSTATUS s = client().observe_completion(port->server_obj, state, fd);
    lk.lock();
    if (!ok(s)) {
        last_status = s;
        return;
    }
    if (dirty || shutdown) {
        ::close(fd);
        return;
    }
    LOG_TRACE("[factory] port=%lu generation=%lu depth=%u active=%u limit=%u counted=%u bindings=%u",
              port->server_obj, state.generation, state.depth, state.active, state.concurrency, counted, bindings);
    if (!state.depth || state.active >= state.concurrency) {
        watch = fd;
        return;
    }
    ::close(fd);
    grow(lk, counted + 1);
}

void WorkerManager::run() {
    NTSTATUS attached = client().attach_factory(process().pid, process().auth);
    std::vector<std::shared_ptr<WorkerFactory>> batch;
    std::vector<pollfd> fds;
    for (;;) {
        batch.clear();
        {
            std::lock_guard lk(mu);
            std::erase_if(factories, [&](auto& ref) {
                auto f = ref.lock();
                if (!f) return true;
                std::lock_guard state(f->mu);
                if (f->shutdown) return true;
                batch.push_back(std::move(f));
                return false;
            });
            if (batch.empty() || !ok(attached)) {
                running = false;
                break;
            }
        }
        fds.clear();
        fds.push_back({wake, POLLIN, 0});
        for (auto& f : batch) {
            f->evaluate();
            fds.push_back({f->watch, POLLIN, 0});
        }
        int n;
        do {
            n = ::poll(fds.data(), fds.size(), -1);
        } while (n < 0 && errno == EINTR);
        if (fds[0].revents) {
            eventfd_t value;
            while (eventfd_read(wake, &value) < 0 && errno == EINTR) {}
        }
        for (size_t i = 0; i < batch.size(); ++i) {
            if (!fds[i + 1].revents) continue;
            std::lock_guard lk(batch[i]->mu);
            batch[i]->dirty = true;
        }
    }
    client().disconnect();
}
}  // namespace nt
