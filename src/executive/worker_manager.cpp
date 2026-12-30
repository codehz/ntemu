#include "worker_factory.hpp"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <utility>
#include <poll.h>
#include <sys/eventfd.h>
#include <unistd.h>
#include "boot.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "syscall.hpp"

namespace nt {
// A process has one management connection, never a guest worker for each
// outstanding subscription. Port generations are broadcast (poll, don't read).
// Only the local wake event is consumed by this manager.
struct WorkerManager {
    using Clock = WorkerFactory::Clock;
    int wake = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    std::mutex mu;
    std::vector<std::weak_ptr<WorkerFactory>> factories;
    bool running = false;
    std::condition_variable started;
    NTSTATUS status = st::PENDING;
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
    std::unique_lock lk(manager->mu);
    if (!manager->running) {
        manager->status = st::PENDING;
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
    manager->started.wait(lk, [&] { return manager->status != st::PENDING; });
    return manager->status;
}

WorkerFactory::~WorkerFactory() {
    if (watch >= 0) ::close(watch);
}

bool WorkerFactory::shared_wait() const {
    u64 waits[4]{};
    unsigned n = 0;
    for (const auto& weak : recent) {
        auto thread = weak.lock();
        if (!thread) continue;
        u64 target = thread->worker_wait.load(std::memory_order_relaxed);
        if (!target || target == port->server_obj) continue;
        if (std::count(waits, waits + n, target) >= 2) return true;
        waits[n++] = target;
    }
    return false;
}

void WorkerFactory::evaluate() {
    std::unique_lock lk(mu);
    if (retry_at != Clock::time_point::max()) {
        if (Clock::now() < retry_at) {
            dirty = false;
            return;
        }
        retry_at = Clock::time_point::max();
    } else if (!dirty) return;
    dirty = false;
    if (watch >= 0) ::close(std::exchange(watch, -1));
    if (shutdown || pending || launching) return;
    if (counted < minimum) {
        grow(lk, minimum);
        return;
    }
    if (waiting || entering || counted >= maximum || (!bindings && !release_pending)) {
        delay_stage = 0;
        return;
    }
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
        if (s == st::INSUFFICIENT_RESOURCES) retry_at = Clock::now() + std::chrono::seconds(10);
        return;
    }
    if (dirty || shutdown) {
        ::close(fd);
        return;
    }
    LOG_TRACE("[factory] port=%lu generation=%lu depth=%u active=%u limit=%u counted=%u bindings=%u",
              port->server_obj, state.generation, state.depth, state.active, state.concurrency, counted, bindings);
    if (!state.depth || state.active >= state.concurrency) {
        delay_stage = 0;
        watch = fd;
        return;
    }
    ::close(fd);
    // Recheck rather than reserve a thread: another consumer can drain the
    // queue during the grace period. Persistent work must still make progress.
    if (delay_stage < 2 && ((soft_maximum && counted > soft_maximum) ||
                            state.active >= static_cast<u32>(g_config.cpus) || shared_wait())) {
        retry_at = Clock::now() + std::chrono::milliseconds(delay_stage++ ? 120 : 30);
        return;
    }
    delay_stage = 0;
    grow(lk, counted + 1);
}

void WorkerManager::run() {
    NTSTATUS attached = client().attach_factory(process().pid, process().auth);
    {
        std::lock_guard lk(mu);
        status = attached;
        started.notify_all();
    }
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
        auto deadline = Clock::time_point::max();
        for (auto& f : batch) {
            f->evaluate();
            std::lock_guard lk(f->mu);
            deadline = std::min(deadline, f->retry_at);
            fds.push_back({f->watch, POLLIN, 0});
        }
        int n;
        do {
            int timeout = -1;
            if (deadline != Clock::time_point::max()) {
                auto ms = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
                timeout = std::clamp<i64>(ms.count(), 0, INT_MAX);
            }
            n = ::poll(fds.data(), fds.size(), timeout);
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
