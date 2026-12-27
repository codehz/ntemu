#pragma once

#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/epoll.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <unistd.h>
#include <sys/eventfd.h>
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/pidfd.h>
#include <sys/syscall.h>
#include <sys/random.h>
#include <malloc.h>

#include <algorithm>
#include <chrono>
#include <cerrno>
#include <climits>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "boot.hpp"
#include "kernel.hpp"
#include "ntsync.hpp"
#include "log.hpp"
#include "protocol.hpp"

namespace nt::server {

using Clock = std::chrono::steady_clock;
using proto::BufIn;
using proto::BufOut;
using proto::Op;

struct Conn;

// A registration stays busy until its packet is removed, not merely until
// the target signals. Manual posts have no registration.
struct Registration {
    std::atomic<bool> busy{false};
};

struct ServerCompletion : Object {
    ServerCompletion() : Object(ObjType::IoCompletion) {}
    bool survived_exit = false;  // retention diagnostics only
    struct Entry {
        CompletionPacket packet;
        std::shared_ptr<Registration> registration;
    };
    std::mutex mu;
    std::deque<Entry> packets;

    void post(const CompletionPacket& packet, const std::shared_ptr<Registration>& reg = {}) {
        std::lock_guard lk(mu);
        packets.push_back({packet, reg});
        if (packets.size() == 1) ntsync::event_set(sync_fd);
    }

    ~ServerCompletion() override {
        for (auto& e : packets) if (e.registration) e.registration->busy = false;
    }
};

// Association and cancellation are serialized by the server. Only the blocking
// ntsync wait runs off-loop. Join before reusing the cancel event or registration.
struct ServerWaitPacket : Object {
    ServerWaitPacket() : Object(ObjType::WaitCompletionPacket) {}
    std::shared_ptr<Registration> reg = std::make_shared<Registration>();
    std::weak_ptr<ServerCompletion> port;
    std::thread waiter;
    int stop_fd = -1;

    void stop() {
        if (!waiter.joinable()) return;
        ntsync::event_set(stop_fd);
        waiter.join();
        ntsync::event_reset(stop_fd);
    }
    ~ServerWaitPacket() override {
        stop();
        if (stop_fd >= 0) ::close(stop_fd);
    }

    NTSTATUS cancel(bool remove) {
        if (!reg->busy) return st::CANCELLED;
        stop();
        if (!reg->busy) return st::SUCCESS;  // cancellation won the wait
        auto dest = port.lock();
        if (!dest) return st::CANCELLED;
        if (!remove) return st::PENDING;
        std::lock_guard lk(dest->mu);
        std::erase_if(dest->packets, [&](const auto& e) { return e.registration == reg; });
        if (dest->packets.empty()) ntsync::event_reset(dest->sync_fd);
        reg->busy = false;
        return st::SUCCESS;
    }

    NTSTATUS associate(int dev, const std::shared_ptr<ServerCompletion>& dest, std::shared_ptr<Object> target,
                       CompletionPacket packet, bool& signaled) {
        if (reg->busy) return st::INVALID_PARAMETER;
        stop();
        if (target->type == ObjType::Mutant || !is_waitable_type(target->type) || target->sync_fd < 0)
            return st::OBJECT_TYPE_MISMATCH;
        u32 index = 0;
        int r;
        do {
            r = ntsync::wait_any(dev, &target->sync_fd, 1, 1, 0, &index);
        } while (r == -EINTR);
        if (r && r != -ETIMEDOUT) return st::UNSUCCESSFUL;
        port = dest;
        reg->busy = true;
        signaled = !r;
        if (signaled) {
            dest->post(packet, reg);
            return st::SUCCESS;
        }
        if (stop_fd < 0) stop_fd = ntsync::create_event(dev, true, false);
        if (stop_fd < 0) {
            reg->busy = false;
            return st::INSUFFICIENT_RESOURCES;
        }
        try {
            waiter = std::thread([this, dev, target = std::move(target), packet] {
                int fds[] = {stop_fd, target->sync_fd};
                u32 index = 0;
                int r;
                do {
                    r = ntsync::wait_any(dev, fds, 2, 1, UINT64_MAX, &index);
                } while (r == -EINTR);
                auto dest = port.lock();
                if (!r && index == 1 && dest) dest->post(packet, reg);
                else reg->busy = false;
            });
        } catch (const std::system_error&) {
            reg->busy = false;
            return st::INSUFFICIENT_RESOURCES;
        }
        return st::SUCCESS;
    }
};


using FileId = std::pair<u64, u64>;

struct FileGroup {
    struct Lock {
        u64 id, pid, start, end;
        u32 key;
        bool exclusive;
    };
    std::vector<Lock> locks;

    NTSTATUS range(u64 id, u64 pid, RangeOp op, u64 start, u64 length, u32 key) {
        if (op > RangeOp::Write || length > UINT64_MAX - start) return st::INVALID_PARAMETER;
        u64 end = start + length;
        for (auto it = locks.begin(); it != locks.end(); ++it) {
            bool owner = it->id == id && it->pid == pid && it->key == key;
            if (op == RangeOp::Unlock) {
                if (owner && it->start == start && it->end == end) {
                    locks.erase(it);
                    return st::SUCCESS;
                }
                continue;
            }
            if (start >= it->end || it->start >= end) continue;
            if (op == RangeOp::Read || op == RangeOp::Write) {
                if (it->exclusive ? !owner : op == RangeOp::Write) return st::FILE_LOCK_CONFLICT;
            } else if (op == RangeOp::Exclusive || (it->exclusive && !owner)) {
                return st::LOCK_NOT_GRANTED;
            }
        }
        if (op == RangeOp::Unlock) return st::RANGE_NOT_LOCKED;
        if (op == RangeOp::Exclusive || op == RangeOp::Shared)
            locks.push_back({id, pid, start, end, key, op == RangeOp::Exclusive});
        return st::SUCCESS;
    }

    std::set<u64> ids;
    bool delete_pending = false;
    std::string host_path;
};

struct ServerFile : Object {
    ServerFile() : Object(ObjType::File) {}
    ~ServerFile() override {
        if (fd >= 0) ::close(fd);
    }
    FileId key{};
    int fd = -1;
    std::string host_path;
    std::u16string nt_path;
    u32 access = 0, share = 0, options = 0;
    bool directory = false;
};

struct InheritedHandle {
    u64 handle = 0, objid = 0;
    u32 access = 0, attributes = 0;
    u8 kind = 0;      // 0: server object, 1: console, 2: NUL
    u8 con_kind = 0;
    std::string console_sock;
};
struct TransferHandle {
    u64 objid = 0;
    u32 access = 0, attributes = 0;
    bool materialized = false;
};
struct RemoteRegion {
    u64 size = 0;
    u32 prot = 0;
};

struct ThreadGate {
    int fd = -1;
    ThreadControl* page = nullptr;
};

struct ProcState {
    ~ProcState() {
        if (ready_fd >= 0) ::close(ready_fd);
        if (proc_pidfd >= 0) ::close(proc_pidfd);
        for (auto& [tid, fd] : thread_pidfds)
            if (fd >= 0) ::close(fd);
        for (auto& [tid, gate] : thread_gates) {
            if (gate.fd >= 0) ::close(gate.fd);
            if (gate.page) ::munmap(gate.page, 0x1000);
        }
    }
    std::shared_ptr<Process> proc;
    u64 proc_obj = 0;
    u64 parent_pid = 0;
    u64 create_time = 0;
    u64 host_pid = 0;
    u64 auth = 0;
    u64 initial_tid = 0;
    std::u16string boot_cwd;
    std::string boot_console;
    u64 boot_std[3] = {};
    bool ready = false;
    int ready_fd = -1;
    int proc_pidfd = -1;
    u64 boot_pp = 0;
    std::vector<InheritedHandle> inherited;
    std::map<u64, TransferHandle> transfers;
    u64 next_remote_handle = kRemoteHandleBase;
    u64 arena_base = 0, arena_size = 0;
    std::map<u64, RemoteRegion> remote_allocs;
    std::map<u64, std::shared_ptr<Thread>> threads;  // tid -> thread
    std::map<u64, u64> thread_objs;                   // tid -> object id
    std::map<u64, int> thread_pidfds;                 // tid -> thread pidfd
    std::map<u64, ThreadGate> thread_gates;           // tid -> suspend gate
    std::set<Conn*> conns;
    bool exited = false;
};

struct Conn {
    int fd = -1;
    u64 pid = 0, tid = 0, host_pid = 0;
    u64 host_tid = 0;
    std::shared_ptr<Thread> thread;
    bool dead = false;
};

struct ServerSection : Object {
    ServerSection() : Object(ObjType::Section) {}
    ~ServerSection() override {
        if (fd >= 0) ::close(fd);
    }
    bool image = false;
    u32 attrs = 0, prot = 0;
    u64 size = 0;
    int fd = -1;
    std::u16string host_path;
    std::u16string nt_path;
};

struct PipePair {
    std::u16string name;
    int fd[2] = {-1, -1};
    bool connected = false;
    bool message = false;
    int listener = -1;
    ~PipePair() {
        if (listener >= 0) ::close(listener);
        for (int& f : fd)
            if (f >= 0) ::close(f);
    }
};

struct PipeFamily {
    std::vector<std::shared_ptr<PipePair>> instances;
    u32 limit;
    i64 timeout;
    int available = -1;

    // One notification per generation. Waiters poll duplicates without
    // consuming the counter, so a single create wakes every current waiter.
    void notify() {
        if (available < 0) return;
        while (::eventfd_write(available, 1) < 0 && errno == EINTR) {}
        ::close(available);
        available = -1;
    }
    ~PipeFamily() { notify(); }
};

struct ServerPipe : Object {
    ServerPipe(std::shared_ptr<PipePair> p, int s) : Object(ObjType::Pipe), pair(std::move(p)), side(s) {}
    std::shared_ptr<PipePair> pair;
    int side = 0;
    u32 options = 0;
    bool read_message = false;
};

struct ServerTimer : Object {
    ServerTimer() : Object(ObjType::Timer) {}
    Clock::time_point due{};
    Clock::duration period{};
};

struct Session {
    std::map<u64, std::shared_ptr<Object>> objects;
    std::map<u64, ServerTimer*> timers; // active only; objects owns timers
    struct TimerApc {
        Thread* thread;
        u64 routine, context, fired;
    };
    std::map<u64, TimerApc> timer_apcs;

    Clock::time_point expire_timers(Clock::time_point now) {
        auto next = Clock::time_point::max();
        for (auto it = timers.begin(); it != timers.end();) {
            auto& t = *it->second;
            if (t.due <= now) {
                ntsync::event_set(t.sync_fd);
                auto a = timer_apcs.find(it->first);
                if (a != timer_apcs.end() && !a->second.fired) {
                    a->second.fired = system_time_100ns();
                    ntsync::event_set(a->second.thread->alert_fd);
                }
                if (!t.period.count()) {
                    it = timers.erase(it);
                    continue;
                }
                // Coalesce missed ticks without drifting from the original phase.
                t.due = now + (t.period - (now - t.due) % t.period);
            }
            next = std::min(next, t.due);
            ++it;
        }
        return next;
    }
    std::map<Object*, u64> obj_ids;
    std::map<u64, u32> total_refs;
    std::map<u64, std::map<u64, u32>> user_refs;  // pid -> objid -> count
    std::map<u64, std::unique_ptr<ProcState>> procs;
    std::map<int, std::unique_ptr<Conn>> conns;
    std::map<FileId, FileGroup> file_groups;
    std::map<std::u16string, PipeFamily> pipes;
    u64 next_obj = 1;

    u64 add_object(const std::shared_ptr<Object>& obj) {
        u64 id = next_obj++;
        obj->server_obj = id;
        objects[id] = obj;
        obj_ids[obj.get()] = id;
        return id;
    }

    u64 id_of(Object* obj) const {
        auto it = obj_ids.find(obj);
        return it == obj_ids.end() ? 0 : it->second;
    }

    std::shared_ptr<Object> find_object(u64 id) const {
        auto it = objects.find(id);
        return it == objects.end() ? nullptr : it->second;
    }

    bool holds_ref(u64 pid, u64 objid) const {
        auto pit = user_refs.find(pid);
        if (pit == user_refs.end()) return false;
        auto oit = pit->second.find(objid);
        return oit != pit->second.end() && oit->second > 0;
    }

    void acquire(u64 pid, u64 objid) {
        ++user_refs[pid][objid];
        ++total_refs[objid];
    }

    void acquire_if(u64 pid, u64 objid, bool on) {
        if (on) acquire(pid, objid);
    }

    void drop_if_unused(u64 objid) {
        auto tit = total_refs.find(objid);
        if (tit != total_refs.end()) {
            if (tit->second > 0) return;
            total_refs.erase(tit);
        }
        auto it = objects.find(objid);
        if (it == objects.end()) return;
        if (it->second->permanent) return;
        // A live process and each attached thread own one implicit reference.
        // After exit, retain their IDs only for as long as real handles exist.
        if (it->second->type == ObjType::Process) {
            procs.erase(std::static_pointer_cast<Process>(it->second)->pid);
        } else if (it->second->type == ObjType::Thread) {
            auto t = std::static_pointer_cast<Thread>(it->second);
            if (auto p = procs.find(t->pid); p != procs.end()) {
                p->second->threads.erase(t->tid);
                p->second->thread_objs.erase(t->tid);
            }
        }
        if (it->second->type == ObjType::Timer) {
            timers.erase(objid);
            timer_apcs.erase(objid);
        }
        if (it->second->type == ObjType::File) {
            auto f = std::static_pointer_cast<ServerFile>(it->second);
            auto git = file_groups.find(f->key);
            if (git != file_groups.end()) {
                git->second.ids.erase(objid);
                if (git->second.ids.empty()) {
                    if (git->second.delete_pending) ::unlink(git->second.host_path.c_str());
                    file_groups.erase(git);
                }
            }
        } else if (it->second->type == ObjType::Pipe) {
            auto p = std::static_pointer_cast<ServerPipe>(it->second);
            if (p->pair) {
                if (p->side >= 0 && p->side < 2 && p->pair->fd[p->side] >= 0) {
                    ::close(p->pair->fd[p->side]);
                    p->pair->fd[p->side] = -1;
                }
                // The unclaimed client fd belongs to the listening instance.
                if (p->side == 0) {
                    auto pit = pipes.find(upcase(p->pair->name));
                    if (pit != pipes.end()) {
                        std::erase(pit->second.instances, p->pair);
                        if (pit->second.instances.empty()) pipes.erase(pit);
                    }
                }
            }
        }
        // Wake outstanding removals on the final close, even for an empty port.
        if (it->second->type == ObjType::IoCompletion) ntsync::event_set(it->second->sync_fd, nullptr);
        // A weak_ptr still retains its control block (and make_shared
        // allocation). Unique per-process names may never be looked up again.
        if (!it->second->name.empty()) kernel().ns().remove(it->second->name, it->second.get());
        obj_ids.erase(it->second.get());
        objects.erase(it);
    }

    void release_locks(u64 pid, u64 id) {
        auto obj = find_object(id);
        if (!obj || obj->type != ObjType::File) return;
        auto group = file_groups.find(std::static_pointer_cast<ServerFile>(obj)->key);
        if (group != file_groups.end())
            std::erase_if(group->second.locks, [=](const auto& l) { return l.pid == pid && l.id == id; });
    }

    void release(u64 pid, u64 objid) {
        auto pit = user_refs.find(pid);
        if (pit != user_refs.end()) {
            auto oit = pit->second.find(objid);
            if (oit != pit->second.end()) {
                if (--oit->second == 0) {
                    release_locks(pid, objid);
                    pit->second.erase(oit);
                }
            }
        }
        auto tit = total_refs.find(objid);
        if (tit == total_refs.end()) return;
        if (tit->second > 0) --tit->second;
        if (tit->second == 0) drop_if_unused(objid);
    }

    struct ExitIo {
        size_t ports = 0, packets = 0;
        size_t shared = 0, preserved = 0;
    };

    void release_all(u64 pid, ExitIo* io) {
        auto pit = user_refs.find(pid);
        if (pit == user_refs.end()) return;
        std::vector<std::pair<u64, u32>> held(pit->second.begin(), pit->second.end());
        user_refs.erase(pit);
        for (auto& [id, count] : held) {
            release_locks(pid, id);
            auto tit = total_refs.find(id);
            if (tit == total_refs.end()) continue;
            if (tit->second > count) tit->second -= count;
            else tit->second = 0;
            if (io) {
                auto it = objects.find(id);
                if (it != objects.end() && it->second->type == ObjType::IoCompletion) {
                    auto& port = static_cast<ServerCompletion&>(*it->second);
                    std::lock_guard lk(port.mu);
                    if (tit->second) {
                        port.survived_exit = true;
                        ++io->shared;
                        io->preserved += port.packets.size();
                    } else {
                        ++io->ports;
                        io->packets += port.packets.size();
                    }
                }
            }
            if (!tit->second) drop_if_unused(id);
        }
    }
};

}  // namespace nt::server
