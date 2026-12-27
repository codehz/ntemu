#include "server.hpp"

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

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif

#include "boot.hpp"
#include "kernel.hpp"
#include "ntsync.hpp"
#include "log.hpp"
#include "protocol.hpp"

namespace nt {
namespace {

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

static u64 make_token() {
    u64 v = 0;
    if (::getrandom(&v, sizeof(v), 0) != static_cast<ssize_t>(sizeof(v))) v = 0;
    if (!v) v = system_time_100ns() ^ (static_cast<u64>(::getpid()) << 32) ^ 0x9E3779B97F4A7C15ull;
    return v ? v : 1;
}


static bool requests_read(u32 access) {
    return (access & (0x1u | 0x20u | 0x80000000u | 0x20000000u | 0x10000000u)) != 0;
}
static bool requests_write(u32 access) {
    return (access & (0x2u | 0x4u | 0x40000000u | 0x10000000u)) != 0;
}
static bool requests_delete(u32 access) { return (access & (0x10000u | 0x10000000u)) != 0; }

static bool share_conflict(u32 old_access, u32 old_share, u32 new_access, u32 new_share) {
    constexpr u32 kRead = 1, kWrite = 2, kDelete = 4;
    // Attribute-only opens do not participate in share access accounting.
    if (!requests_read(old_access) && !requests_write(old_access) && !requests_delete(old_access)) return false;
    if (!requests_read(new_access) && !requests_write(new_access) && !requests_delete(new_access)) return false;
    if (requests_read(new_access) && !(old_share & kRead)) return true;
    if (requests_write(new_access) && !(old_share & kWrite)) return true;
    if (requests_delete(new_access) && !(old_share & kDelete)) return true;
    if (requests_read(old_access) && !(new_share & kRead)) return true;
    if (requests_write(old_access) && !(new_share & kWrite)) return true;
    if (requests_delete(old_access) && !(new_share & kDelete)) return true;
    return false;
}

static NTSTATUS fs_errno_status(int e) {
    switch (e) {
        case ENOENT: return st::OBJECT_NAME_NOT_FOUND;
        case ENOTDIR: return st::OBJECT_PATH_NOT_FOUND;
        case EEXIST: return st::OBJECT_NAME_COLLISION;
        case EACCES:
        case EPERM: return st::ACCESS_DENIED;
        case EISDIR: return st::FILE_IS_A_DIRECTORY;
        case ENOTEMPTY: return st::DIRECTORY_NOT_EMPTY;
        case ENOSPC: return 0xC000007F;
        case EPIPE: return st::PIPE_BROKEN;
    }
    return st::UNSUCCESSFUL;
}

struct Server {
    Session ss;
    Kernel& k = kernel();
    int epoll_fd = -1;
    int timer_fd = -1;
    int ntsync_fd = -1;
    FILE* stats = nullptr;

    // Opt-in, one sample after releasing each process's references. A
    // private soak session owns the file; never truncate an existing path.
    Server() {
        if (const char* path = std::getenv("NTEMU_SERVER_STATS"); path && *path) {
            stats = std::fopen(path, "wex");
            if (stats) std::fprintf(stats, "pid\tobjects\tpermanent\tnames\texpired\tprocs\towners\tfiles\tpipes\t"
                                           "heap_used\theap_free\texit_ports\texit_packets\tshared_ports\t"
                                           "preserved_packets\tsurviving_ports\n");
        }
    }

    void sample_retention(u64 pid, const Session::ExitIo& io) {
        size_t permanent = 0, surviving = 0;
        for (const auto& [id, obj] : ss.objects) {
            permanent += obj->permanent;
            if (obj->type == ObjType::IoCompletion)
                surviving += static_cast<ServerCompletion&>(*obj).survived_exit;
        }
        auto [names, expired] = k.ns().temporary_names();
        auto heap = ::mallinfo2();
        std::fprintf(stats, "%llu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\n",
                     static_cast<unsigned long long>(pid), ss.objects.size(), permanent,
                     names, expired, ss.procs.size(), ss.user_refs.size(), ss.file_groups.size(),
                     ss.pipes.size(), heap.uordblks, heap.fordblks, io.ports, io.packets,
                     io.shared, io.preserved, surviving);
        std::fflush(stats);
    }

    ~Server() {
        if (stats) std::fclose(stats);
        if (epoll_fd >= 0) ::close(epoll_fd);
        if (timer_fd >= 0) ::close(timer_fd);
        if (ntsync_fd >= 0) ::close(ntsync_fd);
    }

    int ntsync_device() {
        if (ntsync_fd < 0) ntsync_fd = ntsync::open_device();
        return ntsync_fd;
    }

    int make_wait_fd() {
        int dev = ntsync_device();
        if (dev < 0) return -ENODEV;
        return ntsync::create_event(dev, true, false);
    }

    static NTSTATUS sync_status(int r) {
        if (r >= 0) return st::SUCCESS;
        switch (-r) {
            case EINVAL: return st::INVALID_PARAMETER;
            case EOVERFLOW: return st::SEMAPHORE_LIMIT_EXCEEDED;
            case EPERM: return st::MUTANT_NOT_OWNED;
            case EOWNERDEAD: return st::ABANDONED;
            case ENOMEM:
            case EMFILE:
            case ENFILE: return st::NO_MEMORY;
            case ENODEV: return st::NOT_SUPPORTED;
            default: return st::UNSUCCESSFUL;
        }
    }

    static void signal_exit(Object& obj) {
        if (obj.sync_fd >= 0) ntsync::event_set(obj.sync_fd, nullptr);
    }

    void watch_fd(int fd) {
        if (epoll_fd < 0 || fd < 0) return;
        epoll_event ev{};
        ev.events = EPOLLIN;
        ev.data.fd = fd;
        ::epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &ev);
    }

    void unwatch_fd(int fd) {
        if (epoll_fd >= 0 && fd >= 0) ::epoll_ctl(epoll_fd, EPOLL_CTL_DEL, fd, nullptr);
    }

    void init_namespace() {
        for (const char16_t* path : {u"\\KnownDlls", u"\\BaseNamedObjects", u"\\KernelObjects", u"\\??", u"\\GLOBAL??",
                                      u"\\Sessions", u"\\Sessions\\1", u"\\Sessions\\1\\BaseNamedObjects",
                                      u"\\Sessions\\1\\AppContainerNamedObjects", u"\\Sessions\\1\\Windows"}) {
            std::shared_ptr<Object> existing;
            auto d = std::make_shared<Object>(ObjType::Directory);
            d->permanent = true;
            ss.add_object(d);
            k.ns().insert(path, d, existing);
        }
        std::shared_ptr<Object> existing;
        auto link = std::make_shared<SymbolicLink>(u"C:\\Windows\\System32");
        link->permanent = true;
        ss.add_object(link);
        k.ns().insert(u"\\KnownDlls\\KnownDllPath", link, existing);
    }

    void reply(Conn& conn, BufOut& o, int fd = -1) {
        if (!proto::send_message(conn.fd, Op(0), o.b, fd)) conn.dead = true;
    }

    void reply_status(Conn& conn, NTSTATUS s) {
        BufOut o;
        o.w32(s);
        reply(conn, o);
    }

    std::shared_ptr<Object> lookup_held(Conn& conn, u64 id, ObjType kind, NTSTATUS& s) {
        if (!ss.holds_ref(conn.pid, id)) {
            s = st::INVALID_HANDLE;
            return nullptr;
        }
        auto o = ss.find_object(id);
        if (!o) {
            s = st::INVALID_HANDLE;
            return nullptr;
        }
        if (o->type != kind) {
            s = st::OBJECT_TYPE_MISMATCH;
            return nullptr;
        }
        s = st::SUCCESS;
        return o;
    }

    static void put_section_reply(BufOut& o, NTSTATUS status, u64 id, const ServerSection& sec) {
        o.w32(status);
        o.w64(id);
        o.w8(sec.image ? 1 : 0);
        o.w32(sec.attrs);
        o.w32(sec.prot);
        o.w64(sec.size);
        o.wstr(sec.nt_path);
        o.wstr(sec.host_path);
    }

    void send_section_reply(Conn& conn, NTSTATUS status, u64 id, const ServerSection& sec, bool with_fd) {
        BufOut o;
        put_section_reply(o, status, id, sec);
        int sendfd = -1;
        if (with_fd && sec.fd >= 0) sendfd = ::dup(sec.fd);
        reply(conn, o, sendfd);
        if (sendfd >= 0) ::close(sendfd);
    }

    std::unique_ptr<ProcState> make_proc_state() { return std::make_unique<ProcState>(); }

    static void put_thread_tail(BufOut& o, const Thread& t, u64 id, bool last) {
        o.w64(id);
        o.w64(t.pid);
        o.w64(t.tid);
        o.w64(t.start);
        o.w64(t.param);
        o.w64(t.teb);
        o.w64(t.stack_base);
        o.w64(t.stack_alloc);
        o.w64(t.create_time);
        o.w32(t.exit_status.load());
        o.w8(t.exited ? 1 : 0);
        o.w8(t.suspended.load() ? 1 : 0);
        o.w8(last ? 1 : 0);
    }

    void abandon_mutants(u64 tid) {
        u32 owner = static_cast<u32>(tid);
        if (!owner) return;
        for (auto& [id, o] : ss.objects) {
            if (o->type != ObjType::Mutant || o->sync_fd < 0) continue;
            ntsync::mutex_kill(o->sync_fd, owner);
        }
    }

    static void signal_ready(ProcState& ps) {
        if (ps.ready_fd < 0) return;
        u64 one = 1;
        ssize_t r = ::write(ps.ready_fd, &one, sizeof(one));
        (void)r;
    }

    void close_fd(int& fd) {
        if (fd >= 0) {
            unwatch_fd(fd);
            ::close(fd);
            fd = -1;
        }
    }

    void ensure_process_pidfd(ProcState& ps) {
        if (ps.proc_pidfd < 0 && ps.host_pid) {
            ps.proc_pidfd = ::pidfd_open(static_cast<pid_t>(ps.host_pid), 0);
            if (ps.proc_pidfd >= 0) watch_fd(ps.proc_pidfd);
        }
    }

    void ensure_thread_pidfd(ProcState& ps, u64 tid, u64 host_tid) {
        if (!host_tid) return;
        auto it = ps.thread_pidfds.find(tid);
        if (it != ps.thread_pidfds.end() && it->second >= 0) return;
        int fd = ::pidfd_open(static_cast<pid_t>(host_tid), PIDFD_THREAD);
        if (fd >= 0) watch_fd(fd);
        ps.thread_pidfds[tid] = fd;
    }

    void close_thread_pidfd(ProcState& ps, u64 tid) {
        auto it = ps.thread_pidfds.find(tid);
        if (it == ps.thread_pidfds.end()) return;
        close_fd(it->second);
        ps.thread_pidfds.erase(it);
    }

    void close_all_pidfds(ProcState& ps) {
        close_fd(ps.proc_pidfd);
        for (auto& [tid, fd] : ps.thread_pidfds) close_fd(fd);
        ps.thread_pidfds.clear();
    }

    static void create_gate(ProcState& ps, u64 tid, bool suspended) {
        int fd = static_cast<int>(::syscall(SYS_memfd_create, "tgate", MFD_CLOEXEC | MFD_NOEXEC_SEAL));
        if (fd < 0) return;
        if (ftruncate(fd, 0x1000) != 0) {
            ::close(fd);
            return;
        }
        void* p = ::mmap(nullptr, 0x1000, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (p == MAP_FAILED) {
            ::close(fd);
            return;
        }
        auto* page = static_cast<ThreadControl*>(p);
        __atomic_store_n(&page->suspended, suspended ? 1u : 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&page->parked, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&page->apply, 0u, __ATOMIC_RELEASE);
        ps.thread_gates[tid] = ThreadGate{fd, page};
    }

    static void set_gate_state(ProcState& ps, u64 tid, bool suspended) {
        auto it = ps.thread_gates.find(tid);
        if (it == ps.thread_gates.end() || !it->second.page) return;
        __atomic_store_n(&it->second.page->suspended, suspended ? 1u : 0u, __ATOMIC_RELEASE);
        if (!suspended)
            ::syscall(SYS_futex, &it->second.page->suspended, FUTEX_WAKE, 1u, nullptr, nullptr, 0);
    }


    bool mark_thread_exited_locked(ProcState& ps, const std::shared_ptr<Thread>& th, u32 status) {
        if (!th->exited) {
            if (th->terminating) status = th->termination_status;
            th->exited = true;
            th->exit_status = status;
            // Abandon the thread's mutexes before waking waiters on the thread object;
            // a waiter that sees the thread exit may immediately wait on the mutex.
            abandon_mutants(th->tid);
            signal_exit(*th);
        }
        bool last = true;
        for (auto& [tid, t] : ps.threads) {
            if (!t->exited) {
                last = false;
                break;
            }
        }
        if (last && !ps.exited) {
            ps.exited = true;
            ps.proc->exit_status = status;
            signal_ready(ps);
        }
        return last;
    }

    bool last_thread_of(ProcState& ps, const Thread& th) {
        if (th.exited) return false;
        int live = 0;
        for (auto& [tid, t] : ps.threads) {
            if (!t->exited && ++live > 1) return false;
        }
        return live == 1;
    }

    void handle(Conn& conn, Op op, BufIn& in, int in_fd) {
        NTSTATUS s;
        auto close_in_fd = [&] {
            if (in_fd >= 0) {
                ::close(in_fd);
                in_fd = -1;
            }
        };
        switch (op) {
            case Op::NewProcess: {
                u64 host_pid = in.r64();
                u64 host_tid = in.r64();
                std::u16string image = in.rstr();
                std::u16string cmdline = in.rstr();
                if (!in.ok || conn.pid != 0) {
                    close_in_fd();
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                auto p = std::make_shared<Process>();
                p->pid = k.alloc_process_id();
                p->parent_pid = 0;
                p->host_pid = host_pid;
                p->image_path = image;
                p->command_line = cmdline;
                p->create_time = system_time_100ns();
                auto t = std::make_shared<Thread>();
                t->pid = p->pid;
                t->tid = k.alloc_thread_id();
                t->create_time = p->create_time;
                int pfd = make_wait_fd();
                int tfd = make_wait_fd();
                if (pfd < 0 || tfd < 0) {
                    if (pfd >= 0) ::close(pfd);
                    if (tfd >= 0) ::close(tfd);
                    reply_status(conn, pfd == -ENODEV || tfd == -ENODEV ? st::NOT_SUPPORTED : st::NO_MEMORY);
                    break;
                }
                p->sync_fd = pfd;
                t->sync_fd = tfd;
                u64 pid = p->pid, tid = t->tid;
                u64 proc_obj = ss.add_object(p);
                u64 thread_obj = ss.add_object(t);
                auto ps = make_proc_state();
                ps->proc = p;
                ps->proc_obj = proc_obj;
                ps->parent_pid = 0;
                ps->create_time = p->create_time;
                ps->host_pid = host_pid;
                u64 auth = make_token();
                ps->auth = auth;
                ps->initial_tid = tid;
                ps->threads[tid] = t;
                ps->thread_objs[tid] = thread_obj;
                ps->conns.insert(&conn);
                ss.procs[pid] = std::move(ps);
                conn.pid = pid;
                conn.tid = tid;
                conn.host_pid = host_pid;
                conn.host_tid = host_tid;
                conn.thread = t;
                ensure_process_pidfd(*ss.procs[pid]);
                ensure_thread_pidfd(*ss.procs[pid], tid, host_tid);
                create_gate(*ss.procs[pid], tid, false);
                ss.acquire(pid, proc_obj);
                ss.acquire(pid, thread_obj);
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(pid);
                o.w64(tid);
                o.w64(proc_obj);
                o.w64(thread_obj);
                o.w64(auth);
                reply(conn, o);
                break;
            }
            case Op::SetProcessImage: {
                u64 pid = in.r64();
                std::u16string image = in.rstr();
                std::u16string cmdline = in.rstr();
                close_in_fd();
                auto it = ss.procs.find(pid);
                if (!in.ok || it == ss.procs.end() || conn.pid == 0) {
                    reply_status(conn, st::NOT_FOUND);
                    break;
                }
                it->second->proc->image_path = image;
                it->second->proc->command_line = cmdline;
                reply_status(conn, st::SUCCESS);
                break;
            }
            case Op::OpenProcess: {
                u64 pid = in.r64();
                close_in_fd();
                auto it = ss.procs.find(pid);
                if (!in.ok || it == ss.procs.end() || conn.pid == 0) {
                    reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                    break;
                }
                ProcState& ps = *it->second;
                ss.acquire(conn.pid, ps.proc_obj);
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(ps.proc_obj);
                o.w64(pid);
                o.w64(ps.parent_pid);
                o.w64(ps.create_time);
                o.wstr(ps.proc->image_path);
                o.w64(ps.proc->host_pid);
                o.wstr(ps.proc->command_line);
                reply(conn, o);
                break;
            }
            case Op::OpenThread: {
                u64 pid = in.r64();
                u64 tid = in.r64();
                close_in_fd();
                if (!in.ok || conn.pid == 0) {
                    reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                    break;
                }
                ProcState* psp = nullptr;
                if (pid) {
                    auto it = ss.procs.find(pid);
                    if (it != ss.procs.end()) psp = it->second.get();
                } else {
                    for (auto& [p, candidate] : ss.procs) {
                        if (candidate->threads.find(tid) != candidate->threads.end()) {
                            psp = candidate.get();
                            break;
                        }
                    }
                }
                if (!psp) {
                    reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                    break;
                }
                ProcState& ps = *psp;
                auto tit = ps.threads.find(tid);
                if (tit == ps.threads.end()) {
                    reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                    break;
                }
                u64 objid = ps.thread_objs[tid];
                ss.acquire(conn.pid, objid);
                BufOut o;
                o.w32(st::SUCCESS);
                bool last = last_thread_of(ps, *tit->second);
                put_thread_tail(o, *tit->second, objid, last);
                reply(conn, o);
                break;
            }
            case Op::TerminateThread: {
                u64 objid = in.r64();
                u32 status = in.r32();
                close_in_fd();
                auto obj = lookup_held(conn, objid, ObjType::Thread, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                auto th = std::static_pointer_cast<Thread>(obj);
                bool self = conn.pid == th->pid && conn.tid == th->tid;
                bool last = false;
                bool remote = false;
                u64 target_host_tid = 0, host_pid = 0;
                int target_pidfd = -1, proc_pidfd = -1;
                {
                    auto pit = ss.procs.find(th->pid);
                    if (pit != ss.procs.end()) {
                        ProcState& ps = *pit->second;
                        auto pfit = ps.thread_pidfds.find(th->tid);
                        if (pfit != ps.thread_pidfds.end()) target_pidfd = pfit->second;
                        proc_pidfd = ps.proc_pidfd;
                        remote = conn.pid != ps.proc->pid;
                        host_pid = ps.host_pid;
                        for (Conn* c : ps.conns) {
                            if (c->tid == th->tid) {
                                target_host_tid = c->host_tid;
                                break;
                            }
                        }
                        last = last_thread_of(ps, *th);
                        if (self || !target_host_tid || (last && remote)) {
                            last = mark_thread_exited_locked(ps, th, status);
                        } else if (!th->exited && !th->terminating) {
                            // The target may hold host locks or be between an RPC
                            // request and reply. Signal its waiters only on detach.
                            th->terminating = true;
                            th->termination_status = status;
                            auto gate = ps.thread_gates.find(th->tid);
                            if (gate != ps.thread_gates.end()) {
                                __atomic_store_n(&gate->second.page->terminate, 1u, __ATOMIC_RELEASE);
                                set_gate_state(ps, th->tid, false);
                            }
                        } else {
                            target_pidfd = -1;
                            target_host_tid = 0;
                        }
                    }
                }
                BufOut o;
                o.w32(st::SUCCESS);
                o.w8(last ? 1 : 0);
                reply(conn, o);
                if (!self && host_pid) {
                    if (last && remote) {
                        if (proc_pidfd >= 0)
                            ::syscall(SYS_pidfd_send_signal, proc_pidfd, SIGKILL, nullptr, 0);
                        else
                            ::kill(static_cast<pid_t>(host_pid), SIGKILL);
                    } else if (target_pidfd >= 0) {
                        ::syscall(SYS_pidfd_send_signal, target_pidfd, SIGUSR1, nullptr, 0);
                    } else if (target_host_tid) {
                        ::syscall(SYS_tgkill, static_cast<pid_t>(host_pid), static_cast<pid_t>(target_host_tid),
                                  SIGUSR1);
                    }
                }
                break;
            }
            case Op::TerminateProcess: {
                u64 objid = in.r64();
                u32 status = in.r32();
                close_in_fd();
                auto obj = lookup_held(conn, objid, ObjType::Process, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                auto proc = std::static_pointer_cast<Process>(obj);
                auto pit = ss.procs.find(proc->pid);
                if (pit == ss.procs.end()) {
                    reply_status(conn, st::SUCCESS);
                    break;
                }
                ProcState& ps = *pit->second;
                bool remote = conn.pid != ps.proc->pid;
                u64 host_pid = ps.host_pid;
                bool was_exited = ps.exited;
                int proc_pidfd = ps.proc_pidfd;
                {
                    for (auto& [tid, t] : ps.threads) {
                        if (!t->exited) {
                            t->exited = true;
                            t->exit_status = status;
                            signal_exit(*t);
                        }
                        abandon_mutants(tid);
                    }
                    if (!ps.exited) {
                        ps.exited = true;
                        ps.proc->exit_status = status;
                        signal_ready(ps);
                    }
                }
                reply_status(conn, st::SUCCESS);
                if (remote && host_pid && !was_exited) {
                    if (proc_pidfd >= 0)
                        ::syscall(SYS_pidfd_send_signal, proc_pidfd, SIGKILL, nullptr, 0);
                    else
                        ::kill(static_cast<pid_t>(host_pid), SIGKILL);
                }
                // A failed launch has no client connection to drive teardown.
                if (ps.conns.empty() && !was_exited) cleanup_process(ps);
                break;
            }
            case Op::ListProcesses: {
                close_in_fd();
                if (!in.ok) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                BufOut o;
                std::vector<ProcState*> live;
                for (auto& [pid, ps] : ss.procs)
                    if (!ps->exited) live.push_back(ps.get());
                o.w32(st::SUCCESS);
                o.w32(static_cast<u32>(live.size()));
                for (ProcState* ps : live) {
                    o.w64(ps->proc->pid);
                    o.w64(ps->parent_pid);
                    o.w64(ps->create_time);
                    o.wstr(ps->proc->image_path);
                    std::vector<u64> tids;
                    for (auto& [tid, t] : ps->threads)
                        if (!t->exited) tids.push_back(tid);
                    o.w32(static_cast<u32>(tids.size()));
                    for (u64 tid : tids) o.w64(tid);
                }
                reply(conn, o);
                break;
            }
            case Op::ProcessStatus: {
                u64 objid = in.r64();
                close_in_fd();
                auto obj = lookup_held(conn, objid, ObjType::Process, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                auto proc = std::static_pointer_cast<Process>(obj);
                auto pit = ss.procs.find(proc->pid);
                u64 host_pid = proc->host_pid;
                bool ready = false, exited = proc->exit_status.load() != st::PENDING;
                if (pit != ss.procs.end()) {
                    host_pid = pit->second->host_pid;
                    ready = pit->second->ready;
                    exited = pit->second->exited;
                }
                BufOut o;
                o.w32(st::SUCCESS);
                o.w32(proc->exit_status.load());
                o.w64(host_pid);
                o.w8(ready ? 1 : 0);
                o.w8(exited ? 1 : 0);
                reply(conn, o);
                break;
            }
            case Op::OpenFile: {
                std::string host = in.rbytes();
                std::u16string nt_path = in.rstr();
                u32 access = in.r32(), disposition = in.r32(), options = in.r32(), share = in.r32();
                u32 file_attributes = in.r32();
                close_in_fd();
                if (!in.ok || conn.pid == 0 || host.empty()) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                (void)file_attributes;
                constexpr u32 kFileDir = 1, kFileNonDir = 0x40, kFileDeleteOnClose = 0x1000;
                constexpr u32 kDispOpen = 1, kDispCreate = 2, kDispOverwrite = 4;
                struct stat sb {};
                bool exists = ::stat(host.c_str(), &sb) == 0;
                auto check_group = [&](const FileId& key) -> NTSTATUS {
                    auto git = ss.file_groups.find(key);
                    if (git == ss.file_groups.end() || git->second.ids.empty()) return st::SUCCESS;
                    if (git->second.delete_pending) return st::DELETE_PENDING;
                    for (u64 id : git->second.ids) {
                        auto o = ss.find_object(id);
                        if (!o || o->type != ObjType::File) continue;
                        auto f = std::static_pointer_cast<ServerFile>(o);
                        if (share_conflict(f->access, f->share, access, share)) return st::SHARING_VIOLATION;
                    }
                    return st::SUCCESS;
                };
                if (exists) {
                    NTSTATUS cs = check_group(FileId{static_cast<u64>(sb.st_dev), static_cast<u64>(sb.st_ino)});
                    if (!nt::ok(cs)) {
                        reply_status(conn, cs);
                        break;
                    }
                    if (disposition == kDispCreate) {
                        reply_status(conn, st::OBJECT_NAME_COLLISION);
                        break;
                    }
                    if (S_ISDIR(sb.st_mode) && (options & kFileNonDir)) {
                        reply_status(conn, st::FILE_IS_A_DIRECTORY);
                        break;
                    }
                    if (!S_ISDIR(sb.st_mode) && (options & kFileDir)) {
                        reply_status(conn, st::NOT_A_DIRECTORY);
                        break;
                    }
                } else {
                    if (disposition == kDispOpen || disposition == kDispOverwrite) {
                        reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                        break;
                    }
                    if (options & kFileDir) {
                        reply_status(conn, st::OBJECT_PATH_NOT_FOUND);
                        break;
                    }
                }
                bool dir = exists && S_ISDIR(sb.st_mode);
                bool replaces = exists && !dir && (disposition == 0 || disposition == 4 || disposition == 5);
                u32 info = 1;  // FILE_OPENED
                int fd = -1;
                if (!exists) {
                    fd = ::open(host.c_str(), O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0644);
                    if (fd < 0) {
                        reply_status(conn, fs_errno_status(errno));
                        break;
                    }
                    info = 2;  // FILE_CREATED
                } else if (dir) {
                    fd = ::open(host.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                    if (fd < 0) {
                        reply_status(conn, fs_errno_status(errno));
                        break;
                    }
                } else {
                    bool want_write =
                        (access & (0x2u | 0x4u | 0x40000000u | 0x10000000u | 0x02000000u | 0x10000u | 0x100u)) != 0 ||
                        replaces;
                    fd = ::open(host.c_str(), (want_write ? O_RDWR : O_RDONLY) | O_CLOEXEC);
                    if (fd < 0) {
                        reply_status(conn, fs_errno_status(errno));
                        break;
                    }
                }
                struct stat fsb {};
                if (::fstat(fd, &fsb) != 0) {
                    int e = errno;
                    ::close(fd);
                    reply_status(conn, fs_errno_status(e));
                    break;
                }
                FileId key{static_cast<u64>(fsb.st_dev), static_cast<u64>(fsb.st_ino)};
                NTSTATUS cs = check_group(key);
                if (!nt::ok(cs)) {
                    ::close(fd);
                    reply_status(conn, cs);
                    break;
                }
                if (replaces) {
                    if (::ftruncate(fd, 0) != 0) {
                        int e = errno;
                        ::close(fd);
                        reply_status(conn, fs_errno_status(e));
                        break;
                    }
                    info = disposition == 0 ? 0 : 3;  // SUPERSEDED / OVERWRITTEN
                }
                int sendfd = ::fcntl(fd, F_DUPFD_CLOEXEC, 0);
                if (sendfd < 0) {
                    int e = errno;
                    ::close(fd);
                    reply_status(conn, fs_errno_status(e));
                    break;
                }
                auto sf = std::make_shared<ServerFile>();
                sf->key = key;
                sf->fd = fd;
                sf->host_path = host;
                sf->nt_path = nt_path;
                sf->access = access;
                sf->share = share;
                sf->options = options;
                sf->directory = dir;
                auto& grp = ss.file_groups[key];
                grp.host_path = host;
                if (options & kFileDeleteOnClose) grp.delete_pending = true;
                u64 id = ss.add_object(sf);
                grp.ids.insert(id);
                ss.acquire(conn.pid, id);
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(id);
                o.w32(info);
                o.w8(dir ? 1 : 0);
                o.w8(grp.delete_pending ? 1 : 0);
                reply(conn, o, sendfd);
                ::close(sendfd);
                break;
            }
            case Op::FileRange: {
                u64 id = in.r64();
                auto op = static_cast<RangeOp>(in.r8());
                u64 start = in.r64(), length = in.r64();
                u32 key = in.r32();
                close_in_fd();
                auto obj = lookup_held(conn, id, ObjType::File, s);
                if (!obj || !in.ok) {
                    reply_status(conn, obj ? st::INVALID_PARAMETER : s);
                    break;
                }
                auto f = std::static_pointer_cast<ServerFile>(obj);
                auto group = ss.file_groups.find(f->key);
                if (group == ss.file_groups.end() || f->directory) s = st::INVALID_PARAMETER;
                else s = group->second.range(id, conn.pid, op, start, length, key);
                reply_status(conn, s);
                break;
            }
            case Op::SetFileDelete: {
                u64 id = in.r64();
                bool pending = in.r8() != 0;
                close_in_fd();
                auto obj = lookup_held(conn, id, ObjType::File, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                auto f = std::static_pointer_cast<ServerFile>(obj);
                auto git = ss.file_groups.find(f->key);
                if (git != ss.file_groups.end()) {
                    git->second.delete_pending = pending;
                    if (pending) git->second.host_path = f->host_path;
                }
                reply_status(conn, st::SUCCESS);
                break;
            }
            case Op::QueryFile: {
                u64 id = in.r64();
                close_in_fd();
                auto obj = lookup_held(conn, id, ObjType::File, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                auto f = std::static_pointer_cast<ServerFile>(obj);
                bool pending = false;
                auto git = ss.file_groups.find(f->key);
                if (git != ss.file_groups.end()) pending = git->second.delete_pending;
                BufOut o;
                o.w32(st::SUCCESS);
                o.w8(pending ? 1 : 0);
                reply(conn, o);
                break;
            }
            case Op::RenameFile: {
                u64 id = in.r64();
                std::string new_host = in.rbytes();
                std::u16string new_nt = in.rstr();
                close_in_fd();
                if (!in.ok || conn.pid == 0) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                auto obj = lookup_held(conn, id, ObjType::File, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                auto sf = std::static_pointer_cast<ServerFile>(obj);
                std::string old_host = sf->host_path;
                sf->host_path = new_host;
                sf->nt_path = new_nt;
                auto git = ss.file_groups.find(sf->key);
                if (git != ss.file_groups.end()) {
                    if (git->second.host_path == old_host) git->second.host_path = new_host;
                    for (u64 fid : git->second.ids) {
                        auto o = ss.find_object(fid);
                        if (!o || o->type != ObjType::File) continue;
                        auto f = std::static_pointer_cast<ServerFile>(o);
                        if (f->host_path == old_host) {
                            f->host_path = new_host;
                            f->nt_path = new_nt;
                        }
                    }
                }
                reply_status(conn, st::SUCCESS);
                break;
            }
            // A factory's port listener creates the first thread on demand.
            // It has no guest TID and must not participate in last-thread exit.
            case Op::AttachFactory: {
                close_in_fd();
                u64 pid = in.r64(), auth = in.r64();
                auto pit = ss.procs.find(pid);
                if (!in.ok || conn.pid || !auth || pit == ss.procs.end() || pit->second->auth != auth) {
                    reply_status(conn, st::ACCESS_DENIED);
                    break;
                }
                conn.pid = pid;
                conn.host_pid = pit->second->host_pid;
                pit->second->conns.insert(&conn);
                reply_status(conn, st::SUCCESS);
                break;
            }
            case Op::CreateThread: {
                u64 proc_objid = in.r64();
                u64 start = in.r64();
                u64 param = in.r64();
                u32 flags = in.r32();
                close_in_fd();
                if (!in.ok || conn.pid == 0) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                auto obj = lookup_held(conn, proc_objid, ObjType::Process, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                auto proc = std::static_pointer_cast<Process>(obj);
                auto pit = ss.procs.find(proc->pid);
                if (pit == ss.procs.end()) {
                    reply_status(conn, st::NOT_FOUND);
                    break;
                }
                ProcState& ps = *pit->second;
                if (ps.proc->pid != conn.pid) {
                    reply_status(conn, st::NOT_SUPPORTED);
                    break;
                }
                if (ps.exited) {
                    reply_status(conn, st::PROCESS_IS_TERMINATING);
                    break;
                }
                auto t = std::make_shared<Thread>();
                t->pid = ps.proc->pid;
                t->tid = k.alloc_thread_id();
                t->start = start;
                t->param = param;
                t->create_time = system_time_100ns();
                t->suspended.store((flags & 1) != 0);
                int tfd = make_wait_fd();
                if (tfd < 0) {
                    reply_status(conn, sync_status(tfd));
                    break;
                }
                t->sync_fd = tfd;
                u64 tid = t->tid;
                u64 thread_obj = ss.add_object(t);
                ps.threads[tid] = t;
                ps.thread_objs[tid] = thread_obj;
                create_gate(ps, tid, (flags & 1) != 0);
                ss.acquire(conn.pid, thread_obj);
                ss.acquire(conn.pid, thread_obj);  // implicit process ownership plus returned handle
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(tid);
                o.w64(thread_obj);
                reply(conn, o);
                break;
            }
            case Op::AttachThread: {
                u64 pid = in.r64();
                u64 auth = in.r64();
                u64 tid = in.r64();
                u64 host_tid = in.r64();
                u64 teb = in.r64();
                u64 stack_base = in.r64();
                u64 stack_alloc = in.r64();
                close_in_fd();
                if (!in.ok || conn.pid != 0 || auth == 0) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                auto pit = ss.procs.find(pid);
                if (pit == ss.procs.end() || pit->second->auth != auth) {
                    reply_status(conn, st::ACCESS_DENIED);
                    break;
                }
                ProcState& ps = *pit->second;
                auto tit = ps.threads.find(tid);
                if (tit == ps.threads.end()) {
                    reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                    break;
                }
                auto t = tit->second;
                conn.pid = pid;
                conn.tid = tid;
                conn.host_pid = ps.host_pid;
                conn.host_tid = host_tid;
                conn.thread = t;
                t->teb = teb;
                t->stack_base = stack_base;
                t->stack_alloc = stack_alloc;
                t->host_tid.store(host_tid);
                ps.conns.insert(&conn);
                ensure_process_pidfd(ps);
                ensure_thread_pidfd(ps, tid, host_tid);
                BufOut o;
                o.w32(st::SUCCESS);
                o.w8(t->exited ? 1 : 0);
                o.w32(t->exit_status.load());
                reply(conn, o);
                break;
            }
            case Op::QueryThread: {
                u64 id = in.r64();
                close_in_fd();
                auto obj = lookup_held(conn, id, ObjType::Thread, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                auto th = std::static_pointer_cast<Thread>(obj);
                auto pit = ss.procs.find(th->pid);
                bool last = pit != ss.procs.end() && last_thread_of(*pit->second, *th);
                BufOut o;
                o.w32(st::SUCCESS);
                put_thread_tail(o, *th, id, last);
                reply(conn, o);
                break;
            }
            case Op::SetThreadSuspended: {
                u64 id = in.r64();
                bool susp = in.r8() != 0;
                close_in_fd();
                auto obj = lookup_held(conn, id, ObjType::Thread, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                auto th = std::static_pointer_cast<Thread>(obj);
                bool prev = th->suspended.exchange(susp);
                bool self = conn.pid == th->pid && conn.tid == th->tid;
                u64 host_tid = 0, host_pid = 0;
                int target_pidfd = -1;
                auto pit = ss.procs.find(th->pid);
                if (pit != ss.procs.end()) {
                    ProcState& ps = *pit->second;
                    host_pid = ps.host_pid;
                    auto pfit = ps.thread_pidfds.find(th->tid);
                    if (pfit != ps.thread_pidfds.end()) target_pidfd = pfit->second;
                    set_gate_state(ps, th->tid, susp);
                    for (Conn* c : ps.conns) {
                        if (c->tid == th->tid) {
                            host_tid = c->host_tid;
                            break;
                        }
                    }
                }
                BufOut o;
                o.w32(st::SUCCESS);
                o.w8(prev ? 1 : 0);
                reply(conn, o);
                if (!self && prev != susp && susp) {
                    int sig = SIGUSR2;
                    if (target_pidfd >= 0)
                        ::syscall(SYS_pidfd_send_signal, target_pidfd, sig, nullptr, 0);
                    else if (host_pid && host_tid)
                        ::syscall(SYS_tgkill, static_cast<pid_t>(host_pid), static_cast<pid_t>(host_tid), sig);
                }
                break;
            }
            case Op::SetThreadInfo: {
                u64 id = in.r64();
                u64 teb = in.r64();
                u64 stack_base = in.r64();
                u64 stack_alloc = in.r64();
                close_in_fd();
                auto obj = lookup_held(conn, id, ObjType::Thread, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                auto th = std::static_pointer_cast<Thread>(obj);
                th->teb = teb;
                th->stack_base = stack_base;
                th->stack_alloc = stack_alloc;
                int gate_fd = -1;
                auto pit = ss.procs.find(th->pid);
                if (pit != ss.procs.end()) {
                    auto git = pit->second->thread_gates.find(th->tid);
                    if (git != pit->second->thread_gates.end()) gate_fd = git->second.fd;
                }
                BufOut o;
                o.w32(st::SUCCESS);
                reply(conn, o, gate_fd);
                break;
            }
            case Op::CreateProcess: {
                std::u16string image = in.rstr();
                std::u16string cmdline = in.rstr();
                std::u16string cwd = in.rstr();
                u32 flags = in.r32();
                u32 n = in.r32();
                std::vector<InheritedHandle> inh;
                for (u32 i = 0; i < n && in.ok; ++i) {
                    InheritedHandle h;
                    h.handle = in.r64();
                    h.objid = in.r64();
                    h.access = in.r32();
                    h.attributes = in.r32();
                    h.kind = in.r8();
                    h.con_kind = in.r8();
                    h.console_sock = in.rbytes();
                    inh.push_back(h);
                }
                std::string console_sock = in.rbytes();
                u64 std_in = in.r64(), std_out = in.r64(), std_err = in.r64();
                close_in_fd();
                if (!in.ok || conn.pid == 0 || image.empty()) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                bool refs_ok = true;
                for (auto& h : inh) {
                    if (h.kind == 0) {
                        if (!h.objid || !ss.holds_ref(conn.pid, h.objid) || !ss.find_object(h.objid)) {
                            refs_ok = false;
                            break;
                        }
                    } else if (h.kind == 1) {
                        if (h.con_kind == 0 || h.console_sock.empty()) {
                            refs_ok = false;
                            break;
                        }
                    } else if (h.kind != 2) {
                        refs_ok = false;
                        break;
                    }
                }
                if (!refs_ok) {
                    reply_status(conn, st::INVALID_HANDLE);
                    break;
                }
                auto p = std::make_shared<Process>();
                p->pid = k.alloc_process_id();
                p->parent_pid = conn.pid;
                p->image_path = image;
                p->command_line = cmdline;
                p->create_time = system_time_100ns();
                auto t = std::make_shared<Thread>();
                t->pid = p->pid;
                t->tid = k.alloc_thread_id();
                t->create_time = p->create_time;
                t->suspended.store((flags & 0x200u) != 0);
                int pfd = make_wait_fd();
                int tfd = make_wait_fd();
                if (pfd < 0 || tfd < 0) {
                    if (pfd >= 0) ::close(pfd);
                    if (tfd >= 0) ::close(tfd);
                    reply_status(conn, pfd == -ENODEV || tfd == -ENODEV ? st::NOT_SUPPORTED : st::NO_MEMORY);
                    break;
                }
                p->sync_fd = pfd;
                t->sync_fd = tfd;
                u64 pid = p->pid, tid = t->tid;
                u64 proc_obj = ss.add_object(p);
                u64 thread_obj = ss.add_object(t);
                int ready_fd = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
                if (ready_fd < 0) {
                    reply_status(conn, st::NO_MEMORY);
                    break;
                }
                auto ps = make_proc_state();
                ps->proc = p;
                ps->proc_obj = proc_obj;
                ps->parent_pid = conn.pid;
                ps->create_time = p->create_time;
                ps->host_pid = 0;
                ps->auth = make_token();
                ps->initial_tid = tid;
                ps->boot_cwd = cwd;
                ps->boot_console = console_sock;
                ps->boot_std[0] = std_in;
                ps->boot_std[1] = std_out;
                ps->boot_std[2] = std_err;
                ps->ready_fd = ready_fd;
                ps->inherited = inh;
                for (const auto& h : inh) {
                    auto obj = ss.find_object(h.objid);
                    if (obj && (obj->type == ObjType::Pipe || is_transferable_sync(obj->type)))
                        ps->transfers[h.handle] = {h.objid, h.access, h.attributes, true};
                }
                ps->threads[tid] = t;
                ps->thread_objs[tid] = thread_obj;
                ss.procs[pid] = std::move(ps);
                create_gate(*ss.procs[pid], tid, (flags & 0x200u) != 0);
                u64 auth = ss.procs[pid]->auth;
                ss.acquire(pid, proc_obj);
                ss.acquire(pid, thread_obj);
                ss.acquire(conn.pid, proc_obj);
                ss.acquire(conn.pid, thread_obj);
                for (auto& h : inh)
                    if (h.kind == 0) ss.acquire(pid, h.objid);
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(pid);
                o.w64(tid);
                o.w64(proc_obj);
                o.w64(thread_obj);
                o.w64(auth);
                o.w64(p->create_time);
                reply(conn, o, ready_fd);
                break;
            }
            case Op::AttachProcess: {
                u64 pid = in.r64();
                u64 auth = in.r64();
                u64 host_pid = in.r64();
                u64 host_tid = in.r64();
                close_in_fd();
                if (!in.ok || conn.pid != 0 || auth == 0) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                auto pit = ss.procs.find(pid);
                if (pit == ss.procs.end() || pit->second->auth != auth) {
                    reply_status(conn, st::ACCESS_DENIED);
                    break;
                }
                ProcState& ps = *pit->second;
                if (ps.exited) {
                    reply_status(conn, st::PROCESS_IS_TERMINATING);
                    break;
                }
                if (ps.host_pid != 0) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                auto tit = ps.threads.find(ps.initial_tid);
                if (tit == ps.threads.end()) {
                    reply_status(conn, st::NOT_FOUND);
                    break;
                }
                auto thread_obj = ps.thread_objs[ps.initial_tid];
                conn.pid = pid;
                conn.tid = ps.initial_tid;
                conn.host_pid = host_pid;
                conn.host_tid = host_tid;
                conn.thread = tit->second;
                ps.host_pid = host_pid;
                ps.proc->host_pid = host_pid;
                ps.conns.insert(&conn);
                tit->second->host_tid.store(host_tid);
                ensure_process_pidfd(ps);
                ensure_thread_pidfd(ps, ps.initial_tid, host_tid);
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(pid);
                o.w64(ps.initial_tid);
                o.w64(ps.proc_obj);
                o.w64(thread_obj);
                o.w64(ps.auth);
                o.w64(ps.parent_pid);
                o.w64(ps.create_time);
                o.wstr(ps.proc->image_path);
                o.wstr(ps.proc->command_line);
                o.wstr(ps.boot_cwd);
                o.w8(tit->second->suspended.load() ? 1 : 0);
                o.w32(static_cast<u32>(ps.inherited.size()));
                for (auto& h : ps.inherited) {
                    o.w64(h.handle);
                    o.w64(h.objid);
                    o.w32(h.access);
                    o.w32(h.attributes);
                    o.w8(h.kind);
                    o.w8(h.con_kind);
                    o.wbytes(h.console_sock);
                }
                o.wbytes(ps.boot_console);
                for (int k = 0; k < 3; ++k) o.w64(ps.boot_std[k]);
                reply(conn, o);
                break;
            }
            case Op::SetProcessReady: {
                u64 proc_objid = in.r64();
                u64 peb = in.r64();
                u64 image_base = in.r64();
                u64 pp = in.r64();
                u64 arena_base = in.r64();
                u64 arena_size = in.r64();
                close_in_fd();
                auto obj = lookup_held(conn, proc_objid, ObjType::Process, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                auto proc = std::static_pointer_cast<Process>(obj);
                auto pit = ss.procs.find(proc->pid);
                if (pit == ss.procs.end()) {
                    reply_status(conn, st::NOT_FOUND);
                    break;
                }
                proc->peb = peb;
                proc->image_base = image_base;
                pit->second->boot_pp = pp;
                pit->second->arena_base = arena_base;
                pit->second->arena_size = arena_size;
                pit->second->ready = true;
                signal_ready(*pit->second);
                reply_status(conn, st::SUCCESS);
                break;
            }
            case Op::ProcessState: {
                u64 proc_objid = in.r64();
                close_in_fd();
                auto obj = lookup_held(conn, proc_objid, ObjType::Process, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                auto proc = std::static_pointer_cast<Process>(obj);
                auto pit = ss.procs.find(proc->pid);
                bool ready = false, exited = proc->exit_status.load() != st::PENDING;
                u64 pp = 0, host_pid = proc->host_pid, arena_base = 0, arena_size = 0;
                if (pit != ss.procs.end()) {
                    ready = pit->second->ready;
                    exited = pit->second->exited;
                    pp = pit->second->boot_pp;
                    host_pid = pit->second->host_pid;
                    arena_base = pit->second->arena_base;
                    arena_size = pit->second->arena_size;
                }
                BufOut o;
                o.w32(st::SUCCESS);
                o.w32(proc->exit_status.load());
                o.w64(host_pid);
                o.w64(proc->peb);
                o.w64(proc->image_base);
                o.w64(pp);
                o.w8(ready ? 1 : 0);
                o.w8(exited ? 1 : 0);
                o.w64(arena_base);
                o.w64(arena_size);
                reply(conn, o);
                break;
            }
            case Op::SetPipeMode:
            case Op::ListenPipe: {
                u64 id = in.r64();
                close_in_fd();
                auto obj = ss.find_object(id);
                if (!in.ok || !ss.holds_ref(conn.pid, id) || !obj || obj->type != ObjType::Pipe) {
                    reply_status(conn, st::INVALID_HANDLE);
                    break;
                }
                auto pipe = std::static_pointer_cast<ServerPipe>(obj);
                auto& pair = *pipe->pair;
                if (op == Op::SetPipeMode) {
                    bool mode = in.r8();
                    if (!in.ok || (mode && !pair.message)) reply_status(conn, st::INVALID_PARAMETER);
                    else {
                        pipe->read_message = mode;
                        reply_status(conn, st::SUCCESS);
                    }
                    break;
                }
                if (pipe->side != 0 || pair.connected) {
                    reply_status(conn, pipe->side ? st::INVALID_DEVICE_REQUEST : st::PIPE_CONNECTED);
                    break;
                }
                // Level-triggered: OpenPipe may run before the caller arms its poll.
                if (pair.listener < 0) pair.listener = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
                if (pair.listener < 0) {
                    reply_status(conn, st::INSUFFICIENT_RESOURCES);
                    break;
                }
                BufOut o;
                o.w32(st::SUCCESS);
                reply(conn, o, pair.listener);
                break;
            }
            case Op::DescribeObject: {
                u64 id = in.r64();
                close_in_fd();
                if (!in.ok || conn.pid == 0 || !ss.holds_ref(conn.pid, id)) {
                    reply_status(conn, st::INVALID_HANDLE);
                    break;
                }
                auto obj = ss.find_object(id);
                if (!obj) {
                    reply_status(conn, st::INVALID_HANDLE);
                    break;
                }
                u32 aux = 0;
                u64 v[6] = {};
                std::string s1;
                std::u16string u1, u2;
                int sendfd = -1;
                bool close_fd = false;
                switch (obj->type) {
                    case ObjType::File: {
                        auto f = std::static_pointer_cast<ServerFile>(obj);
                        v[0] = f->access;
                        v[1] = f->options;
                        aux = f->directory ? 1u : 0u;
                        auto git = ss.file_groups.find(f->key);
                        if (git != ss.file_groups.end() && git->second.delete_pending) aux |= 2u;
                        s1 = f->host_path;
                        u1 = f->nt_path;
                        if (f->fd >= 0) {
                            sendfd = ::fcntl(f->fd, F_DUPFD_CLOEXEC, 0);
                            if (sendfd >= 0) close_fd = true;
                        }
                        break;
                    }
                    case ObjType::Section: {
                        auto sec = std::static_pointer_cast<ServerSection>(obj);
                        v[0] = sec->image ? 1 : 0;
                        v[1] = sec->attrs;
                        v[2] = sec->prot;
                        v[3] = sec->size;
                        u1 = sec->nt_path;
                        u2 = sec->host_path;
                        sendfd = sec->fd;
                        break;
                    }
                    case ObjType::Process: {
                        auto p = std::static_pointer_cast<Process>(obj);
                        v[0] = p->pid;
                        v[1] = p->parent_pid;
                        v[2] = p->create_time;
                        v[3] = p->host_pid;
                        u1 = p->image_path;
                        break;
                    }
                    case ObjType::Thread: {
                        auto t = std::static_pointer_cast<Thread>(obj);
                        v[0] = t->pid;
                        v[1] = t->tid;
                        v[2] = t->teb;
                        v[3] = t->start;
                        v[4] = t->param;
                        v[5] = t->create_time;
                        aux = t->suspended.load() ? 1u : 0u;
                        break;
                    }
                    case ObjType::SymbolicLink: {
                        u1 = std::static_pointer_cast<SymbolicLink>(obj)->target;
                        break;
                    }
                    case ObjType::Port: {
                        aux = std::static_pointer_cast<Port>(obj)->csr ? 1u : 0u;
                        break;
                    }
                    case ObjType::Pipe: {
                        auto p = std::static_pointer_cast<ServerPipe>(obj);
                        v[0] = static_cast<u64>(p->side);
                        v[1] = p->pair ? 1 : 0;
                        v[2] = p->options;
                        v[3] = p->pair->message;
                        v[4] = p->read_message;
                        u1 = p->pair ? p->pair->name : std::u16string();
                        if (p->pair && p->side >= 0 && p->side < 2 && p->pair->fd[p->side] >= 0) {
                            sendfd = ::fcntl(p->pair->fd[p->side], F_DUPFD_CLOEXEC, 0);
                            if (sendfd >= 0) close_fd = true;
                        }
                        break;
                    }
                    default:
                        break;
                }
                BufOut o;
                o.w32(st::SUCCESS);
                o.w32(static_cast<u32>(obj->type));
                o.w32(aux);
                for (u64 x : v) o.w64(x);
                o.wbytes(s1);
                o.wstr(u1);
                o.wstr(u2);
                reply(conn, o, sendfd);
                if (close_fd && sendfd >= 0) ::close(sendfd);
                break;
            }
            case Op::GetNtsyncDevice: {
                close_in_fd();
                int dev = ntsync_device();
                if (dev < 0) {
                    reply_status(conn, st::NOT_SUPPORTED);
                    break;
                }
                int sendfd = ::fcntl(dev, F_DUPFD_CLOEXEC, 0);
                if (sendfd < 0) {
                    reply_status(conn, st::NO_MEMORY);
                    break;
                }
                BufOut o;
                o.w32(st::SUCCESS);
                reply(conn, o, sendfd);
                ::close(sendfd);
                break;
            }
            case Op::GetSyncFd: {
                u64 id = in.r64();
                close_in_fd();
                if (!in.ok || conn.pid == 0 || !ss.holds_ref(conn.pid, id)) {
                    reply_status(conn, st::INVALID_HANDLE);
                    break;
                }
                auto obj = ss.find_object(id);
                if (!obj) {
                    reply_status(conn, st::INVALID_HANDLE);
                    break;
                }
                if (obj->sync_fd < 0) {
                    reply_status(conn, st::NOT_SUPPORTED);
                    break;
                }
                int sendfd = ::fcntl(obj->sync_fd, F_DUPFD_CLOEXEC, 0);
                if (sendfd < 0) {
                    reply_status(conn, st::NO_MEMORY);
                    break;
                }
                BufOut o;
                o.w32(st::SUCCESS);
                reply(conn, o, sendfd);
                ::close(sendfd);
                break;
            }
            case Op::RemoteAlloc: {
                u64 proc_objid = in.r64();
                u64 base = in.r64();
                u64 size = in.r64();
                u32 type = in.r32();
                u32 prot = in.r32();
                close_in_fd();
                (void)type;
                if (!in.ok) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                auto obj = lookup_held(conn, proc_objid, ObjType::Process, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                auto proc = std::static_pointer_cast<Process>(obj);
                auto pit = ss.procs.find(proc->pid);
                if (pit == ss.procs.end() || !pit->second->arena_size || !pit->second->arena_base) {
                    reply_status(conn, st::NOT_SUPPORTED);
                    break;
                }
                ProcState& ps = *pit->second;
                constexpr u64 kPage = 0x1000;
                if (size == 0) size = kPage;
                if (size > ps.arena_size) {
                    reply_status(conn, st::NO_MEMORY);
                    break;
                }
                size = (size + kPage - 1) & ~(kPage - 1);
                base &= ~(kPage - 1);
                u64 found = 0;
                u64 arena_end = ps.arena_base + ps.arena_size;
                if (base == 0) {
                    u64 candidate = ps.arena_base;
                    for (auto& [rbase, rgn] : ps.remote_allocs) {
                        if (candidate + size <= rbase) break;
                        if (rbase + rgn.size > candidate) candidate = rbase + rgn.size;
                    }
                    if (candidate >= ps.arena_base && candidate + size <= arena_end && candidate + size >= candidate)
                        found = candidate;
                    if (!found) {
                        reply_status(conn, st::NO_MEMORY);
                        break;
                    }
                } else {
                    if (base < ps.arena_base || base + size > arena_end) {
                        reply_status(conn, st::INVALID_PARAMETER);
                        break;
                    }
                    bool overlap = false;
                    for (auto& [rbase, rgn] : ps.remote_allocs) {
                        if (base < rbase + rgn.size && rbase < base + size) {
                            overlap = true;
                            break;
                        }
                    }
                    if (overlap) {
                        reply_status(conn, st::CONFLICTING_ADDRESSES);
                        break;
                    }
                    found = base;
                }
                ps.remote_allocs[found] = RemoteRegion{size, prot};
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(found);
                o.w64(size);
                reply(conn, o);
                break;
            }
            case Op::RemoteFree: {
                u64 proc_objid = in.r64();
                u64 base = in.r64();
                u64 size = in.r64();
                u32 type = in.r32();
                close_in_fd();
                (void)type;
                auto obj = lookup_held(conn, proc_objid, ObjType::Process, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                auto proc = std::static_pointer_cast<Process>(obj);
                auto pit = ss.procs.find(proc->pid);
                if (pit == ss.procs.end()) {
                    reply_status(conn, st::SUCCESS);
                    break;
                }
                ProcState& ps = *pit->second;
                auto it = ps.remote_allocs.find(base);
                if (it != ps.remote_allocs.end()) {
                    if (size == 0 || size >= it->second.size) {
                        ps.remote_allocs.erase(it);
                    } else {
                        RemoteRegion r = it->second;
                        ps.remote_allocs.erase(it);
                        ps.remote_allocs[base + size] = RemoteRegion{r.size - size, r.prot};
                    }
                }
                reply_status(conn, st::SUCCESS);
                break;
            }
            case Op::RemoteProtect: {
                u64 proc_objid = in.r64();
                u64 base = in.r64();
                u64 size = in.r64();
                u32 prot = in.r32();
                close_in_fd();
                auto obj = lookup_held(conn, proc_objid, ObjType::Process, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                auto proc = std::static_pointer_cast<Process>(obj);
                auto pit = ss.procs.find(proc->pid);
                if (pit == ss.procs.end()) {
                    reply_status(conn, st::NOT_FOUND);
                    break;
                }
                ProcState& ps = *pit->second;
                u32 old = 4;  // PAGE_READWRITE
                auto it = ps.remote_allocs.upper_bound(base);
                if (it != ps.remote_allocs.begin()) {
                    --it;
                    if (base >= it->first && base + size <= it->first + it->second.size) {
                        old = it->second.prot;
                        it->second.prot = prot;
                    }
                }
                BufOut o;
                o.w32(st::SUCCESS);
                o.w32(old);
                reply(conn, o);
                break;
            }
            case Op::RemoteQuery: {
                u64 proc_objid = in.r64();
                u64 addr = in.r64();
                close_in_fd();
                auto obj = lookup_held(conn, proc_objid, ObjType::Process, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                auto proc = std::static_pointer_cast<Process>(obj);
                auto pit = ss.procs.find(proc->pid);
                if (pit == ss.procs.end()) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                ProcState& ps = *pit->second;
                u64 page = addr & ~0xFFFull;
                u64 base = page, alloc_base = page, region = 0x1000;
                u32 prot = 4, state = 0x1000, type = 0x20000, alloc_prot = 4;
                bool found = false;
                auto it = ps.remote_allocs.upper_bound(page);
                if (it != ps.remote_allocs.begin()) {
                    --it;
                    if (addr >= it->first && addr < it->first + it->second.size) {
                        found = true;
                        base = it->first;
                        alloc_base = it->first;
                        region = it->second.size;
                        prot = it->second.prot;
                        alloc_prot = prot;
                    }
                }
                if (!found && ps.host_pid) {
                    char path[64];
                    std::snprintf(path, sizeof(path), "/proc/%llu/maps",
                                  static_cast<unsigned long long>(ps.host_pid));
                    FILE* f = std::fopen(path, "r");
                    if (f) {
                        char line[512];
                        while (std::fgets(line, sizeof(line), f)) {
                            unsigned long long a = 0, b = 0;
                            char perms[8] = {};
                            if (std::sscanf(line, "%llx-%llx %7s", &a, &b, perms) != 3) continue;
                            if (addr >= a && addr < b) {
                                found = true;
                                base = a;
                                alloc_base = a;
                                region = b - a;
                                state = 0x1000;
                                type = 0x20000;
                                u32 p = 0x1;
                                if (perms[2] == 'x') p = perms[1] == 'w' ? 0x40 : 0x20;
                                else if (perms[1] == 'w') p = 0x4;
                                else if (perms[0] == 'r') p = 0x2;
                                prot = p;
                                alloc_prot = p;
                                break;
                            }
                        }
                        std::fclose(f);
                    }
                }
                if (!found) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(base);
                o.w64(alloc_base);
                o.w64(region);
                o.w32(prot);
                o.w32(state);
                o.w32(type);
                o.w32(alloc_prot);
                reply(conn, o);
                break;
            }
            case Op::LookupName: {
                std::u16string name = in.rstr();
                close_in_fd();
                auto obj = k.ns().lookup(name);
                if (!in.ok || !obj) {
                    reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                    break;
                }
                if (conn.pid == 0) {
                    reply_status(conn, st::INVALID_HANDLE);
                    break;
                }
                u64 id = ss.id_of(obj.get());
                if (!id) id = ss.add_object(obj);
                ss.acquire(conn.pid, id);
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(id);
                o.w32(static_cast<u32>(obj->type));
                if (obj->type == ObjType::SymbolicLink) o.wstr(static_cast<SymbolicLink*>(obj.get())->target);
                else o.wstr(std::u16string());
                o.w32(obj->type == ObjType::Port && static_cast<Port*>(obj.get())->csr ? 1u : 0u);
                reply(conn, o);
                break;
            }
            case Op::ReleaseObject: {
                u64 id = in.r64();
                close_in_fd();
                if (!in.ok || conn.pid == 0) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                ss.release(conn.pid, id);
                reply_status(conn, st::SUCCESS);
                break;
            }
            case Op::PublishHandle: {
                u64 handle = in.r64(), id = in.r64();
                u32 access = in.r32();
                close_in_fd();
                auto pit = ss.procs.find(conn.pid);
                auto obj = ss.find_object(id);
                if (!in.ok || pit == ss.procs.end() || (id && (!obj ||
                    (obj->type != ObjType::Pipe && !is_transferable_sync(obj->type)) ||
                    !ss.holds_ref(conn.pid, id) || handle >= kRemoteHandleBase))) {
                    reply_status(conn, st::INVALID_HANDLE);
                    break;
                }
                auto& table = pit->second->transfers;
                if (!id) table.erase(handle);
                else {
                    auto& entry = table[handle];
                    entry.objid = id;
                    entry.access = access;
                    entry.materialized = true;
                }
                reply_status(conn, st::SUCCESS);
                break;
            }
            case Op::DuplicateHandle: {
                u64 src = in.r64(), handle = in.r64(), dst = in.r64();
                u32 attributes = in.r32();
                u32 access = in.r32(), options = in.r32();
                close_in_fd();
                auto source = ss.procs.find(src), target = ss.procs.find(dst);
                if (!in.ok || source == ss.procs.end() || target == ss.procs.end() ||
                    source->second->exited || target->second->exited || (src != conn.pid && dst != conn.pid)) {
                    reply_status(conn, st::INVALID_HANDLE);
                    break;
                }
                auto& table = source->second->transfers;
                auto it = table.find(handle);
                auto& dest = *target->second;
                if (it == table.end() || !ss.holds_ref(src, it->second.objid)) {
                    reply_status(conn, st::INVALID_HANDLE);
                    break;
                }
                // A staged duplicate can be moved atomically until its owner maps an fd.
                if ((options & 1) && (it->second.materialized || (it->second.attributes & 1))) {
                    reply_status(conn, st::NOT_SUPPORTED);
                    break;
                }
                while (dest.transfers.count(dest.next_remote_handle)) dest.next_remote_handle += 4;
                if (dest.next_remote_handle >= 0x80000000) {
                    reply_status(conn, st::NO_MEMORY);
                    break;
                }
                u64 h = dest.next_remote_handle;
                dest.next_remote_handle += 4;
                auto& entry = dest.transfers[h];
                entry.objid = it->second.objid;
                entry.access = (options & 2) ? it->second.access : access;
                entry.attributes = attributes;
                ss.acquire(dst, entry.objid);
                if (options & 1) {
                    table.erase(it);
                    ss.release(src, entry.objid);
                }
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(h);
                reply(conn, o);
                break;
            }
            case Op::LookupHandle: {
                u64 handle = in.r64();
                close_in_fd();
                auto pit = ss.procs.find(conn.pid);
                if (!in.ok || pit == ss.procs.end() || !pit->second->transfers.count(handle)) {
                    reply_status(conn, st::INVALID_HANDLE);
                    break;
                }
                auto& entry = pit->second->transfers.at(handle);
                entry.materialized = true;
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(entry.objid);
                o.w32(entry.access);
                o.w32(entry.attributes);
                reply(conn, o);
                break;
            }
            case Op::AcquireObject: {
                u64 id = in.r64();
                close_in_fd();
                if (!in.ok || conn.pid == 0 || !ss.holds_ref(conn.pid, id) || !ss.find_object(id)) {
                    reply_status(conn, st::INVALID_HANDLE);
                    break;
                }
                ss.acquire(conn.pid, id);
                reply_status(conn, st::SUCCESS);
                break;
            }
            case Op::CreateDirectory: {
                std::u16string name = in.rstr();
                bool open_if = in.r8() != 0;
                close_in_fd();
                if (!in.ok || conn.pid == 0) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                if (!name.empty()) {
                    auto ex = k.ns().lookup(name);
                    if (ex) {
                        if (ex->type != ObjType::Directory) {
                            reply_status(conn, st::OBJECT_TYPE_MISMATCH);
                            break;
                        }
                        if (!open_if) {
                            reply_status(conn, st::OBJECT_NAME_COLLISION);
                            break;
                        }
                        u64 id = ss.id_of(ex.get());
                        if (!id) id = ss.add_object(ex);
                        ss.acquire(conn.pid, id);
                        BufOut o;
                        o.w32(st::SUCCESS);
                        o.w64(id);
                        reply(conn, o);
                        break;
                    }
                }
                auto d = std::make_shared<Object>(ObjType::Directory);
                d->permanent = true;
                u64 id = ss.add_object(d);
                if (!name.empty()) {
                    std::shared_ptr<Object> old;
                    k.ns().insert(name, d, old);
                }
                ss.acquire(conn.pid, id);
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(id);
                reply(conn, o);
                break;
            }
            case Op::ListDirectory: {
                u64 id = in.r64();
                close_in_fd();
                auto obj = lookup_held(conn, id, ObjType::Directory, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                std::vector<std::pair<std::u16string, std::shared_ptr<Object>>> entries;
                if (!obj->name.empty()) entries = k.ns().list(obj->name);
                BufOut o;
                o.w32(st::SUCCESS);
                o.w32(static_cast<u32>(entries.size()));
                for (auto& [name, e] : entries) {
                    o.wstr(name);
                    o.w32(static_cast<u32>(e->type));
                }
                reply(conn, o);
                break;
            }
            case Op::CreateEvent: {
                std::u16string name = in.rstr();
                bool manual = in.r8() != 0;
                bool initial = in.r8() != 0;
                bool open_if = in.r8() != 0;
                close_in_fd();
                if (!in.ok || conn.pid == 0) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                if (!name.empty()) {
                    auto ex = k.ns().lookup(name);
                    if (ex) {
                        if (ex->type != ObjType::Event) {
                            reply_status(conn, st::OBJECT_TYPE_MISMATCH);
                            break;
                        }
                        (void)open_if;
                        u64 id = ss.id_of(ex.get());
                        if (!id) id = ss.add_object(ex);
                        ss.acquire(conn.pid, id);
                        BufOut o;
                        o.w32(st::OBJECT_NAME_EXISTS);
                        o.w64(id);
                        reply(conn, o);
                        break;
                    }
                }
                int dev = ntsync_device();
                if (dev < 0) {
                    reply_status(conn, st::NOT_SUPPORTED);
                    break;
                }
                int fd = ntsync::create_event(dev, manual, initial);
                if (fd < 0) {
                    reply_status(conn, sync_status(fd));
                    break;
                }
                auto ev = std::make_shared<Event>();
                ev->sync_fd = fd;
                u64 id = ss.add_object(ev);
                if (!name.empty()) {
                    std::shared_ptr<Object> old;
                    k.ns().insert(name, ev, old);
                }
                ss.acquire(conn.pid, id);
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(id);
                reply(conn, o);
                break;
            }
            case Op::CreateMutant: {
                std::u16string name = in.rstr();
                bool initial = in.r8() != 0;
                bool open_if = in.r8() != 0;
                close_in_fd();
                if (!in.ok || conn.pid == 0) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                if (!name.empty()) {
                    auto ex = k.ns().lookup(name);
                    if (ex) {
                        if (ex->type != ObjType::Mutant) {
                            reply_status(conn, st::OBJECT_TYPE_MISMATCH);
                            break;
                        }
                        (void)open_if;
                        u64 id = ss.id_of(ex.get());
                        if (!id) id = ss.add_object(ex);
                        ss.acquire(conn.pid, id);
                        BufOut o;
                        o.w32(st::OBJECT_NAME_EXISTS);
                        o.w64(id);
                        reply(conn, o);
                        break;
                    }
                }
                int dev = ntsync_device();
                if (dev < 0) {
                    reply_status(conn, st::NOT_SUPPORTED);
                    break;
                }
                u32 owner = initial ? static_cast<u32>(conn.tid) : 0;
                if (initial && owner == 0) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                int fd = ntsync::create_mutex(dev, owner, initial ? 1u : 0u);
                if (fd < 0) {
                    reply_status(conn, sync_status(fd));
                    break;
                }
                auto m = std::make_shared<Mutant>();
                m->sync_fd = fd;
                u64 id = ss.add_object(m);
                if (!name.empty()) {
                    std::shared_ptr<Object> old;
                    k.ns().insert(name, m, old);
                }
                ss.acquire(conn.pid, id);
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(id);
                reply(conn, o);
                break;
            }
            case Op::CreateSemaphore: {
                std::u16string name = in.rstr();
                i32 initial = in.ri32();
                i32 maximum = in.ri32();
                bool open_if = in.r8() != 0;
                close_in_fd();
                if (!in.ok || conn.pid == 0 || initial < 0 || initial > maximum) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                if (!name.empty()) {
                    auto ex = k.ns().lookup(name);
                    if (ex) {
                        if (ex->type != ObjType::Semaphore) {
                            reply_status(conn, st::OBJECT_TYPE_MISMATCH);
                            break;
                        }
                        (void)open_if;
                        u64 id = ss.id_of(ex.get());
                        if (!id) id = ss.add_object(ex);
                        ss.acquire(conn.pid, id);
                        BufOut o;
                        o.w32(st::OBJECT_NAME_EXISTS);
                        o.w64(id);
                        reply(conn, o);
                        break;
                    }
                }
                int dev = ntsync_device();
                if (dev < 0) {
                    reply_status(conn, st::NOT_SUPPORTED);
                    break;
                }
                int fd = ntsync::create_semaphore(dev, static_cast<u32>(initial), static_cast<u32>(maximum));
                if (fd < 0) {
                    reply_status(conn, sync_status(fd));
                    break;
                }
                auto sem = std::make_shared<Semaphore>();
                sem->sync_fd = fd;
                u64 id = ss.add_object(sem);
                if (!name.empty()) {
                    std::shared_ptr<Object> old;
                    k.ns().insert(name, sem, old);
                }
                ss.acquire(conn.pid, id);
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(id);
                reply(conn, o);
                break;
            }
            case Op::TakeTimerApc: {
                close_in_fd();
                auto first = ss.timer_apcs.end();
                for (auto it = ss.timer_apcs.begin(); it != ss.timer_apcs.end(); ++it) {
                    auto& a = it->second;
                    if (a.thread == conn.thread.get() && a.fired &&
                        (first == ss.timer_apcs.end() || a.fired < first->second.fired)) first = it;
                }
                if (first == ss.timer_apcs.end()) {
                    reply_status(conn, st::TIMEOUT);
                    break;
                }
                auto& a = first->second;
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(a.routine);
                o.w64(a.context);
                o.w64(a.fired);
                a.fired = 0;
                if (!ss.timers.contains(first->first)) ss.timer_apcs.erase(first);
                reply(conn, o);
                break;
            }
            case Op::QueryTimer:
            case Op::UpdateTimer: {
                u64 id = in.r64();
                auto timer = std::static_pointer_cast<ServerTimer>(lookup_held(conn, id, ObjType::Timer, s));
                if (!timer || !in.ok) {
                    close_in_fd();
                    reply_status(conn, timer ? st::INVALID_PARAMETER : s);
                    break;
                }
                bool manual, state;
                int r = ntsync::event_read(timer->sync_fd, manual, state);
                if (r < 0) {
                    close_in_fd();
                    reply_status(conn, sync_status(r));
                    break;
                }
                BufOut o;
                o.w32(st::SUCCESS);
                if (op == Op::QueryTimer) {
                    close_in_fd();
                    o.wi64((timer->due - Clock::now()).count() / 100);
                    o.w8(state);
                    reply(conn, o);
                    break;
                }
                bool arm = in.r8();
                u64 deadline = in.r64(), period = in.r64();
                u64 routine = in.r64(), context = in.r64();
                if (!in.ok || deadline > INT64_MAX || period > INT64_MAX / 2 ||
                    (routine && (!arm || !conn.thread || in_fd < 0))) {
                    close_in_fd();
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                ss.timer_apcs.erase(id);
                if (routine) {
                    if (conn.thread->alert_fd < 0) {
                        conn.thread->alert_fd = in_fd;
                        in_fd = -1;
                    }
                    ss.timer_apcs[id] = {conn.thread.get(), routine, context, 0};
                }
                close_in_fd();
                if (arm) {
                    ntsync::event_reset(timer->sync_fd, &state);
                    timer->due = deadline ? Clock::time_point(std::chrono::nanoseconds(deadline)) : Clock::now();
                    timer->period = std::chrono::nanoseconds(period);
                    ss.timers[id] = timer.get();
                    ss.expire_timers(Clock::now());
                } else {
                    ss.timers.erase(id);
                }
                o.w8(state);
                reply(conn, o);
                break;
            }
            case Op::CreateWaitPacket: {
                close_in_fd();
                if (!conn.pid) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                u64 id = ss.add_object(std::make_shared<ServerWaitPacket>());
                ss.acquire(conn.pid, id);
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(id);
                reply(conn, o);
                break;
            }
            case Op::CancelWaitPacket:
            case Op::AssociateWaitPacket: {
                close_in_fd();
                auto obj = lookup_held(conn, in.r64(), ObjType::WaitCompletionPacket, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                auto& wait = static_cast<ServerWaitPacket&>(*obj);
                if (op == Op::CancelWaitPacket) {
                    bool remove = in.r8();
                    reply_status(conn, in.ok ? wait.cancel(remove) : st::INVALID_PARAMETER);
                    break;
                }
                auto port = lookup_held(conn, in.r64(), ObjType::IoCompletion, s);
                u64 target = in.r64();
                CompletionPacket p{in.r64(), in.r64(), {in.r64(), in.r64()}};
                auto obj_target = ss.find_object(target);
                if (!in.ok || !port || !obj_target || !ss.holds_ref(conn.pid, target)) {
                    reply_status(conn, st::INVALID_HANDLE);
                    break;
                }
                bool signaled = false;
                s = wait.associate(ntsync_device(), std::static_pointer_cast<ServerCompletion>(port), obj_target, p, signaled);
                BufOut o;
                o.w32(s);
                o.w8(signaled);
                reply(conn, o);
                break;
            }
            case Op::CreateTimer:
            case Op::CreateCompletion: {
                auto name = in.rstr();
                bool open_if = in.r8();
                bool is_timer = op == Op::CreateTimer;
                bool manual = is_timer && in.r8();
                auto type = is_timer ? ObjType::Timer : ObjType::IoCompletion;
                close_in_fd();
                if (!in.ok || !conn.pid) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                auto obj = name.empty() ? nullptr : k.ns().lookup(name);
                NTSTATUS status = st::SUCCESS;
                if (obj) {
                    if (obj->type != type || !open_if) {
                        reply_status(conn, obj->type != type ? st::OBJECT_TYPE_MISMATCH : st::OBJECT_NAME_COLLISION);
                        break;
                    }
                    status = st::OBJECT_NAME_EXISTS;
                } else {
                    if (is_timer) {
                        obj = std::make_shared<ServerTimer>();
                        obj->sync_fd = ntsync::create_event(ntsync_device(), manual, false);
                    } else {
                        obj = std::make_shared<ServerCompletion>();
                        obj->sync_fd = make_wait_fd();
                    }
                    if (obj->sync_fd < 0) {
                        reply_status(conn, sync_status(obj->sync_fd));
                        break;
                    }
                    if (!name.empty()) {
                        std::shared_ptr<Object> old;
                        k.ns().insert(name, obj, old);
                    }
                }
                u64 id = ss.id_of(obj.get());
                if (!id) id = ss.add_object(obj);
                ss.acquire(conn.pid, id);
                BufOut o;
                o.w32(status);
                o.w64(id);
                reply(conn, o);
                break;
            }
            case Op::PostCompletion:
            case Op::QueryCompletion:
            case Op::RemoveCompletion: {
                close_in_fd();
                u64 id = in.r64();
                auto obj = ss.find_object(id);
                if (!obj || !ss.holds_ref(conn.pid, id) || obj->type != ObjType::IoCompletion) {
                    reply_status(conn, st::INVALID_HANDLE);
                    break;
                }
                auto& port = static_cast<ServerCompletion&>(*obj);
                auto& queue = port.packets;
                BufOut o;
                o.w32(st::SUCCESS);
                if (op == Op::PostCompletion) {
                    CompletionPacket p{in.r64(), in.r64(), {in.r64(), in.r64()}};
                    if (!in.ok) {
                        reply_status(conn, st::INVALID_PARAMETER);
                        break;
                    }
                    port.post(p);
                } else if (op == Op::QueryCompletion) {
                    std::lock_guard lk(port.mu);
                    o.w32(queue.size());
                } else {
                    std::lock_guard lk(port.mu);
                    u32 limit = std::min(in.r32(), proto::kCompletionBatch);
                    if (!limit || queue.empty()) {
                        reply_status(conn, limit ? st::TIMEOUT : st::INVALID_PARAMETER);
                        break;
                    }
                    u32 count = std::min<size_t>(limit, queue.size());
                    o.b.reserve(8 + count * sizeof(CompletionPacket));
                    o.w32(count);
                    for (u32 i = 0; i < count; ++i)
                        o.raw(&queue[i].packet, sizeof(CompletionPacket));
                    // The dequeuing client may have exited after sending its
                    // request. Commit only once the seqpacket reply was sent.
                    reply(conn, o);
                    if (conn.dead) break;
                    for (u32 i = 0; i < count; ++i) {
                        auto& entry = queue.front();
                        if (entry.registration) entry.registration->busy = false;
                        queue.pop_front();
                    }
                    if (queue.empty()) ntsync::event_reset(obj->sync_fd);
                    break;
                }
                reply(conn, o);
                break;
            }
            case Op::CreateSection: {
                std::u16string name = in.rstr();
                bool image = in.r8() != 0;
                bool open_if = in.r8() != 0;
                bool acquire = in.r8() != 0;
                u32 attrs = in.r32();
                u32 prot = in.r32();
                u64 size = in.r64();
                std::u16string nt_path = in.rstr();
                std::u16string host_path = in.rstr();
                int fd = in_fd;
                in_fd = -1;
                if (!in.ok || conn.pid == 0) {
                    if (fd >= 0) ::close(fd);
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                if (!name.empty()) {
                    auto ex = k.ns().lookup(name);
                    if (ex) {
                        if (ex->type != ObjType::Section) {
                            if (fd >= 0) ::close(fd);
                            reply_status(conn, st::OBJECT_TYPE_MISMATCH);
                            break;
                        }
                        if (!open_if) {
                            if (fd >= 0) ::close(fd);
                            reply_status(conn, st::OBJECT_NAME_COLLISION);
                            break;
                        }
                        u64 id = ss.id_of(ex.get());
                        if (!id) id = ss.add_object(ex);
                        ss.acquire_if(conn.pid, id, acquire);
                        auto sx = std::static_pointer_cast<ServerSection>(ex);
                        if (fd >= 0) ::close(fd);
                        send_section_reply(conn, st::OBJECT_NAME_EXISTS, id, *sx, true);
                        break;
                    }
                }
                auto sec = std::make_shared<ServerSection>();
                sec->image = image;
                sec->attrs = attrs;
                sec->prot = prot;
                sec->size = size;
                sec->nt_path = nt_path;
                sec->host_path = host_path;
                sec->fd = fd;
                auto up = upcase(name);
                bool session_obj = !name.empty() && up.rfind(u"\\SESSIONS\\1\\WINDOWS\\", 0) == 0;
                if (session_obj) sec->permanent = true;
                u64 id = ss.add_object(sec);
                if (!name.empty()) {
                    std::shared_ptr<Object> old;
                    k.ns().insert(name, sec, old);
                }
                ss.acquire_if(conn.pid, id, acquire);
                send_section_reply(conn, st::SUCCESS, id, *sec, false);
                break;
            }
            case Op::OpenSection: {
                std::u16string name = in.rstr();
                close_in_fd();
                if (!in.ok || conn.pid == 0) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                auto ex = k.ns().lookup(name);
                if (!ex) {
                    reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                    break;
                }
                if (ex->type != ObjType::Section) {
                    reply_status(conn, st::OBJECT_TYPE_MISMATCH);
                    break;
                }
                u64 id = ss.id_of(ex.get());
                if (!id) id = ss.add_object(ex);
                ss.acquire(conn.pid, id);
                auto sx = std::static_pointer_cast<ServerSection>(ex);
                send_section_reply(conn, st::SUCCESS, id, *sx, true);
                break;
            }
            case Op::ExtendSection: {
                u64 id = in.r64();
                u64 size = in.r64();
                close_in_fd();
                auto obj = lookup_held(conn, id, ObjType::Section, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                auto sx = std::static_pointer_cast<ServerSection>(obj);
                if (sx->fd >= 0 && size > sx->size) {
                    if (ftruncate(sx->fd, static_cast<off_t>(size)) != 0) {
                        reply_status(conn, st::SECTION_NOT_EXTENDED);
                        break;
                    }
                    sx->size = size;
                }
                reply_status(conn, st::SUCCESS);
                break;
            }
            case Op::CreatePort: {
                std::u16string name = in.rstr();
                bool csr = in.r8() != 0;
                bool open_if = in.r8() != 0;
                bool acquire = in.r8() != 0;
                close_in_fd();
                if (!in.ok || conn.pid == 0) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                if (!name.empty()) {
                    auto ex = k.ns().lookup(name);
                    if (ex) {
                        if (ex->type != ObjType::Port) {
                            reply_status(conn, st::OBJECT_TYPE_MISMATCH);
                            break;
                        }
                        if (!open_if) {
                            reply_status(conn, st::OBJECT_NAME_COLLISION);
                            break;
                        }
                        u64 id = ss.id_of(ex.get());
                        if (!id) id = ss.add_object(ex);
                        ss.acquire_if(conn.pid, id, acquire);
                        BufOut o;
                        o.w32(st::OBJECT_NAME_EXISTS);
                        o.w64(id);
                        reply(conn, o);
                        break;
                    }
                }
                auto port = std::make_shared<Port>();
                port->csr = csr;
                auto up = upcase(name);
                if (csr || (!name.empty() && up.rfind(u"\\SESSIONS\\1\\WINDOWS\\", 0) == 0)) port->permanent = true;
                u64 id = ss.add_object(port);
                if (!name.empty()) {
                    std::shared_ptr<Object> old;
                    k.ns().insert(name, port, old);
                }
                ss.acquire_if(conn.pid, id, acquire);
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(id);
                reply(conn, o);
                break;
            }
            case Op::CreatePipe: {
                std::u16string name = in.rstr();
                u32 options = in.r32();
                bool message = in.r8(), read_message = in.r8();
                bool exclusive = in.r8();
                u32 limit = in.r32();
                i64 timeout = in.r64();
                close_in_fd();
                if (!in.ok || conn.pid == 0) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                if (name.empty()) {
                    static u64 seq = 0;
                    name = u"\\Device\\NamedPipe\\anon-";
                    name += widen(std::to_string(conn.pid) + "-" + std::to_string(++seq));
                }
                auto key = upcase(name);
                if (auto it = ss.pipes.find(key); it != ss.pipes.end()) {
                    const auto& family = it->second;
                    if (exclusive || family.instances.front()->message != message) {
                        reply_status(conn, st::ACCESS_DENIED);
                        break;
                    }
                    if (family.instances.size() >= family.limit) {
                        reply_status(conn, st::PIPE_BUSY);
                        break;
                    }
                }
                int pairfd[2];
                int type = message ? SOCK_SEQPACKET : SOCK_STREAM;
                if (::socketpair(AF_UNIX, type | SOCK_CLOEXEC, 0, pairfd) != 0) {
                    reply_status(conn, st::NO_MEMORY);
                    break;
                }
                auto pair = std::make_shared<PipePair>();
                pair->name = name;
                pair->message = message;
                pair->fd[0] = pairfd[0];
                pair->fd[1] = pairfd[1];
                auto& family = ss.pipes[key];
                if (family.instances.empty()) {
                    family.limit = limit;
                    family.timeout = timeout;
                }
                family.instances.push_back(pair);
                auto sp = std::make_shared<ServerPipe>(pair, 0);
                sp->options = options;
                sp->read_message = read_message;
                u64 id = ss.add_object(sp);
                ss.acquire(conn.pid, id);
                int sendfd = ::fcntl(pair->fd[0], F_DUPFD_CLOEXEC, 0);
                if (sendfd < 0) {
                    ss.release(conn.pid, id);
                    reply_status(conn, st::NO_MEMORY);
                    break;
                }
                family.notify();
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(id);
                o.wstr(name);
                o.w8(message);
                reply(conn, o, sendfd);
                ::close(sendfd);
                break;
            }
            case Op::WaitPipe:
            case Op::OpenPipe: {
                std::u16string name = in.rstr();
                u32 options = op == Op::OpenPipe ? in.r32() : 0;
                close_in_fd();
                if (!in.ok || conn.pid == 0) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                auto it = ss.pipes.find(upcase(name));
                if (it == ss.pipes.end()) {
                    reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                    break;
                }
                auto& family = it->second;
                auto& instances = family.instances;
                auto free = std::find_if(instances.begin(), instances.end(), [](const auto& p) {
                    return !p->connected && p->fd[1] >= 0;
                });
                if (op == Op::WaitPipe) {
                    if (free != instances.end()) {
                        reply_status(conn, st::SUCCESS);
                        break;
                    }
                    if (family.available < 0) family.available = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
                    if (family.available < 0) {
                        reply_status(conn, st::NO_MEMORY);
                        break;
                    }
                    BufOut o;
                    o.w32(st::PENDING);
                    o.w64(family.timeout);
                    reply(conn, o, family.available);
                    break;
                }
                if (free == instances.end()) {
                    reply_status(conn, st::PIPE_BUSY);
                    break;
                }
                auto pair = *free;
                auto sp = std::make_shared<ServerPipe>(pair, 1);
                sp->options = options;
                u64 id = ss.add_object(sp);
                ss.acquire(conn.pid, id);
                int sendfd = ::fcntl(pair->fd[1], F_DUPFD_CLOEXEC, 0);
                if (sendfd < 0) {
                    ss.release(conn.pid, id);
                    reply_status(conn, st::NO_MEMORY);
                    break;
                }
                pair->connected = true;
                if (pair->listener >= 0) {
                    while (::eventfd_write(pair->listener, 1) < 0 && errno == EINTR) {}
                    ::close(pair->listener);
                    pair->listener = -1;
                }
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(id);
                o.wstr(pair->name);
                o.w8(pair->message);
                reply(conn, o, sendfd);
                ::close(sendfd);
                break;
            }
            default: {
                close_in_fd();
                reply_status(conn, st::NOT_IMPLEMENTED);
                break;
            }
        }
    }

    void cleanup_process(ProcState& ps) {
        u64 pid = ps.proc->pid;
        if (!ps.exited) {
            for (auto& [tid, t] : ps.threads) {
                if (!t->exited) {
                    t->exited = true;
                    t->exit_status = st::ACCESS_VIOLATION;
                    signal_exit(*t);
                }
                abandon_mutants(tid);
            }
            ps.exited = true;
            ps.proc->exit_status = st::ACCESS_VIOLATION;
            signal_ready(ps);
        }
        close_all_pidfds(ps);
        close_fd(ps.ready_fd);
        ps.transfers.clear();
        ps.inherited.clear();
        ps.remote_allocs.clear();
        // Release mappings, locks and pipes before waking process waiters.
        // Dropping the implicit reference may erase ps itself.
        auto proc = ps.proc;
        Session::ExitIo io;
        ss.release_all(pid, stats ? &io : nullptr);
        if (stats) sample_retention(pid, io);
        signal_exit(*proc);
    }

    void close_conn(int fd) {
        auto it = ss.conns.find(fd);
        if (it == ss.conns.end()) return;
        std::unique_ptr<Conn> conn = std::move(it->second);
        ss.conns.erase(it);
        close_fd(conn->fd);
        if (conn->thread && conn->thread->alert_fd >= 0) {
            std::erase_if(ss.timer_apcs, [&](const auto& item) {
                if (item.second.thread != conn->thread.get()) return false;
                ss.timers.erase(item.first);
                return true;
            });
            close_fd(conn->thread->alert_fd);
        }
        if (conn->pid) {
            auto pit = ss.procs.find(conn->pid);
            if (pit != ss.procs.end()) {
                ProcState& ps = *pit->second;
                if (conn->thread && !ps.exited)
                    mark_thread_exited_locked(ps, conn->thread, st::ACCESS_VIOLATION);
                close_thread_pidfd(ps, conn->tid);
                if (conn->thread) {
                    auto gate = ps.thread_gates.extract(conn->tid);
                    if (gate) {
                        ::close(gate.mapped().fd);
                        ::munmap(gate.mapped().page, 0x1000);
                    }
                    ss.release(conn->pid, ps.thread_objs.at(conn->tid));
                }
                ps.conns.erase(conn.get());
                if (ps.conns.empty()) cleanup_process(ps);
            }
        }
    }

    void reap_dead() {
        std::vector<int> dead;
        for (auto& [fd, c] : ss.conns)
            if (c->dead) dead.push_back(fd);
        for (int fd : dead) close_conn(fd);
    }

    void handle_pidfd(int fd) {
        for (auto& [pid, psp] : ss.procs) {
            ProcState& ps = *psp;
            if (ps.proc_pidfd == fd) {
                close_fd(ps.proc_pidfd);
                for (auto& [tid, t] : ps.threads) {
                    if (!t->exited) {
                        t->exited = true;
                        t->exit_status = st::ACCESS_VIOLATION;
                        signal_exit(*t);
                    }
                    abandon_mutants(tid);
                }
                if (!ps.exited) {
                    ps.exited = true;
                    ps.proc->exit_status = st::ACCESS_VIOLATION;
                }
                signal_ready(ps);
                close_all_pidfds(ps);
                return;
            }
            auto it = ps.thread_pidfds.begin();
            for (; it != ps.thread_pidfds.end(); ++it)
                if (it->second == fd) break;
            if (it == ps.thread_pidfds.end()) continue;
            u64 tid = it->first;
            close_fd(it->second);
            ps.thread_pidfds.erase(it);
            auto tit = ps.threads.find(tid);
            if (tit != ps.threads.end()) {
                mark_thread_exited_locked(ps, tit->second, st::ACCESS_VIOLATION);
            }
            return;
        }
    }
};

}  // namespace

int run_server(const std::string& socket_path) {
    signal(SIGPIPE, SIG_IGN);

    if (socket_path.size() + 1 > sizeof(sockaddr_un::sun_path)) return 2;
    int lfd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (lfd < 0) return 1;

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, socket_path.c_str(), socket_path.size() + 1);
    socklen_t addrlen = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + socket_path.size() + 1);

    // If another server already owns the socket, stay out of the way.
    struct stat st{};
    if (::stat(socket_path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode)) {
        int probe = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (probe >= 0) {
            if (::connect(probe, reinterpret_cast<sockaddr*>(&addr), addrlen) == 0) {
                ::close(probe);
                ::close(lfd);
                return 0;
            }
            ::close(probe);
        }
        ::unlink(socket_path.c_str());
    }
    if (::bind(lfd, reinterpret_cast<sockaddr*>(&addr), addrlen) != 0) {
        ::close(lfd);
        return 1;
    }
    ::chmod(socket_path.c_str(), 0600);
    if (::listen(lfd, 64) != 0) {
        ::close(lfd);
        ::unlink(socket_path.c_str());
        return 1;
    }

    g_verbose = 0;
    auto* srv = new Server();
    srv->epoll_fd = ::epoll_create1(EPOLL_CLOEXEC);
    srv->timer_fd = ::timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
    if (srv->epoll_fd < 0 || srv->timer_fd < 0) {
        delete srv;
        ::close(lfd);
        ::unlink(socket_path.c_str());
        return 1;
    }
    srv->init_namespace();
    srv->watch_fd(lfd);
    srv->watch_fd(srv->timer_fd);

    auto arm_timer = [&](Clock::time_point wake) {
        itimerspec its{};
        if (wake != Clock::time_point::max()) {
            auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(wake - Clock::now()).count();
            if (ns < 1) ns = 1;
            its.it_value.tv_sec = static_cast<time_t>(ns / 1000000000LL);
            its.it_value.tv_nsec = static_cast<long>(ns % 1000000000LL);
        }
        ::timerfd_settime(srv->timer_fd, 0, &its, nullptr);
    };

    auto started = Clock::now();
    auto had_client = false;
    Clock::time_point idle_since;
    for (;;) {
        auto now = Clock::now();
        Clock::time_point next_wake = srv->ss.expire_timers(now);
        if (srv->ss.conns.empty()) {
            if (had_client) {
                if (idle_since == Clock::time_point{}) idle_since = now;
                next_wake = std::min(next_wake, idle_since + std::chrono::milliseconds(300));
            } else {
                next_wake = std::min(next_wake, started + std::chrono::seconds(5));
            }
        } else {
            idle_since = Clock::time_point{};
        }
        arm_timer(next_wake);

        epoll_event events[64];
        int n = ::epoll_wait(srv->epoll_fd, events, 64, -1);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < n; ++i) {
            int fd = events[i].data.fd;
            if (fd == lfd) {
                int cfd = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
                if (cfd >= 0) {
                    auto c = std::make_unique<Conn>();
                    c->fd = cfd;
                    srv->watch_fd(cfd);
                    srv->ss.conns[cfd] = std::move(c);
                }
                continue;
            }
            if (fd == srv->timer_fd) {
                u64 expirations = 0;
                ssize_t r = ::read(fd, &expirations, sizeof(expirations));
                (void)r;
                continue;
            }
            auto it = srv->ss.conns.find(fd);
            if (it == srv->ss.conns.end()) {
                srv->handle_pidfd(fd);
                continue;
            }
            Conn& conn = *it->second;
            if (events[i].events & (EPOLLHUP | EPOLLERR)) {
                srv->close_conn(fd);
                continue;
            }
            if (events[i].events & EPOLLIN) {
                Op op{};
                std::vector<u8> body;
                int in_fd = -1;
                if (!proto::recv_message(fd, op, body, in_fd)) {
                    if (in_fd >= 0) ::close(in_fd);
                    srv->close_conn(fd);
                    continue;
                }
                had_client = true;
                BufIn in(body);
                srv->handle(conn, op, in, in_fd);
                if (conn.dead) {
                    srv->close_conn(fd);
                    continue;
                }
            }
        }
        srv->reap_dead();
        auto now2 = Clock::now();
        if (srv->ss.conns.empty()) {
            if (had_client) {
                if (idle_since == Clock::time_point{}) idle_since = now2;
                if (now2 - idle_since > std::chrono::milliseconds(300)) break;
            } else if (now2 - started > std::chrono::seconds(5)) {
                break;
            }
        } else {
            idle_since = Clock::time_point{};
        }
    }

    ::close(lfd);
    ::unlink(socket_path.c_str());
    delete srv;
    return 0;
}

}  // namespace nt
