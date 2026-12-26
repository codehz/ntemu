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

#include <algorithm>
#include <chrono>
#include <cerrno>
#include <climits>
#include <cstring>
#include <cstdio>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif

#include "boot.hpp"
#include "kernel.hpp"
#include "log.hpp"
#include "protocol.hpp"

namespace nt {
namespace {

using Clock = std::chrono::steady_clock;
using proto::BufIn;
using proto::BufOut;
using proto::Op;

struct Conn;

struct ServerWaiter : Waiter {
    Conn* conn = nullptr;
    std::vector<std::shared_ptr<Object>> objs;
    std::vector<ServerWaiter*>* queue = nullptr;
    bool wait_all = false;
    bool has_deadline = false;
    Clock::time_point deadline;
    bool notified = false;
    bool queued = false;
    void wake() override {
        notified = true;
        if (!queued && queue) {
            queued = true;
            queue->push_back(this);
        }
    }
};

using FileId = std::pair<u64, u64>;

struct FileGroup {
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
    bool ready = false;
    int ready_fd = -1;
    int proc_pidfd = -1;
    u64 boot_pp = 0;
    std::vector<InheritedHandle> inherited;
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
    std::unique_ptr<ServerWaiter> wait;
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

struct Session {
    std::map<u64, std::shared_ptr<Object>> objects;
    std::map<Object*, u64> obj_ids;
    std::map<u64, u32> total_refs;
    std::map<u64, std::map<u64, u32>> user_refs;  // pid -> objid -> count
    std::map<u64, std::unique_ptr<ProcState>> procs;
    std::map<int, std::unique_ptr<Conn>> conns;
    std::map<FileId, FileGroup> file_groups;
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
        }
        obj_ids.erase(it->second.get());
        objects.erase(it);
        // The namespace holds a weak reference for ephemeral objects, so the name
        // expires together with the object.
    }

    void release(u64 pid, u64 objid) {
        auto pit = user_refs.find(pid);
        if (pit != user_refs.end()) {
            auto oit = pit->second.find(objid);
            if (oit != pit->second.end()) {
                if (--oit->second == 0) pit->second.erase(oit);
            }
        }
        auto tit = total_refs.find(objid);
        if (tit == total_refs.end()) return;
        if (tit->second > 0) --tit->second;
        if (tit->second == 0) drop_if_unused(objid);
    }

    void release_all(u64 pid) {
        auto pit = user_refs.find(pid);
        if (pit == user_refs.end()) return;
        std::vector<std::pair<u64, u32>> held(pit->second.begin(), pit->second.end());
        user_refs.erase(pit);
        for (auto& [id, count] : held) {
            auto tit = total_refs.find(id);
            if (tit == total_refs.end()) continue;
            if (tit->second > count) tit->second -= count;
            else tit->second = 0;
            if (tit->second == 0) drop_if_unused(id);
        }
    }
};

struct WaitTimeout {
    bool immediate = false;
    bool infinite = true;
    Clock::time_point deadline;
};

WaitTimeout parse_timeout(bool has, i64 raw) {
    WaitTimeout t;
    if (!has) return t;
    if (raw == 0) {
        t.immediate = true;
        t.infinite = false;
        return t;
    }
    i64 rel = raw;
    if (raw > 0) {  // absolute NT time, 100ns since 1601
        i64 rem = raw - static_cast<i64>(system_time_100ns());
        if (rem <= 0) {
            t.immediate = true;
            t.infinite = false;
            return t;
        }
        rel = -rem;
    }
    constexpr u64 kMaxDur = 86400ull * 10000000ull;  // 24h in 100ns units
    u64 dur = rel == INT64_MIN ? kMaxDur : static_cast<u64>(-rel);
    if (dur > kMaxDur) dur = kMaxDur;
    t.infinite = false;
    t.immediate = false;
    t.deadline = Clock::now() + std::chrono::duration_cast<Clock::duration>(std::chrono::nanoseconds(dur * 100));
    return t;
}

bool eval_wait_locked(const std::vector<std::shared_ptr<Object>>& objs, bool wait_all, Thread* self, NTSTATUS& result) {
    bool any = false, all = true;
    for (auto& o : objs) {
        bool sig = o->waitable() && o->signaled(self);
        any |= sig;
        all &= sig;
    }
    if (wait_all) {
        if (!all) return false;
        for (auto& o : objs) o->consume(self);
        result = st::SUCCESS;
        return true;
    }
    if (!any) return false;
    for (u32 i = 0; i < objs.size(); ++i) {
        if (!objs[i]->waitable() || !objs[i]->signaled(self)) continue;
        objs[i]->consume(self);
        result = i;  // STATUS_WAIT_0 + index
        return true;
    }
    return false;
}

static u64 make_token() {
    u64 v = 0;
    if (::getrandom(&v, sizeof(v), 0) != static_cast<ssize_t>(sizeof(v))) v = 0;
    if (!v) v = system_time_100ns() ^ (static_cast<u64>(::getpid()) << 32) ^ 0x9E3779B97F4A7C15ull;
    return v ? v : 1;
}


static bool requests_read(u32 access) {
    return (access & (0x1u | 0x8u | 0x20u | 0x80000000u | 0x10000000u)) != 0;
}
static bool requests_write(u32 access) {
    return (access & (0x2u | 0x4u | 0x10u | 0x40000000u | 0x10000000u)) != 0;
}
static bool requests_delete(u32 access) { return (access & (0x10000u | 0x10000000u)) != 0; }

static bool share_conflict(u32 old_access, u32 old_share, u32 new_access, u32 new_share) {
    constexpr u32 kRead = 1, kWrite = 2, kDelete = 4;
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
    std::vector<ServerWaiter*> ready_waits;

    ~Server() {
        if (epoll_fd >= 0) ::close(epoll_fd);
        if (timer_fd >= 0) ::close(timer_fd);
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

    void abandon_mutants_locked(u64 tid) {
        for (auto& [id, o] : ss.objects) {
            if (o->type != ObjType::Mutant) continue;
            auto m = std::static_pointer_cast<Mutant>(o);
            if (m->owner != tid) continue;
            m->owner = 0;
            m->recursion = 0;
            k.wake_locked(*m);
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
            th->exited = true;
            th->exit_status = status;
            k.wake_locked(*th);
            abandon_mutants_locked(th->tid);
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
            k.wake_locked(*ps.proc);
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
                p->permanent = true;
                auto t = std::make_shared<Thread>();
                t->pid = p->pid;
                t->tid = k.alloc_thread_id();
                t->create_time = p->create_time;
                t->permanent = true;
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
                bool last = false;
                {
                    std::lock_guard lk(k.wait_mutex());
                    last = last_thread_of(ps, *tit->second);
                }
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
                    std::lock_guard lk(k.wait_mutex());
                    auto pit = ss.procs.find(th->pid);
                    if (pit != ss.procs.end()) {
                        ProcState& ps = *pit->second;
                        auto pfit = ps.thread_pidfds.find(th->tid);
                        if (pfit != ps.thread_pidfds.end()) target_pidfd = pfit->second;
                        proc_pidfd = ps.proc_pidfd;
                        last = mark_thread_exited_locked(ps, th, status);
                        remote = conn.pid != ps.proc->pid;
                        host_pid = ps.host_pid;
                        for (Conn* c : ps.conns) {
                            if (c->tid == th->tid) {
                                target_host_tid = c->host_tid;
                                break;
                            }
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
                    std::lock_guard lk(k.wait_mutex());
                    for (auto& [tid, t] : ps.threads) {
                        if (!t->exited) {
                            t->exited = true;
                            t->exit_status = status;
                            k.wake_locked(*t);
                        }
                        abandon_mutants_locked(tid);
                    }
                    if (!ps.exited) {
                        ps.exited = true;
                        ps.proc->exit_status = status;
                        k.wake_locked(*ps.proc);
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
            case Op::CreateThread: {
                u64 proc_objid = in.r64();
                u64 start = in.r64();
                u64 param = in.r64();
                u32 flags = in.r32();
                close_in_fd();
                if (!in.ok || conn.pid == 0 || conn.tid == 0) {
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
                t->permanent = true;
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
                bool last = false;
                {
                    std::lock_guard lk(k.wait_mutex());
                    auto pit = ss.procs.find(th->pid);
                    if (pit != ss.procs.end()) last = last_thread_of(*pit->second, *th);
                }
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
                    inh.push_back(h);
                }
                close_in_fd();
                if (!in.ok || conn.pid == 0 || image.empty()) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                bool refs_ok = true;
                for (auto& h : inh) {
                    if (!h.objid || !ss.holds_ref(conn.pid, h.objid) || !ss.find_object(h.objid)) {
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
                p->permanent = true;
                auto t = std::make_shared<Thread>();
                t->pid = p->pid;
                t->tid = k.alloc_thread_id();
                t->create_time = p->create_time;
                t->suspended.store((flags & 0x200u) != 0);
                t->permanent = true;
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
                ps->ready_fd = ready_fd;
                ps->inherited = inh;
                ps->threads[tid] = t;
                ps->thread_objs[tid] = thread_obj;
                ss.procs[pid] = std::move(ps);
                create_gate(*ss.procs[pid], tid, (flags & 0x200u) != 0);
                u64 auth = ss.procs[pid]->auth;
                ss.acquire(pid, proc_obj);
                ss.acquire(pid, thread_obj);
                ss.acquire(conn.pid, proc_obj);
                ss.acquire(conn.pid, thread_obj);
                for (auto& h : inh) ss.acquire(pid, h.objid);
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
                }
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
                    case ObjType::Event: {
                        auto e = std::static_pointer_cast<Event>(obj);
                        aux = (e->manual ? 1u : 0u) | (e->state ? 2u : 0u);
                        break;
                    }
                    case ObjType::Mutant: {
                        auto m = std::static_pointer_cast<Mutant>(obj);
                        v[0] = m->owner;
                        v[1] = m->recursion;
                        break;
                    }
                    case ObjType::Semaphore: {
                        auto sem = std::static_pointer_cast<Semaphore>(obj);
                        v[0] = static_cast<u64>(sem->count);
                        v[1] = static_cast<u64>(sem->maximum);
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
                auto ev = std::make_shared<Event>(manual, initial);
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
            case Op::SetEvent: {
                u64 id = in.r64();
                close_in_fd();
                auto obj = lookup_held(conn, id, ObjType::Event, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                bool prev;
                {
                    std::lock_guard lk(k.wait_mutex());
                    auto ev = std::static_pointer_cast<Event>(obj);
                    prev = ev->state;
                    ev->state = true;
                    k.wake_locked(*ev);
                }
                BufOut o;
                o.w32(st::SUCCESS);
                o.w32(prev ? 1 : 0);
                reply(conn, o);
                break;
            }
            case Op::ClearEvent: {
                u64 id = in.r64();
                close_in_fd();
                auto obj = lookup_held(conn, id, ObjType::Event, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                bool prev;
                {
                    std::lock_guard lk(k.wait_mutex());
                    auto ev = std::static_pointer_cast<Event>(obj);
                    prev = ev->state;
                    ev->state = false;
                }
                BufOut o;
                o.w32(st::SUCCESS);
                o.w32(prev ? 1 : 0);
                reply(conn, o);
                break;
            }
            case Op::PulseEvent: {
                u64 id = in.r64();
                close_in_fd();
                auto obj = lookup_held(conn, id, ObjType::Event, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                bool prev;
                {
                    std::lock_guard lk(k.wait_mutex());
                    auto ev = std::static_pointer_cast<Event>(obj);
                    prev = ev->state;
                    ev->state = true;
                    k.wake_locked(*ev);
                    ev->state = false;
                }
                BufOut o;
                o.w32(st::SUCCESS);
                o.w32(prev ? 1 : 0);
                reply(conn, o);
                break;
            }
            case Op::QueryEvent: {
                u64 id = in.r64();
                close_in_fd();
                auto obj = lookup_held(conn, id, ObjType::Event, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                bool manual, state;
                {
                    std::lock_guard lk(k.wait_mutex());
                    auto ev = std::static_pointer_cast<Event>(obj);
                    manual = ev->manual;
                    state = ev->state;
                }
                BufOut o;
                o.w32(st::SUCCESS);
                o.w32(manual ? 1 : 0);
                o.w32(state ? 1 : 0);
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
                auto m = std::make_shared<Mutant>(false);
                if (initial) {
                    m->owner = conn.tid;
                    m->recursion = 1;
                }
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
            case Op::ReleaseMutant: {
                u64 id = in.r64();
                close_in_fd();
                auto obj = lookup_held(conn, id, ObjType::Mutant, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                std::lock_guard lk(k.wait_mutex());
                auto m = std::static_pointer_cast<Mutant>(obj);
                if (m->owner != conn.tid) {
                    reply_status(conn, st::MUTANT_NOT_OWNED);
                    break;
                }
                u32 prev = m->recursion;
                if (--m->recursion == 0) {
                    m->owner = 0;
                    k.wake_locked(*m);
                }
                BufOut o;
                o.w32(st::SUCCESS);
                o.w32(prev);
                reply(conn, o);
                break;
            }
            case Op::QueryMutant: {
                u64 id = in.r64();
                close_in_fd();
                auto obj = lookup_held(conn, id, ObjType::Mutant, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                u32 rec;
                {
                    std::lock_guard lk(k.wait_mutex());
                    rec = std::static_pointer_cast<Mutant>(obj)->recursion;
                }
                BufOut o;
                o.w32(st::SUCCESS);
                o.w32(rec);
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
                auto sem = std::make_shared<Semaphore>(initial, maximum);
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
            case Op::ReleaseSemaphore: {
                u64 id = in.r64();
                i32 count = in.ri32();
                close_in_fd();
                auto obj = lookup_held(conn, id, ObjType::Semaphore, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                std::lock_guard lk(k.wait_mutex());
                auto sem = std::static_pointer_cast<Semaphore>(obj);
                if (count <= 0 || sem->count + count > sem->maximum) {
                    reply_status(conn, st::SEMAPHORE_LIMIT_EXCEEDED);
                    break;
                }
                i32 prev = sem->count;
                sem->count += count;
                k.wake_locked(*sem);
                BufOut o;
                o.w32(st::SUCCESS);
                o.wi32(prev);
                reply(conn, o);
                break;
            }
            case Op::QuerySemaphore: {
                u64 id = in.r64();
                close_in_fd();
                auto obj = lookup_held(conn, id, ObjType::Semaphore, s);
                if (!obj) {
                    reply_status(conn, s);
                    break;
                }
                i32 count, maximum;
                {
                    std::lock_guard lk(k.wait_mutex());
                    auto sem = std::static_pointer_cast<Semaphore>(obj);
                    count = sem->count;
                    maximum = sem->maximum;
                }
                BufOut o;
                o.w32(st::SUCCESS);
                o.wi32(count);
                o.wi32(maximum);
                reply(conn, o);
                break;
            }
            case Op::Wait: {
                u32 count = in.r32();
                bool wait_all = in.r8() != 0;
                bool has_timeout = in.r8() != 0;
                i64 raw_timeout = in.ri64();
                std::vector<u64> ids(count);
                for (u32 i = 0; i < count; ++i) ids[i] = in.r64();
                close_in_fd();
                if (!in.ok || count == 0 || conn.pid == 0 || conn.tid == 0) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                std::vector<std::shared_ptr<Object>> objs;
                objs.reserve(count);
                NTSTATUS err = st::SUCCESS;
                for (u64 id : ids) {
                    if (!ss.holds_ref(conn.pid, id)) {
                        err = st::INVALID_HANDLE;
                        break;
                    }
                    auto o = ss.find_object(id);
                    if (!o) {
                        err = st::INVALID_HANDLE;
                        break;
                    }
                    if (!o->waitable()) {
                        err = st::UNSUCCESSFUL;
                        break;
                    }
                    objs.push_back(std::move(o));
                }
                if (err != st::SUCCESS) {
                    reply_status(conn, err);
                    break;
                }
                WaitTimeout to = parse_timeout(has_timeout, raw_timeout);
                bool done = false;
                NTSTATUS result = st::TIMEOUT;
                {
                    std::lock_guard lk(k.wait_mutex());
                    done = eval_wait_locked(objs, wait_all, conn.thread.get(), result);
                    if (!done) {
                        if (to.immediate || (!to.infinite && to.deadline <= Clock::now())) {
                            result = st::TIMEOUT;
                            done = true;
                        } else {
                            auto w = std::make_unique<ServerWaiter>();
                            w->conn = &conn;
                            w->queue = &ready_waits;
                            w->objs = objs;
                            w->wait_all = wait_all;
                            w->has_deadline = !to.infinite;
                            w->deadline = to.deadline;
                            for (auto& o : objs) o->waiters.push_back(w.get());
                            conn.wait = std::move(w);
                        }
                    }
                }
                if (done) reply_status(conn, result);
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
            default: {
                close_in_fd();
                reply_status(conn, st::NOT_IMPLEMENTED);
                break;
            }
        }
    }

    void complete_wait(Conn& conn, ServerWaiter& w, bool due) {
        bool done = false;
        NTSTATUS result = st::TIMEOUT;
        std::unique_ptr<ServerWaiter> finished;
        {
            std::lock_guard lk(k.wait_mutex());
            if (eval_wait_locked(w.objs, w.wait_all, conn.thread.get(), result)) {
                done = true;
            } else if (due) {
                result = st::TIMEOUT;
                done = true;
            } else {
                w.notified = false;
                return;
            }
            for (auto& o : w.objs) {
                auto& ws = o->waiters;
                ws.erase(std::remove(ws.begin(), ws.end(), &w), ws.end());
            }
            finished = std::move(conn.wait);
        }
        if (done) reply_status(conn, result);
    }

    void check_waits(bool check_deadlines) {
        std::vector<ServerWaiter*> ready;
        ready.swap(ready_waits);
        for (ServerWaiter* p : ready) {
            if (!p || !p->conn) continue;
            Conn& conn = *p->conn;
            if (conn.wait.get() != p) continue;
            p->queued = false;
            bool due = p->has_deadline && Clock::now() >= p->deadline;
            if (!p->notified && !due) continue;
            complete_wait(conn, *p, due);
        }
        if (!check_deadlines) return;
        auto now = Clock::now();
        for (auto& [fd, connp] : ss.conns) {
            Conn& conn = *connp;
            if (!conn.wait) continue;
            ServerWaiter& w = *conn.wait;
            if (w.has_deadline && w.deadline <= now) complete_wait(conn, w, true);
        }
    }

    void cleanup_process(ProcState& ps) {
        u64 pid = ps.proc->pid;
        if (!ps.exited) {
            std::lock_guard lk(k.wait_mutex());
            for (auto& [tid, t] : ps.threads) {
                if (!t->exited) {
                    t->exited = true;
                    t->exit_status = st::ACCESS_VIOLATION;
                    k.wake_locked(*t);
                }
                abandon_mutants_locked(tid);
            }
            ps.exited = true;
            ps.proc->exit_status = st::ACCESS_VIOLATION;
            k.wake_locked(*ps.proc);
            signal_ready(ps);
        }
        close_all_pidfds(ps);
        ss.release_all(pid);
    }

    void close_conn(int fd) {
        auto it = ss.conns.find(fd);
        if (it == ss.conns.end()) return;
        std::unique_ptr<Conn> conn = std::move(it->second);
        ss.conns.erase(it);
        if (conn->wait) {
            {
                std::lock_guard lk(k.wait_mutex());
                for (auto& o : conn->wait->objs) {
                    auto& ws = o->waiters;
                    ws.erase(std::remove(ws.begin(), ws.end(), conn->wait.get()), ws.end());
                }
            }
            if (conn->wait->queued) {
                ServerWaiter* w = conn->wait.get();
                ready_waits.erase(std::remove(ready_waits.begin(), ready_waits.end(), w), ready_waits.end());
                w->queued = false;
            }
            conn->wait.reset();
        }
        close_fd(conn->fd);
        if (conn->pid) {
            auto pit = ss.procs.find(conn->pid);
            if (pit != ss.procs.end()) {
                ProcState& ps = *pit->second;
                if (conn->thread && !ps.exited) {
                    std::lock_guard lk(k.wait_mutex());
                    if (!conn->thread->exited) {
                        conn->thread->exited = true;
                        conn->thread->exit_status = st::ACCESS_VIOLATION;
                        k.wake_locked(*conn->thread);
                        abandon_mutants_locked(conn->tid);
                    }
                    bool live = false;
                    for (auto& [tid, t] : ps.threads)
                        if (!t->exited) {
                            live = true;
                            break;
                        }
                    if (!live && !ps.exited) {
                        ps.exited = true;
                        ps.proc->exit_status = st::ACCESS_VIOLATION;
                        k.wake_locked(*ps.proc);
                        signal_ready(ps);
                    }
                }
                close_thread_pidfd(ps, conn->tid);
                if (ps.conns.empty()) close_all_pidfds(ps);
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
                {
                    std::lock_guard lk(k.wait_mutex());
                    for (auto& [tid, t] : ps.threads) {
                        if (!t->exited) {
                            t->exited = true;
                            t->exit_status = st::ACCESS_VIOLATION;
                            k.wake_locked(*t);
                        }
                        abandon_mutants_locked(tid);
                    }
                    if (!ps.exited) {
                        ps.exited = true;
                        ps.proc->exit_status = st::ACCESS_VIOLATION;
                        k.wake_locked(*ps.proc);
                    }
                    signal_ready(ps);
                }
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
                std::lock_guard lk(k.wait_mutex());
                if (!tit->second->exited) mark_thread_exited_locked(ps, tit->second, st::ACCESS_VIOLATION);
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
        Clock::time_point next_wake = Clock::time_point::max();
        for (auto& [fd, c] : srv->ss.conns) {
            if (c->wait && c->wait->has_deadline) next_wake = std::min(next_wake, c->wait->deadline);
        }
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
        bool timer_fired = false;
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
                timer_fired = true;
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
        srv->check_waits(timer_fired);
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
