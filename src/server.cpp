#include "server.hpp"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <climits>
#include <cstring>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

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
    bool wait_all = false;
    bool has_deadline = false;
    Clock::time_point deadline;
    bool notified = false;
    void wake() override { notified = true; }
};

struct ProcState {
    std::shared_ptr<Process> proc;
    u64 proc_obj = 0;
    u64 parent_pid = 0;
    u64 create_time = 0;
    u64 host_pid = 0;
    std::map<u64, std::shared_ptr<Thread>> threads;  // tid -> thread
    std::map<u64, u64> thread_objs;                   // tid -> object id
    std::set<Conn*> conns;
    bool exited = false;
};

struct Conn {
    int fd = -1;
    u64 pid = 0, tid = 0, host_pid = 0;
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

struct Server {
    Session ss;
    Kernel& k = kernel();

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
                p->image_path = image;
                p->command_line = cmdline;
                p->create_time = system_time_100ns();
                p->permanent = true;
                auto t = std::make_shared<Thread>();
                t->pid = p->pid;
                t->tid = k.alloc_thread_id();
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
                ps->threads[tid] = t;
                ps->thread_objs[tid] = thread_obj;
                ps->conns.insert(&conn);
                ss.procs[pid] = std::move(ps);
                conn.pid = pid;
                conn.tid = tid;
                conn.host_pid = host_pid;
                conn.thread = t;
                ss.acquire(pid, proc_obj);
                ss.acquire(pid, thread_obj);
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(pid);
                o.w64(tid);
                o.w64(proc_obj);
                o.w64(thread_obj);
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
                reply(conn, o);
                break;
            }
            case Op::OpenThread: {
                u64 pid = in.r64();
                u64 tid = in.r64();
                close_in_fd();
                auto it = ss.procs.find(pid);
                if (!in.ok || it == ss.procs.end() || conn.pid == 0) {
                    reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                    break;
                }
                ProcState& ps = *it->second;
                auto tit = ps.threads.find(tid);
                if (tit == ps.threads.end()) {
                    reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                    break;
                }
                u64 objid = ps.thread_objs[tid];
                ss.acquire(conn.pid, objid);
                BufOut o;
                o.w32(st::SUCCESS);
                o.w64(objid);
                o.w64(pid);
                o.w64(tid);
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
                auto pit = ss.procs.find(th->pid);
                bool last = true;
                {
                    std::lock_guard lk(k.wait_mutex());
                    if (!th->exited) {
                        th->exited = true;
                        th->exit_status = status;
                        k.wake_locked(*th);
                    }
                    if (pit != ss.procs.end()) {
                        ProcState& ps = *pit->second;
                        last = true;
                        for (auto& [tid, t] : ps.threads)
                            if (!t->exited) {
                                last = false;
                                break;
                            }
                        if (last && !ps.exited) {
                            ps.exited = true;
                            ps.proc->exit_status = status;
                            k.wake_locked(*ps.proc);
                        }
                    }
                }
                BufOut o;
                o.w32(st::SUCCESS);
                o.w8(last ? 1 : 0);
                reply(conn, o);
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
                {
                    std::lock_guard lk(k.wait_mutex());
                    for (auto& [tid, t] : ps.threads) {
                        if (!t->exited) {
                            t->exited = true;
                            t->exit_status = status;
                            k.wake_locked(*t);
                        }
                    }
                    if (!ps.exited) {
                        ps.exited = true;
                        ps.proc->exit_status = status;
                        k.wake_locked(*ps.proc);
                    }
                }
                reply_status(conn, st::SUCCESS);
                if (remote && ps.host_pid) ::kill(static_cast<pid_t>(ps.host_pid), SIGKILL);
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
                BufOut o;
                o.w32(st::SUCCESS);
                o.w32(proc->exit_status.load());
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

    void check_waits() {
        for (auto& [fd, connp] : ss.conns) {
            Conn& conn = *connp;
            if (!conn.wait) continue;
            ServerWaiter& w = *conn.wait;
            bool due = w.has_deadline && Clock::now() >= w.deadline;
            if (!w.notified && !due) continue;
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
                    continue;
                }
                for (auto& o : w.objs) {
                    auto& ws = o->waiters;
                    ws.erase(std::remove(ws.begin(), ws.end(), &w), ws.end());
                }
                finished = std::move(conn.wait);
            }
            if (done) reply_status(conn, result);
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
            }
            ps.exited = true;
            ps.proc->exit_status = st::ACCESS_VIOLATION;
            k.wake_locked(*ps.proc);
        }
        ss.release_all(pid);
    }

    void close_conn(int fd) {
        auto it = ss.conns.find(fd);
        if (it == ss.conns.end()) return;
        std::unique_ptr<Conn> conn = std::move(it->second);
        ss.conns.erase(it);
        if (conn->wait) {
            std::lock_guard lk(k.wait_mutex());
            for (auto& o : conn->wait->objs) {
                auto& ws = o->waiters;
                ws.erase(std::remove(ws.begin(), ws.end(), conn->wait.get()), ws.end());
            }
            conn->wait.reset();
        }
        if (conn->fd >= 0) ::close(conn->fd);
        if (conn->pid) {
            auto pit = ss.procs.find(conn->pid);
            if (pit != ss.procs.end()) {
                ProcState& ps = *pit->second;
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
    srv->init_namespace();

    auto started = Clock::now();
    auto had_client = false;
    Clock::time_point idle_since;
    for (;;) {
        std::vector<pollfd> pfds;
        pfds.reserve(1 + srv->ss.conns.size());
        pfds.push_back({lfd, POLLIN, 0});
        for (auto& [fd, c] : srv->ss.conns) pfds.push_back({fd, POLLIN, 0});

        int timeout_ms = 1000;
        auto now = Clock::now();
        for (auto& [fd, c] : srv->ss.conns) {
            if (c->wait && c->wait->has_deadline) {
                auto diff = std::chrono::duration_cast<std::chrono::milliseconds>(c->wait->deadline - now).count();
                if (diff < 0) diff = 0;
                if (diff < timeout_ms) timeout_ms = static_cast<int>(diff);
            }
        }
        if (had_client && srv->ss.conns.empty() && timeout_ms > 25) timeout_ms = 25;
        int pr = ::poll(pfds.data(), pfds.size(), timeout_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[0].revents & POLLIN) {
            int cfd = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
            if (cfd >= 0) {
                auto c = std::make_unique<Conn>();
                c->fd = cfd;
                srv->ss.conns[cfd] = std::move(c);
            }
        }
        for (size_t i = 1; i < pfds.size(); ++i) {
            if (!pfds[i].revents) continue;
            int fd = pfds[i].fd;
            auto it = srv->ss.conns.find(fd);
            if (it == srv->ss.conns.end()) continue;
            Conn& conn = *it->second;
            if (pfds[i].revents & (POLLHUP | POLLERR)) {
                srv->close_conn(fd);
                continue;
            }
            if (pfds[i].revents & POLLIN) {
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
        srv->check_waits();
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
