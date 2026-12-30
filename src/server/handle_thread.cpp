#include "server_internal.hpp"

namespace nt::server {

void Server::handle_thread(Conn& conn, Op op, BufIn& in, int in_fd) {
    NTSTATUS s;
    auto close_in_fd = [&] {
        if (in_fd >= 0) {
            ::close(in_fd);
            in_fd = -1;
        }
    };
    switch (op) {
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
            if (ps.draining || ps.exited) {
                reply_status(conn, st::PROCESS_IS_TERMINATING);
                break;
            }
            auto t = std::make_shared<Thread>();
            t->desktop = ps.default_desktop;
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
        default: {
            close_in_fd();
            reply_status(conn, st::NOT_IMPLEMENTED);
            break;
        }
    }
}

}  // namespace nt::server
