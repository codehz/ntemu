#include "server_internal.hpp"

namespace nt::server {
bool KernelState::request_exit(ProcState& ps, u32 status, bool kill_host) {
    if (ps.exited || ps.draining) return false;
    ps.draining = true;
    ps.requested_status = status;
    if (kill_host && ps.host_pid) {
        if (ps.proc_pidfd >= 0) ::syscall(SYS_pidfd_send_signal, ps.proc_pidfd, SIGKILL, nullptr, 0);
        else ::kill(static_cast<pid_t>(ps.host_pid), SIGKILL);
    }
    return true;
}

void KernelState::terminate_job(ServerJob& job, u32 status) {
    for (u64 pid : job.members) {
        auto& ps = *procs.at(pid);
        if (!request_exit(ps, status, true)) continue;
        // Before AttachProcess there is no connection whose close will reap this member.
        if (!ps.host_pid) aborted_starts.push_back(pid);
    }
}

// The reactor serializes admission across every member of a nested job chain.
void Server::handle_job_memory(Conn& conn, BufIn& in) {
    u64 bytes = in.r64();
    u32 release = in.r32();
    if (!in.ok || !conn.pid || !bytes || bytes % kPage || release > 1)
        return reply_status(conn, st::INVALID_PARAMETER);
    auto& ps = *ss.procs.at(conn.pid);
    if (ps.jobs.empty() || (release && bytes > ps.job_commit)) return reply_status(conn, st::INVALID_PARAMETER);
    if (!release) {
        for (auto& job : ps.jobs) {
            auto exceeds = [bytes](u64 used, u64 limit) { return bytes > limit || used > limit - bytes; };
            if (exceeds(ps.job_commit, job->process_limit ? job->process_limit : UINT64_MAX)) {
                job->notify(9, conn.pid);
                return reply_status(conn, st::NO_MEMORY);
            }
            if (exceeds(job->committed, job->memory_limit ? job->memory_limit : UINT64_MAX)) {
                job->notify(10, conn.pid);
                return reply_status(conn, st::NO_MEMORY);
            }
        }
    }
    ps.job_commit += release ? -bytes : bytes;
    for (auto& job : ps.jobs) {
        job->committed += release ? -bytes : bytes;
        job->peak_process = std::max(job->peak_process, ps.job_commit);
        job->peak_job = std::max(job->peak_job, job->committed);
    }
    reply_status(conn, st::SUCCESS);
}

void Server::handle_job(Conn& conn, BufIn& in) {
    auto action = static_cast<JobAction>(in.r32());
    u64 id = in.r64(), arg = in.r64(), value = in.r64();
    auto name = in.rstr();
    bool naming = action == JobAction::Create || action == JobAction::Open;
    u32 flags = naming ? in.r32() : 0;
    if (!in.ok || !conn.pid) return reply_status(conn, st::INVALID_PARAMETER);
    NTSTATUS s = st::SUCCESS;
    BufOut out;
    if (naming) {
        std::shared_ptr<Object> obj;
        s = resolve_name(conn.pid, name, flags & OBJ_CASE_INSENSITIVE, true, obj);
        if (!ok(s)) return reply_status(conn, s);
        if (obj) {
            if (obj->type != ObjType::Job) return reply_status(conn, st::OBJECT_TYPE_MISMATCH);
            if (action == JobAction::Create) {
                if (!(flags & OBJ_OPENIF)) return reply_status(conn, st::OBJECT_NAME_COLLISION);
                s = st::OBJECT_NAME_EXISTS;
            }
        } else {
            if (action == JobAction::Open) return reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
            obj = std::make_shared<ServerJob>();
            std::shared_ptr<Object> old;
            if (!name.empty()) k.ns().insert(name, obj, old);
            ss.add_object(obj);
        }
        ss.acquire(conn.pid, obj->server_obj);
        out.w32(s);
        out.w64(obj->server_obj);
        out.wstr(name);
        return reply(conn, out);
    }
    std::shared_ptr<ServerJob> job;
    if (id || action != JobAction::Contains) {
        job = std::static_pointer_cast<ServerJob>(lookup_held(conn, id, ObjType::Job, s));
        if (!job) return reply_status(conn, s);
    }
    switch (action) {
        case JobAction::Assign:
        case JobAction::Contains: {
            auto proc = std::static_pointer_cast<Process>(lookup_held(conn, arg, ObjType::Process, s));
            if (!proc) return reply_status(conn, s);
            auto& ps = *ss.procs.at(proc->pid);
            if (action == JobAction::Contains) {
                bool member = job ? job->members.contains(proc->pid) : !ps.jobs.empty();
                return reply_status(conn, member ? 0x124 : 0x123);
            }
            if (ps.draining || ps.exited) return reply_status(conn, st::PROCESS_IS_TERMINATING);
            auto parent = ps.jobs.empty() ? nullptr : ps.jobs.back();
            if (job->members.contains(proc->pid) || ((job->total || job->parent) && job->parent != parent))
                return reply_status(conn, st::ACCESS_DENIED);
            if (job->full()) {
                job->notify(3, 0);
                return reply_status(conn, st::ACCESS_DENIED);
            }
            job->parent = parent;
            ps.jobs.push_back(job);
            job->committed += ps.job_commit;
            job->peak_process = std::max(job->peak_process, ps.job_commit);
            job->peak_job = std::max(job->peak_job, job->committed);
            for (auto& [tid, gate] : ps.thread_gates)
                __atomic_store_n(&gate.page->in_job, 1u, __ATOMIC_RELEASE);
            job->join(proc->pid);
            break;
        }
        case JobAction::Limits: {
            u64 process_limit = in.r64(), memory_limit = in.r64();
            // DIE_ON_UNHANDLED_EXCEPTION (0x400) is queryable; guests already
            // terminate on unhandled exceptions without a host error dialog.
            if (!in.ok || (arg & ~0x3f08ull) || ((arg & 8) && !value) ||
                ((arg & 0x100) && !process_limit) || ((arg & 0x200) && !memory_limit))
                return reply_status(conn, st::INVALID_PARAMETER);
            job->process_limit = (arg & 0x100) ? process_limit : 0;
            job->memory_limit = (arg & 0x200) ? memory_limit : 0;
            job->flags = arg;
            job->limit = value;
            break;
        }
        case JobAction::Associate: {
            if (job->port) return reply_status(conn, st::INVALID_PARAMETER);
            auto port = lookup_held(conn, arg, ObjType::IoCompletion, s);
            if (!port) return reply_status(conn, s);
            job->port = std::static_pointer_cast<ServerCompletion>(port);
            job->key = value;
            for (auto pid : job->members) job->notify(6, pid);
            break;
        }
        case JobAction::Terminate: ss.terminate_job(*job, arg); break;
        case JobAction::Query:
            out.w32(st::SUCCESS);
            out.w32(job->total);
            out.w32(job->members.size());
            out.w32(job->flags);
            out.w32(job->limit);
            if (arg == 9) {
                out.w64(job->process_limit);
                out.w64(job->memory_limit);
                out.w64(job->peak_process);
                out.w64(job->peak_job);
            }
            if (arg == 3) {
                for (u64 pid : job->members) {
                    if (out.b.size() + 8 > proto::kMaxMessage - 32) break;
                    out.w64(pid);
                }
            }
            return reply(conn, out);
        default: return reply_status(conn, st::INVALID_PARAMETER);
    }
    reply_status(conn, st::SUCCESS);
}
}  // namespace nt::server
