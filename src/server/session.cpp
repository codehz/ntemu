#include "server_state.hpp"

namespace nt::server {


Clock::time_point KernelState::expire_timers(Clock::time_point now) {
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

u64 KernelState::add_object(const std::shared_ptr<Object>& obj) {
    u64 id = next_obj++;
    obj->server_obj = id;
    objects[id] = obj;
    obj_ids[obj.get()] = id;
    return id;
}

u64 KernelState::id_of(Object* obj) const {
    auto it = obj_ids.find(obj);
    return it == obj_ids.end() ? 0 : it->second;
}

std::shared_ptr<Object> KernelState::find_object(u64 id) const {
    auto it = objects.find(id);
    return it == objects.end() ? nullptr : it->second;
}

bool KernelState::holds_ref(u64 pid, u64 objid) const {
    auto pit = user_refs.find(pid);
    if (pit == user_refs.end()) return false;
    auto oit = pit->second.find(objid);
    return oit != pit->second.end() && oit->second > 0;
}

void KernelState::acquire(u64 pid, u64 objid) {
    ++user_refs[pid][objid];
    ++total_refs[objid];
}

void KernelState::acquire_if(u64 pid, u64 objid, bool on) {
    if (on) acquire(pid, objid);
}

void KernelState::drop_if_unused(u64 objid) {
    auto tit = total_refs.find(objid);
    if (tit != total_refs.end()) {
        if (tit->second > 0) return;
        total_refs.erase(tit);
    }
    auto it = objects.find(objid);
    if (it == objects.end()) return;
    if (it->second->permanent) return;
    if (it->second->type == ObjType::Port) disconnect_port(static_cast<Port&>(*it->second));
    if (it->second->type == ObjType::Directory && kernel().ns().populated(it->second->name)) return;
    if (it->second->type == ObjType::Job) {
        auto& job = static_cast<ServerJob&>(*it->second);
        if (job.flags & 0x2000) terminate_job(job, st::SUCCESS);
    }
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
                if (git->second.delete_pending) {
                    const char* path = git->second.host_path.c_str();
                    struct stat sb {};
                    if (!::stat(path, &sb) && FileId{sb.st_dev, sb.st_ino} == f->key) {
                        if (f->directory) ::rmdir(path);
                        else ::unlink(path);
                    }
                }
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
    u64 parent = it->second->name.empty() ? 0 : kernel().ns().remove(it->second->name, it->second.get());
    obj_ids.erase(it->second.get());
    objects.erase(it);
    if (auto binding = file_completions.extract(objid)) release(0, binding.mapped().port);
    if (parent) drop_if_unused(parent);
}

void KernelState::release_locks(u64 pid, u64 id) {
    auto obj = find_object(id);
    if (!obj || obj->type != ObjType::File) return;
    auto group = file_groups.find(std::static_pointer_cast<ServerFile>(obj)->key);
    if (group != file_groups.end()) group->second.discard_ranges(pid, id);
}

void KernelState::release(u64 pid, u64 objid) {
    auto pit = user_refs.find(pid);
    if (pit != user_refs.end()) {
        auto oit = pit->second.find(objid);
        if (oit != pit->second.end()) {
            if (--oit->second == 0) {
                release_locks(pid, objid);
                pit->second.erase(oit);
                if (pit->second.empty()) user_refs.erase(pit);
            }
        }
    }
    auto tit = total_refs.find(objid);
    if (tit == total_refs.end()) return;
    if (tit->second > 0) --tit->second;
    if (tit->second == 0) drop_if_unused(objid);
}

void KernelState::release_all(u64 pid, ExitIo* io) {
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

}  // namespace nt::server
