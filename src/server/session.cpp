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

u32 ProcessHandleIndex::count_visible(u64 id) const {
    u32 count = 0;
    for (const auto& [handle, e] : entries)
        if (e.objid == id && !e.staged) ++count;
    return count;
}

bool ProcessHandleIndex::publish(u64 handle, TransferHandle entry, bool update) {
    if (!update) return entries.emplace(handle, entry).second;
    auto it = entries.find(handle);
    if (it == entries.end() || it->second.objid != entry.objid) return false;
    // Materialization consumes the staged reference; it never adds another.
    it->second = entry;
    return true;
}

bool ProcessHandleIndex::can_stage(unsigned count) const {
    for (u64 h = next; count; h += 4) {
        if (h >= 0x80000000) return false;
        if (!entries.contains(h)) --count;
    }
    return true;
}

u64 ProcessHandleIndex::stage(ObjectStore& store, u64 pid, TransferHandle entry) {
    while (entries.contains(next)) next += 4;
    if (next >= 0x80000000) return 0;
    u64 handle = next;
    next += 4;
    entries.emplace(handle, entry);
    store.acquire(pid, entry.objid);
    return handle;
}

void ProcessHandleIndex::revoke(KernelState& kernel, u64 pid, u64 handle, u64* epoch) {
    auto slot = entries.extract(handle);
    if (epoch) __atomic_add_fetch(epoch, 1, __ATOMIC_RELEASE);
    kernel.release(pid, slot.mapped().objid);
}

u64 ObjectStore::add_object(const std::shared_ptr<Object>& obj) {
    u64 id = next_obj++;
    obj->server_obj = id;
    objects[id] = obj;
    obj_ids[obj.get()] = id;
    return id;
}

u64 ObjectStore::id_of(Object* obj) const {
    auto it = obj_ids.find(obj);
    return it == obj_ids.end() ? 0 : it->second;
}

std::shared_ptr<Object> ObjectStore::find_object(u64 id) const {
    auto it = objects.find(id);
    return it == objects.end() ? nullptr : it->second;
}

bool ObjectStore::holds_ref(u64 pid, u64 objid) const {
    auto pit = user_refs.find(pid);
    if (pit == user_refs.end()) return false;
    auto oit = pit->second.find(objid);
    return oit != pit->second.end() && oit->second > 0;
}

void ObjectStore::acquire(u64 pid, u64 objid) {
    ++user_refs[pid][objid];
    ++total_refs[objid];
}

void ObjectStore::acquire_if(u64 pid, u64 objid, bool on) {
    if (on) acquire(pid, objid);
}

ObjectStore::Audit ObjectStore::audit_references() const {
    Audit audit;
    auto remaining = total_refs;
    for (const auto& [owner, refs] : user_refs) {
        for (auto [id, count] : refs) {
            audit.process_refs += count;
            remaining[id] -= count;
        }
    }
    for (auto [id, count] : pins) {
        audit.kernel_pins += count;
        remaining[id] -= count;
    }
    for (auto [id, count] : remaining) audit.mismatches += count != 0 || !objects.contains(id);
    return audit;
}

void ObjectStore::pin(u64 id) {
    ++pins[id];
    ++total_refs[id];
}

bool ObjectStore::remove_pin(u64 id) {
    auto it = pins.find(id);
    if (it == pins.end()) return false;
    if (!--it->second) pins.erase(it);
    return subtract(id, 1);
}

void KernelState::unpin(u64 id) {
    if (remove_pin(id)) drop_if_unused(id);
}

std::shared_ptr<Object> ObjectStore::retire(u64 id) {
    if (total_refs.contains(id)) return {};
    auto obj = find_object(id);
    if (!obj || obj->permanent) return {};
    if (obj->type == ObjType::Directory && kernel().ns().populated(obj->name)) return {};
    obj_ids.erase(obj.get());
    objects.erase(id);
    return obj;
}

void KernelState::drop_if_unused(u64 objid) {
    // Keep implicit closes registered until they reach their place in path order.
    if (auto f = find_object(objid); f && f->type == ObjType::File && !has_refs(objid) && files.defer_close(objid)) {
        pin(objid);
        return;
    }
    auto obj = retire(objid);
    if (!obj) return;
    finalize_object(objid, obj);
    u64 parent = obj->name.empty() ? 0 : kernel().ns().remove(obj->name, obj.get());
    obj.reset();
    if (auto binding = file_completions.extract(objid)) unpin(binding.mapped().port);
    if (parent) drop_if_unused(parent);
}

void KernelState::finalize_object(u64 objid, const std::shared_ptr<Object>& obj) {
    if (obj->type == ObjType::Port) disconnect_port(static_cast<Port&>(*obj));
    if (obj->type == ObjType::PipeDirectory) pipe_directories.erase(static_cast<PipeDirectory&>(*obj).key);
    if (obj->type == ObjType::Job) {
        auto& job = static_cast<ServerJob&>(*obj);
        if (job.flags & 0x2000) terminate_job(job, st::SUCCESS);
    }
    // A live process and each attached thread own one implicit reference.
    // After exit, retain their IDs only for as long as real handles exist.
    if (obj->type == ObjType::Process) {
        procs.erase(std::static_pointer_cast<Process>(obj)->pid);
    } else if (obj->type == ObjType::Thread) {
        auto t = std::static_pointer_cast<Thread>(obj);
        if (auto p = procs.find(t->pid); p != procs.end()) {
            p->second->threads.erase(t->tid);
            p->second->thread_objs.erase(t->tid);
        }
    }
    if (obj->type == ObjType::Timer) {
        timers.erase(objid);
        timer_apcs.erase(objid);
    }
    if (obj->type == ObjType::File) {
        auto f = std::static_pointer_cast<ServerFile>(obj);
        auto git = file_groups.find(f->key);
        if (git != file_groups.end()) {
            git->second.ids.erase(objid);
            auto& group = git->second;
            bool remove = group.ids.empty() && group.delete_pending;
            files.close_file(*f, remove ? std::move(group.host_path) : std::string{});
            if (group.ids.empty()) file_groups.erase(git);
        }
    } else if (obj->type == ObjType::Pipe) {
        auto p = std::static_pointer_cast<ServerPipe>(obj);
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
    if (obj->type == ObjType::IoCompletion) {
        auto& port = static_cast<ServerCompletion&>(*obj);
        std::lock_guard lk(port.mu);
        port.closing = true;
        port.changed();
    }
}

void KernelState::release_locks(u64 pid, u64 id) {
    auto obj = find_object(id);
    if (!obj || obj->type != ObjType::File) return;
    auto group = file_groups.find(std::static_pointer_cast<ServerFile>(obj)->key);
    if (group != file_groups.end()) group->second.discard_ranges(pid, id);
}

bool ObjectStore::remove_ref(u64 pid, u64 objid) {
    auto pit = user_refs.find(pid);
    if (pit == user_refs.end()) return false;
    auto oit = pit->second.find(objid);
    if (oit == pit->second.end()) return false;
    if (!--oit->second) {
        pit->second.erase(oit);
        if (pit->second.empty()) user_refs.erase(pit);
    }
    return true;
}

bool ObjectStore::subtract(u64 id, u32 count) {
    auto& total = total_refs.at(id);
    total -= count;
    if (total) return false;
    total_refs.erase(id);
    return true;
}

void KernelState::release(u64 pid, u64 objid) {
    if (!remove_ref(pid, objid)) return;
    if (!holds_ref(pid, objid)) release_locks(pid, objid);
    if (subtract(objid, 1)) drop_if_unused(objid);
}

void KernelState::release_all(u64 pid, ExitIo* io) {
    auto held = detach_owner(pid);
    if (!held) return;
    for (auto& [id, count] : held.mapped()) {
        release_locks(pid, id);
        bool unused = subtract(id, count);
        auto obj = find_object(id);
        if (obj && obj->type == ObjType::IoCompletion) {
            auto& port = static_cast<ServerCompletion&>(*obj);
            std::lock_guard lk(port.mu);
            if (std::erase_if(port.packets, [&](const auto& e) { return e.owner == pid; })) port.changed();
            if (io) {
                if (!unused) {
                    port.survived_exit = true;
                    ++io->shared;
                    io->preserved += port.packets.size();
                } else {
                    ++io->ports;
                    io->packets += port.packets.size();
                }
            }
        }
        if (unused) drop_if_unused(id);
    }
}

}  // namespace nt::server
