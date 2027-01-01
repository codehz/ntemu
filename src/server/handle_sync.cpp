#include "server_internal.hpp"
#include "restrictions_wire.hpp"
#include "key_security.hpp"

namespace nt::server {

void Server::handle_sync(Conn& conn, Op op, BufIn& in, int in_fd) {
    NTSTATUS s;
    auto close_in_fd = [&] {
        if (in_fd >= 0) {
            ::close(in_fd);
            in_fd = -1;
        }
    };
    auto publish = [&](const std::u16string& name, const std::shared_ptr<Object>& obj, NTSTATUS status) {
        if (status == st::SUCCESS && !name.empty()) {
            std::shared_ptr<Object> old;
            if (!k.ns().insert(name, obj, old)) {
                reply_status(conn, st::OBJECT_NAME_COLLISION);
                return;
            }
        }
        u64 id = ss.id_of(obj.get());
        if (!id) id = ss.add_object(obj);
        ss.acquire(conn.pid, id);
        BufOut o;
        o.w32(status);
        o.w64(id);
        o.wstr(name);
        const bool check_access = obj->type == ObjType::Event && status != st::SUCCESS;
        reply(conn, o, check_access ? -1 : obj->sync_fd);
    };
    // Only a missing final component or an unnamed request needs a new sync fd.
    auto needs_create = [&](std::u16string& name, u32 flags, ObjType type) {
        std::shared_ptr<Object> existing;
        auto status = resolve_name(conn.pid, name, flags & OBJ_CASE_INSENSITIVE, true, existing);
        if (!ok(status)) reply_status(conn, status);
        else if (!existing) return true;
        else if (existing->type != type) reply_status(conn, st::OBJECT_TYPE_MISMATCH);
        else if (!(flags & OBJ_OPENIF)) reply_status(conn, st::OBJECT_NAME_COLLISION);
        else publish(name, existing, st::OBJECT_NAME_EXISTS);
        return false;
    };
    switch (op) {
        case Op::CreateEvent: {
            std::u16string name = in.rstr();
            bool manual = in.r8() != 0;
            bool initial = in.r8() != 0;
            u32 flags = in.r32();
            auto dacl = restrictions_wire::get_dacl(in);
            close_in_fd();
            if (!in.ok || conn.pid == 0) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            auto it = ss.procs.find(conn.pid);
            if (it == ss.procs.end() || it->second->identity.empty()) {
                reply_status(conn, st::INVALID_CID);
                break;
            }
            std::vector<u8> supplied(in.p + in.at, in.p + in.n);
            s = cm::create_object_security(it->second->identity, supplied, cm::event_mapping, dacl);
            if (!ok(s)) {
                reply_status(conn, s);
                break;
            }
            if (!needs_create(name, flags, ObjType::Event)) break;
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
            ev->security = std::move(supplied);
            if (is_authority(conn.pid) && upcase(name) == u"\\BASENAMEDOBJECTS\\LSA_SUBSYSTEM_INITIALIZED")
                authority_ready = ev;
            publish(name, ev, st::SUCCESS);
            break;
        }
        case Op::ObjectSecurity: {
            u64 id = in.r64();
            u32 mode = in.r32();
            const bool open_event = mode == 3;
            if (open_event) mode = 0;
            u32 value = in.r32();
            u32 groups = in.r32();
            u32 privileges = in.r32();
            u32 integrity = in.r32();
            TokenRestrictions restrictions;
            if (!restrictions_wire::get(in, restrictions)) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            close_in_fd();
            if (!in.ok || !conn.pid || mode > 2 || (mode != 2 && in.at != in.n)) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            auto obj = ss.find_object(id);
            const bool token = obj && obj->type == ObjType::Token;
            const bool directory = obj && obj->type == ObjType::Directory;
            const bool pipe = obj && obj->type == ObjType::PipeDirectory;
            if (!obj || !ss.holds_ref(conn.pid, id) || (!token && !directory && !pipe && obj->type != ObjType::Event)) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            if (open_event && obj->type != ObjType::Event) return reply_status(conn, st::OBJECT_TYPE_MISMATCH);
            if (token && (!mode || (mode == 2 && !is_authority(conn.pid)))) {
                reply_status(conn, st::ACCESS_DENIED);
                break;
            }
            auto& security = token ? static_cast<IssuedToken&>(*obj).security :
                             pipe ? static_cast<PipeDirectory&>(*obj).security :
                             directory ? static_cast<ObjectDirectory&>(*obj).security : static_cast<Event&>(*obj).security;
            const auto& identity = ss.procs.at(conn.pid)->identity;
            const auto& sender = ss.procs.at(conn.pid);
            if ((sender->logon && integrity > sender->logon->integrity) ||
                !restrictions_wire::sender_matches(sender->logon ? &sender->logon->restrictions : nullptr, restrictions)) {
                reply_status(conn, st::ACCESS_DENIED);
                break;
            }
            if (mode == 0) {
                u32 granted = 0;
                s = cm::access_check(security, value, granted,
                                     {groups, privileges, false, 0, 0, {}, restrictions, {}, integrity},
                                     directory ? cm::directory_mapping : pipe ? cm::file_mapping : cm::event_mapping, identity);
                BufOut o;
                o.w32(s);
                if (ok(s)) o.w32(granted);
                reply(conn, o, open_event && ok(s) ? obj->sync_fd : -1);
            } else if (mode == 1) {
                std::vector<u8> out;
                s = cm::query_security(security, value, out);
                if (!ok(s)) return reply_status(conn, s);
                if (out.size() > proto::kMaxMessage - 12) return reply_status(conn, st::BUFFER_TOO_SMALL);
                BufOut o;
                o.w32(st::SUCCESS);
                o.raw(out.data(), out.size());
                reply(conn, o);
            } else {
                // The handle's granted rights were checked by NtSetSecurityObject.
                // Re-evaluating a changed DACL would revoke existing handles.
                std::vector<u8> supplied(in.p + in.at, in.p + in.n);
                reply_status(conn, cm::set_security(security, value, supplied, identity));
            }
            break;
        }
        case Op::CreateMutant: {
            std::u16string name = in.rstr();
            bool initial = in.r8() != 0;
            u32 flags = in.r32();
            close_in_fd();
            if (!in.ok || conn.pid == 0) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            if (!needs_create(name, flags, ObjType::Mutant)) break;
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
            publish(name, m, st::SUCCESS);
            break;
        }
        case Op::CreateSemaphore: {
            std::u16string name = in.rstr();
            i32 initial = in.ri32();
            i32 maximum = in.ri32();
            u32 flags = in.r32();
            close_in_fd();
            if (!in.ok || conn.pid == 0 || initial < 0 || initial > maximum) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            if (!needs_create(name, flags, ObjType::Semaphore)) break;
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
            publish(name, sem, st::SUCCESS);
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
            u32 flags = in.r32();
            bool is_timer = op == Op::CreateTimer;
            bool manual = is_timer && in.r8();
            u32 concurrency = is_timer ? 0 : in.r32();
            auto type = is_timer ? ObjType::Timer : ObjType::IoCompletion;
            close_in_fd();
            if (!in.ok || !conn.pid || (!is_timer && !concurrency)) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            if (!needs_create(name, flags, type)) break;
            std::shared_ptr<Object> obj;
            if (is_timer) {
                obj = std::make_shared<ServerTimer>();
                obj->sync_fd = ntsync::create_event(ntsync_device(), manual, false);
            } else {
                obj = std::make_shared<ServerCompletion>(concurrency);
                obj->sync_fd = make_wait_fd();
            }
            if (obj->sync_fd < 0) {
                reply_status(conn, sync_status(obj->sync_fd));
                break;
            }
            publish(name, obj, st::SUCCESS);
            break;
        }
        case Op::CompletionActivity: {
            close_in_fd();
            u32 active = in.r32();
            if (!in.ok || active > 1 || !conn.thread || conn.thread->exited) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            conn.set_completion_active(active);
            reply_status(conn, st::SUCCESS);
            break;
        }
        case Op::ObserveCompletion:
        case Op::FactoryPacket:
        case Op::SetCompletionConcurrency:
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
            if (op == Op::FactoryPacket) {
                u64 cookie = in.r64();
                auto action = static_cast<proto::FactoryPacket>(in.r32());
                if (!in.ok || !cookie || action > proto::FactoryPacket::Cancel) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                std::lock_guard lk(port.mu);
                auto entry = std::find_if(queue.begin(), queue.end(), [&](const auto& e) {
                    return e.owner == conn.pid && e.factory == cookie;
                });
                u32 outstanding = entry == queue.end() ? 0 : entry->outstanding;
                if (action == proto::FactoryPacket::Release) {
                    if (outstanding == UINT32_MAX) {
                        reply_status(conn, st::UNSUCCESSFUL);
                        break;
                    }
                    if (!outstanding++) {
                        queue.push_back({{}, {}, conn.pid, cookie, 1});
                        port.changed();
                    } else entry->outstanding = outstanding;
                } else if (action == proto::FactoryPacket::Cancel && outstanding) {
                    queue.erase(entry);
                    outstanding = 0;
                    port.changed();
                }
                o.w32(outstanding);
            } else if (op == Op::PostCompletion) {
                CompletionPacket p{in.r64(), in.r64(), {in.r64(), in.r64()}};
                u64 release = in.r64();
                if (!in.ok || in.at != in.n || release > 1) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                port.post(p);
                // Drop the submission pin after posting, outside the port lock.
                if (release) ss.release(conn.pid, id);
            } else if (op == Op::ObserveCompletion) {
                std::lock_guard lk(port.mu);
                if (port.edge < 0) port.edge = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
                if (port.edge < 0) {
                    reply_status(conn, st::INSUFFICIENT_RESOURCES);
                    break;
                }
                o.w32(queue.size());
                o.w32(port.active);
                o.w32(port.concurrency);
                o.w64(port.generation);
                reply(conn, o, port.edge);
                break;
            } else if (op == Op::SetCompletionConcurrency) {
                u32 limit = in.r32();
                if (!in.ok || !limit) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                std::lock_guard lk(port.mu);
                if (port.concurrency != limit) {
                    port.concurrency = limit;
                    port.changed();
                }
            } else if (op == Op::QueryCompletion) {
                std::lock_guard lk(port.mu);
                o.w32(queue.size());
            } else {
                u32 limit = std::min(in.r32(), proto::kCompletionBatch);
                if (!in.ok || !limit || !conn.thread || conn.thread->exited) {
                    reply_status(conn, st::INVALID_PARAMETER);
                    break;
                }
                // Continuing on this port retains our credit. Switching ports
                // must release the previous one before locking the destination.
                bool continuing = conn.completion_active && conn.completion.lock() == obj;
                if (!continuing) conn.release_completion();
                std::unique_lock lk(port.mu);
                if (queue.empty() || port.active - continuing >= port.concurrency) {
                    lk.unlock();
                    if (continuing) conn.release_completion();
                    reply_status(conn, st::TIMEOUT);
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
                    LOG_TRACE("[iocp] take port=%lu key=%lx context=%lx depth=%zu us=%ld", id, entry.packet.key,
                              entry.packet.context, queue.size(), std::chrono::duration_cast<std::chrono::microseconds>(
                                  Clock::now().time_since_epoch()).count());
                    if (entry.registration) entry.registration->busy = false;
                    if (entry.outstanding > 1) {
                        --entry.outstanding;
                        queue.push_back(entry);
                    }
                    queue.pop_front();
                }
                if (!continuing) {
                    conn.completion = std::static_pointer_cast<ServerCompletion>(obj);
                    conn.completion_active = true;
                    ++port.active;
                }
                port.changed();
                break;
            }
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

}  // namespace nt::server
