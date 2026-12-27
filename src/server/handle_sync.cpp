#include "server_internal.hpp"

namespace nt::server {

void Server::handle_sync(Conn& conn, Op op, BufIn& in, int in_fd) {
    NTSTATUS s;
    auto close_in_fd = [&] {
        if (in_fd >= 0) {
            ::close(in_fd);
            in_fd = -1;
        }
    };
    switch (op) {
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
        default: {
            close_in_fd();
            reply_status(conn, st::NOT_IMPLEMENTED);
            break;
        }
    }
}

}  // namespace nt::server
