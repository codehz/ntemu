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
#include "ipc.hpp"
#include "file_worker.hpp"

#include "nt_clock.hpp"
#include "process_start.hpp"
#include "kernel.hpp"
#include "ntsync.hpp"
#include "log.hpp"
#include "logon.hpp"
#include "protocol.hpp"
#include "wire/inherited.hpp"
#include "user_table.hpp"
#include "window_store.hpp"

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
    explicit ServerCompletion(u32 limit) : Object(ObjType::IoCompletion), concurrency(limit) {}
    bool survived_exit = false;  // retention diagnostics only
    struct Entry {
        CompletionPacket packet;
        std::shared_ptr<Registration> registration;
        // Internal packets share the FIFO, but their origin isn't guest data.
        u64 owner = 0, factory = 0;
        u32 outstanding = 0;
    };
    std::mutex mu;
    std::deque<Entry> packets;
    u32 active = 0, concurrency;
    u64 generation = 0;
    int edge = -1;
    bool closing = false, ready = false;

    // Under mu. All observers of one generation share a poll-only event;
    // retire our descriptor after signaling, never drain another waiter's edge.
    void changed() {
        ++generation;
        bool available = closing || (!packets.empty() && active < concurrency);
        if (available != ready) {
            ready = available;
            if (ready) ntsync::event_set(sync_fd);
            else ntsync::event_reset(sync_fd);
        }
        if (edge >= 0) {
            while (::eventfd_write(edge, 1) < 0 && errno == EINTR) {}
            ::close(edge);
            edge = -1;
        }
    }

    void post(const CompletionPacket& packet, const std::shared_ptr<Registration>& reg = {}) {
        std::lock_guard lk(mu);
        packets.push_back({packet, reg});
        LOG_TRACE("[iocp] post port=%lu key=%lx context=%lx depth=%zu us=%ld", server_obj, packet.key,
                  packet.context, packets.size(), std::chrono::duration_cast<std::chrono::microseconds>(
                      Clock::now().time_since_epoch()).count());
        changed();
    }

    ~ServerCompletion() override {
        if (edge >= 0) ::close(edge);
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
        dest->changed();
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
        u64 ticket = 0;
    };
    std::vector<Lock> locks;
    struct Waiter {
        Lock request;
        int fd;
        ~Waiter() { ::close(fd); }
    };
    std::vector<std::unique_ptr<Waiter>> waiting;

    void wake_ranges() {
        std::erase_if(waiting, [&](const auto& w) {
            const auto& r = w->request;
            auto op = r.exclusive ? RangeOp::Exclusive : RangeOp::Shared;
            if (range(r.id, r.pid, op, r.start, r.end - r.start, r.key) != st::SUCCESS) return false;
            locks.back().ticket = r.ticket;
            while (::eventfd_write(w->fd, 1) < 0 && errno == EINTR) {}
            return true;
        });
    }

    // A cancelled poll may race a grant. Roll back only that exact request.
    void discard_ranges(u64 pid, u64 id, u64 ticket = 0) {
        auto match = [=](const Lock& l) {
            return l.pid == pid && l.id == id && (!ticket || l.ticket == ticket);
        };
        std::erase_if(waiting, [&](const auto& w) { return match(w->request); });
        if (std::erase_if(locks, match)) wake_ranges();
    }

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

struct TransferHandle {
    u64 objid = 0;
    u32 access = 0, attributes = 0;
    bool staged = false;
};

class ProcessHandleIndex {
    std::map<u64, TransferHandle> entries;
    u64 next = kRemoteHandleBase;
public:
    const auto& all() const { return entries; }
    void clear() { entries.clear(); }
    u32 count_visible(u64 id) const;
    bool publish(u64 handle, TransferHandle entry, bool update);
    bool close(u64 handle) { return entries.erase(handle); }
    void inherit(u64 handle, TransferHandle entry) { entries.emplace(handle, entry); }
    bool can_stage(unsigned count) const;
    u64 stage(struct ObjectStore& store, u64 pid, TransferHandle entry);
    void revoke(struct KernelState& kernel, u64 pid, u64 handle, u64* epoch);
};
struct RemoteRegion {
    u64 size = 0;
    u32 prot = 0;
};

struct ThreadGate {
    int fd = -1;
    ThreadControl* page = nullptr;
};

struct ServerJob : Object {
    ServerJob() : Object(ObjType::Job) {}
    std::shared_ptr<ServerJob> parent;
    std::set<u64> members;
    u32 flags = 0, limit = 0, total = 0;
    std::shared_ptr<ServerCompletion> port;
    u64 key = 0;
    bool full() const { return (flags & 8) && members.size() >= limit; }
    void notify(u32 message, u64 pid) {
        if (port) port->post({key, pid, {st::SUCCESS, message}});
    }
    void join(u64 pid) {
        members.insert(pid);
        ++total;
        notify(6, pid);
    }
};

struct ProcState {
    std::vector<std::string> proxy_config;
    std::string system_kind;
    std::vector<u8> identity;
    u64 authentication_id = 0;
    std::shared_ptr<const LogonToken> logon;
    std::array<u64, 6> package_objects{};
    bool service_child = false; // lifetime only; does not confer service authority
    DefaultDacl default_dacl{};
    u32 account = 0; // Builtin service account RID (18/19/20); 0 = logon-backed.
    int epoch_fd = -1;
    u64* handle_epoch = nullptr;
    std::vector<std::shared_ptr<ServerJob>> jobs;
    ~ProcState() {
        if (handle_epoch) ::munmap(handle_epoch, 4096);
        if (epoch_fd >= 0) ::close(epoch_fd);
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
    std::u16string desktop_name;
    std::shared_ptr<Object> window_station, default_desktop;
    std::string boot_console;
    u32 boot_console_flags = 0;
    u32 boot_console_group = 0;
    std::string live_console;
    u64 boot_std[3] = {};
    bool ready = false;
    int ready_fd = -1;
    int proc_pidfd = -1;
    u64 boot_pp = 0;
    std::vector<InheritedHandle> inherited;
    ProcessHandleIndex transfers;
    u64 arena_base = 0, arena_size = 0;
    std::map<u64, RemoteRegion> remote_allocs;
    std::map<u64, std::shared_ptr<Thread>> threads;  // tid -> thread
    std::map<u64, u64> thread_objs;                   // tid -> object id
    std::map<u64, int> thread_pidfds;                 // tid -> thread pidfd
    std::map<u64, ThreadGate> thread_gates;           // tid -> suspend gate
    std::set<Conn*> conns;
    // A request reserves the status; only death or detach commits exit.
    bool draining = false;
    u32 requested_status = 0;
    bool exited = false;
    bool finalized = false;
};

struct Conn {
    struct Reply {
        std::vector<u8> bytes;
        int fd = -1;
        ~Reply() { if (fd >= 0) ::close(fd); }
    };
    std::unique_ptr<Reply> delayed;
    u64 serial = 0;
    bool negotiated = false;
    bool registry_peer = false;
    bool host_socket = false;
    std::set<std::u16string> peer_watches;
    std::multiset<u64> peer_transactions;
    int fd = -1;
    u64 pid = 0, tid = 0, host_pid = 0;
    u64 host_tid = 0;
    std::shared_ptr<Thread> thread;
    bool dead = false;
    std::weak_ptr<ServerCompletion> completion;
    bool completion_active = false;

    void set_completion_active(bool active) {
        if (active == completion_active) return;
        if (auto port = completion.lock()) {
            std::lock_guard lk(port->mu);
            if (active) ++port->active;
            else --port->active;
            port->changed();
            completion_active = active;
        } else {
            completion_active = false;
        }
    }

    void release_completion() {
        set_completion_active(false);
        completion.reset();
    }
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

struct PipeDirectory : Object {
    explicit PipeDirectory(std::u16string path) : Object(ObjType::PipeDirectory), key(std::move(path)) {}
    std::u16string key;
    std::vector<u8> security;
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

u32 input_tick();

struct MessageQueue;
struct QueueCursor {
    u64 handle = 0;
    u32 shape = 32512;
    i32 show_count = 0;
    std::shared_ptr<const CursorBitmap> bitmap;
    std::shared_ptr<const CursorAnimation> animation;
    Clock::time_point animation_start{};
};

struct NtSession {
    u32 id;
    std::u16string name;
    std::shared_ptr<Object> input_desktop{};
    std::map<std::u16string, std::weak_ptr<Object>> stations{};
    std::shared_ptr<UserTable> user_table = std::make_shared<UserTable>();
    WindowStore windows{};
    AtomTable& atoms() { return windows.atoms; }
    std::map<u64, std::shared_ptr<MessageQueue>> queues{};
    QueueCursor& cursor(u64 tid);
    struct EventHook {
        u64 pid, tid, procedure;
        u32 first, last, filter_pid, filter_tid, flags, mask;
        std::shared_ptr<Object> desktop;
    };
    std::map<u32, EventHook> event_hooks{};
    void notify_event(const Conn&, u32 event, u64 hwnd, i32 object, i32 child);
    void release_queue(u64 tid);
    void update_event_mask();
    struct BitmapEntry {
        u32 handle;
        u64 producer;
        SessionBitmap info;
        std::shared_ptr<ServerSection> section;
    };
    std::map<u16, BitmapEntry> bitmaps{};
    u32 next_bitmap = 0x4000; // first generation 1; low 14 bits select the reserved slot
    u64 theme_publisher = 0;
    std::shared_ptr<ServerSection> theme_control{}, theme_data{};
    u32 theme_generation = 0, theme_flags = 0;
    char16_t theme_initial = 0;
    bool theme_active = false;
    bool request_composition = false, composition_available = false;
    bool resolve_frame();
    bool switch_theme(bool active, int profile = -1);
    u32 accent = UINT32_MAX;
    bool frame_accent = false;
    void set_accent(u32 value, bool frame);
    void notify_theme(bool colors, bool theme);
};

void ensure_window_queue(NtSession& session, u64 tid);
void post_display_message(NtSession&, u64 tid, PostedMessage msg);
void clear_window_paint(NtSession&, u64 tid, u64 hwnd);
void expose_parent(NtSession&, const WindowInfo& child, const WindowInfo& next);
void forget_window_messages(NtSession&, u64 tid, u64 hwnd);
void collect_user_timers(NtSession&, Clock::time_point now, Clock::time_point& wake);

struct SessionManager {
    static constexpr u32 services = 0, console = 1;
    std::map<u32, NtSession> entries{{services, {services, u"Services"}}, {console, {console, u"Console"}}};
    u32 active_console_id = console;
};

struct ObjectStore {
private:
    u64 next_obj = 1;
    std::map<u64, std::shared_ptr<Object>> objects;
    std::map<Object*, u64> obj_ids;
    std::map<u64, u32> total_refs, pins;
    std::map<u64, std::map<u64, u32>> user_refs;
protected:
    auto detach_owner(u64 pid) { return user_refs.extract(pid); }
    bool has_refs(u64 id) const { return total_refs.contains(id); }
    bool remove_ref(u64 pid, u64 id);
    bool remove_pin(u64 id);
    bool subtract(u64 id, u32 count);
    std::shared_ptr<Object> retire(u64 id);
public:
    const auto& registered() const { return objects; }
    size_t owners() const { return user_refs.size(); }
    struct Audit { size_t process_refs = 0, kernel_pins = 0, mismatches = 0; };
    Audit audit_references() const;
    u32 references(u64 id) const { return total_refs.at(id); }
    void pin(u64 id);
    u64 add_object(const std::shared_ptr<Object>& obj);
    u64 id_of(Object* obj) const;
    std::shared_ptr<Object> find_object(u64 id) const;
    bool holds_ref(u64 pid, u64 objid) const;
    void acquire(u64 pid, u64 objid);
    void acquire_if(u64 pid, u64 objid, bool on);
};

// Machine-wide resources, shared by all NT sessions in this instance.
struct KernelState : ObjectStore {
    SessionManager sessions;
    int endpoint_event = -1;
    void invalidate_endpoints();
    bool request_exit(ProcState& ps, u32 status, bool kill_host);
    void mark_exited(ProcState& ps) {
        ps.exited = true;
        ps.window_station.reset();
        ps.default_desktop.reset();
        auto& session = sessions.entries.at(ps.proc->session_id);
        std::erase_if(session.bitmaps, [&](const auto& pair) { return pair.second.producer == ps.proc->pid; });
        if (session.theme_publisher == ps.proc->pid) {
            session.switch_theme(false);
            session.user_table->clear_glyphs();
            auto& control = session.theme_control;
            auto parent = kernel().ns().remove(control->name, control.get());
            if (parent) drop_if_unused(parent);
            control.reset();
            session.theme_data.reset();
            session.theme_publisher = 0;
        }
        session.user_table->release_process(ps.proc->pid);
        session.atoms().release_process(ps.proc->pid);
        if (!ps.system_kind.empty()) invalidate_endpoints();
    }
    struct Endpoint;
    std::map<u64, std::shared_ptr<Endpoint>> ipc_ports;
    u32 next_ipc_transaction = 1;

    void disconnect_port(Port& port);

    std::map<u64, ServerTimer*> timers; // active only; objects owns timers
    struct TimerApc {
        Thread* thread;
        u64 routine, context, fired;
    };
    std::map<u64, TimerApc> timer_apcs;

    Clock::time_point expire_timers(Clock::time_point now);
    struct FileCompletion { u64 port, key; };
    std::map<u64, FileCompletion> file_completions;
    // SCM-published, read-only service-state WNF values (name -> mask/stamp).
    // Subscriptions map name -> guest pid -> server-owned ntsync event fd.
    struct ServiceStateEntry { u32 mask = 0, stamp = 0; };
    std::map<u64, ServiceStateEntry> service_states;
    std::map<u64, std::map<u64, int>> service_state_subs;
    std::map<u64, std::unique_ptr<ProcState>> procs;
    std::map<int, std::unique_ptr<Conn>> conns;
    FileWorker files;
    std::map<FileId, FileGroup> file_groups;
    std::map<std::u16string, PipeFamily> pipes;
    std::map<std::u16string, u64> pipe_directories;



    void terminate_job(ServerJob& job, u32 status);
    std::vector<u64> aborted_starts;




    void unpin(u64 id);
    void finalize_object(u64 id, const std::shared_ptr<Object>& obj);
    void drop_if_unused(u64 objid);

    void release_locks(u64 pid, u64 id);

    void release(u64 pid, u64 objid);

    struct ExitIo {
        size_t ports = 0, packets = 0;
        size_t shared = 0, preserved = 0;
    };

    void release_all(u64 pid, ExitIo* io);
};

}  // namespace nt::server
