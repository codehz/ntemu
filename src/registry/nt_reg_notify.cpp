#include <atomic>
#include <cerrno>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

#include "cm_rpc.hpp"
#include "kernel_client.hpp"
#include "ntsync.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {
constexpr u32 key_notify = 16;
std::atomic<u32> next_id{1};

NTSTATUS key_id(u64 handle, u32 access, u64& id) {
    HandleEntry entry;
    if (!handles().entry(handle, entry)) return st::INVALID_HANDLE;
    if (entry.obj->type != ObjType::Key) return st::OBJECT_TYPE_MISMATCH;
    if ((entry.access & access) != access) return st::ACCESS_DENIED;
    id = entry.obj->server_obj;
    return id ? st::SUCCESS : st::INVALID_HANDLE;
}

NTSTATUS open_slave(u64 addr, u64& id) {
    auto& vm = AddressSpace::get();
    if (!addr || !vm.readable(addr, sizeof(ObjectAttributes))) return st::ACCESS_VIOLATION;
    auto oa = *gp<const ObjectAttributes>(addr);
    if (oa.Length != sizeof(oa)) return st::INVALID_PARAMETER;
    cm::Request req;
    req.op = cm::Command::Open;
    req.access = key_notify;
    if (oa.RootDirectory) {
        auto status = key_id(oa.RootDirectory, 0, req.key);
        if (!ok(status)) return status;
    }
    if (oa.ObjectName) {
        if (!vm.readable(oa.ObjectName, sizeof(UnicodeString))) return st::ACCESS_VIOLATION;
        auto name = *gp<const UnicodeString>(oa.ObjectName);
        if ((name.Length & 1) || name.Length > name.MaximumLength) return st::INVALID_PARAMETER;
        if (name.Length) {
            if (!name.Buffer || !vm.readable(name.Buffer, name.Length)) return st::ACCESS_VIOLATION;
            req.name.assign(gp<const char16_t>(name.Buffer), name.Length / 2);
        }
    }
    cm::Reply reply;
    auto status = cm::call(req, reply);
    if (ok(status)) id = reply.object;
    return status;
}

struct Notification {
    u64 master = 0, slave = 0;
    u32 id = 0;
    int receiver = -1;
    u64 iosb = 0;
    std::shared_ptr<Event> event;
    std::shared_ptr<Thread> issuer;
    UserApc apc{};

    ~Notification() { if (receiver >= 0) close(receiver); }

    void cancel(u64 key) const {
        cm::Request req;
        req.op = cm::Command::Unwatch;
        req.key = key;
        req.type = id;
        cm::Reply reply;
        cm::call(req, reply);
    }

    void cleanup() const {
        cancel(master);
        if (slave) {
            cancel(slave);
            client().release_object(slave);
        }
    }

    NTSTATUS wait(bool background, u64 pid, u64 auth) const {
        // Both keys send to this endpoint. Consume only the first packet,
        // then disarm the other registration before publishing completion.
        NTSTATUS status;
        ssize_t size;
        do {
            size = recv(receiver, &status, sizeof(status), 0);
        } while (size < 0 && errno == EINTR);
        if (size != sizeof(status)) status = st::CANCELLED;
        if (slave || size != sizeof(status)) {
            if (!background || ok(client().attach_factory(pid, auth))) cleanup();
            if (background) client().disconnect();
        }
        if (AddressSpace::get().writable(iosb, sizeof(IoStatusBlock))) put_iosb(iosb, status, 0);
        else status = st::ACCESS_VIOLATION;
        if (event) ntsync::event_set(event->sync_fd);
        if (issuer) enqueue_apc(*issuer, apc);
        return status;
    }
};

NTSTATUS notify(Call& c, bool multiple) {
    int offset = multiple ? 2 : 0;
    u32 count = multiple ? c.arg32(1) : 0;
    // NT accepts at most one subordinate OBJECT_ATTRIBUTES.
    if (count > 1) return st::INVALID_PARAMETER;
    bool async = c.flag(offset + 9);
    cm::Request req;
    req.op = cm::Command::Watch;
    // REG_NOTIFY_THREAD_AGNOSTIC controls lifetime, not the change mask.
    // The watch already belongs to the key and survives issuer exit.
    req.options = c.arg32(offset + 5) & ~0x10000000u;
    req.index = c.flag(offset + 6);
    if (!req.options || (req.options & ~0xfu)) return st::INVALID_PARAMETER;
    auto n = std::make_shared<Notification>();
    auto status = key_id(c.arg(0), key_notify, n->master);
    if (!ok(status)) return status;
    n->iosb = c.arg(offset + 4);
    if (!n->iosb || !AddressSpace::get().writable(n->iosb, sizeof(IoStatusBlock)))
        return st::ACCESS_VIOLATION;
    if (async && c.arg(offset + 1)) {
        n->event = ref_as<Event>(c.arg(offset + 1), ObjType::Event, status);
        if (!n->event) return status;
    }
    if (async && c.arg(offset + 2)) {
        n->issuer = thread_ref();
        n->apc = UserApc{c.arg(offset + 2), c.arg(offset + 3), n->iosb, 0};
    }
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) return st::INSUFFICIENT_RESOURCES;
    n->receiver = pair[0];
    if (count) {
        status = open_slave(c.arg(2), n->slave);
        if (!ok(status)) {
            close(pair[1]);
            return status;
        }
    }
    do { n->id = next_id.fetch_add(1, std::memory_order_relaxed); } while (!n->id);
    req.type = n->id;
    req.key = n->master;
    if (n->event) ntsync::event_reset(n->event->sync_fd);
    cm::Reply reply;
    status = cm::call(req, reply, pair[1]);
    if (ok(status) && n->slave) {
        req.key = n->slave;
        status = cm::call(req, reply, pair[1]);
    }
    close(pair[1]);
    if (!ok(status)) {
        if (n->slave) n->cleanup();
        return status;
    }
    put_iosb(n->iosb, st::PENDING, 0);
    if (!async) return n->wait(false, 0, 0);
    try {
        std::thread([n, pid = process().pid, auth = process().auth] {
            n->wait(true, pid, auth);
        }).detach();
    } catch (const std::system_error&) {
        n->cleanup();
        put_iosb(n->iosb, st::INSUFFICIENT_RESOURCES, 0);
        return st::INSUFFICIENT_RESOURCES;
    }
    return st::PENDING;
}
}  // namespace

NTSYS(NtNotifyChangeKey) { return notify(c, false); }
NTSYS(NtNotifyChangeMultipleKeys) { return notify(c, true); }
}  // namespace nt
