#include "kernel_client.hpp"

#include <unistd.h>
#include <cstring>

#include "boot.hpp"
#include "object.hpp"
#include "key_security.hpp"
#include "restrictions_wire.hpp"
#include "syscall.hpp"

namespace nt {

using proto::BufIn;
using proto::BufOut;
using proto::Op;

NameInfo KernelClient::create_sync(Op op, const BufOut& request, u32 kind) {
    std::span<const u8> rsp;
    NameInfo ni;
    call(op, request.b, rsp, -1, &ni.sync_fd);
    BufIn in(rsp);
    ni.status = in.r32();
    if (ok(ni.status)) {
        ni.objid = in.r64();
        ni.canonical = in.rstr();
        ni.kind = kind;
    }
    // An existing event gets its descriptor with the subsequent access check.
    const bool expect_fd = ok(ni.status) && (op != Op::CreateEvent || ni.status == st::SUCCESS);
    if (!in.ok || in.at != in.n || expect_fd != (ni.sync_fd >= 0)) {
        if (ni.sync_fd >= 0) ::close(ni.sync_fd);
        if (ni.objid) release_object(ni.objid);
        ni = {};
        ni.status = st::UNSUCCESSFUL;
    }
    return ni;
}

NameInfo KernelClient::create_event(const std::u16string& name, bool manual, bool initial, u32 flags,
                                    std::vector<u8> security) {
    BufOut o;
    o.wstr(name);
    o.w8(manual ? 1 : 0);
    o.w8(initial ? 1 : 0);
    o.w32(flags);
    restrictions_wire::put_dacl(o, cm::effective_subject().default_dacl);
    if (o.b.size() + security.size() > proto::kMaxPayload) {
        NameInfo invalid{};
        invalid.status = st::INVALID_PARAMETER;
        return invalid;
    }
    if (!security.empty()) o.raw(security.data(), security.size());
    return create_sync(Op::CreateEvent, o, static_cast<u32>(ObjType::Event));
}

NTSTATUS KernelClient::object_security(u64 id, u32 mode, u32 value, std::vector<u8>& out, u32& granted, int* event) {
    BufOut o;
    o.w64(id);
    o.w32(event ? 3 : mode);
    o.w32(value);
    auto subject = cm::effective_subject();
    o.w32(subject.groups);
    o.w32(subject.privileges);
    o.w32(subject.integrity);
    restrictions_wire::put(o, subject.restrictions);
    if (mode == 2 && o.b.size() + out.size() > proto::kMaxPayload) return st::INVALID_PARAMETER;
    if (mode == 2 && !out.empty()) o.raw(out.data(), out.size());
    std::span<const u8> rsp;
    call(Op::ObjectSecurity, o.b, rsp, -1, event);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (!in.ok || !ok(s)) return in.ok ? s : st::UNSUCCESSFUL;
    if (mode == 0) {
        granted = in.r32();
        return in.ok && in.at == in.n && (!event || *event >= 0) ? s : st::UNSUCCESSFUL;
    }
    if (!in.ok) return st::UNSUCCESSFUL;
    out.assign(in.p + in.at, in.p + in.n);
    return in.ok ? s : st::UNSUCCESSFUL;
}

NTSTATUS KernelClient::check_object_access(u64 id, u32 desired, u32& granted, int* event) {
    std::vector<u8> ignored;
    return object_security(id, 0, desired, ignored, granted, event);
}
NameInfo KernelClient::create_mutant(const std::u16string& name, bool initial, u32 flags) {
    BufOut o;
    o.wstr(name);
    o.w8(initial ? 1 : 0);
    o.w32(flags);
    return create_sync(Op::CreateMutant, o, static_cast<u32>(ObjType::Mutant));
}

NameInfo KernelClient::create_semaphore(const std::u16string& name, i32 initial, i32 maximum, u32 flags) {
    BufOut o;
    o.wstr(name);
    o.wi32(initial);
    o.wi32(maximum);
    o.w32(flags);
    return create_sync(Op::CreateSemaphore, o, static_cast<u32>(ObjType::Semaphore));
}

NameInfo KernelClient::create_completion(const std::u16string& name, u32 flags, u32 concurrency) {
    BufOut o;
    o.wstr(name);
    o.w32(flags);
    o.w32(concurrency ? concurrency : g_config.cpus);
    return create_sync(Op::CreateCompletion, o, static_cast<u32>(ObjType::IoCompletion));
}

NTSTATUS KernelClient::post_completion(u64 id, const CompletionPacket& packet, bool release) {
    const u64 fields[] = {id, packet.key, packet.context, packet.iosb.Status, packet.iosb.Information, release};
    std::span<const u8> rsp;
    call(Op::PostCompletion, {reinterpret_cast<const u8*>(fields), sizeof(fields)}, rsp);
    return rsp.size() == sizeof(u32) ? BufIn(rsp).r32() : st::UNSUCCESSFUL;
}

NTSTATUS KernelClient::query_completion(u64 id, u32& depth) {
    BufOut o;
    o.w64(id);
    std::span<const u8> rsp;
    call(Op::QueryCompletion, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (ok(s)) depth = in.r32();
    return s;
}

NTSTATUS KernelClient::observe_completion(u64 id, proto::CompletionSnapshot& snapshot, int& fd) {
    BufOut o;
    o.w64(id);
    std::span<const u8> rsp;
    call(Op::ObserveCompletion, o.b, rsp, -1, &fd);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (s == st::SUCCESS && fd >= 0) {
        proto::CompletionSnapshot value{in.r32(), in.r32(), in.r32(), in.r64()};
        if (in.ok && in.at == in.n) {
            snapshot = value;
            return s;
        }
    }
    if (fd >= 0) ::close(fd);
    fd = -1;
    return !in.ok || s == st::SUCCESS ? st::UNSUCCESSFUL : s;
}

NTSTATUS KernelClient::set_completion_concurrency(u64 id, u32 limit) {
    BufOut o;
    o.w64(id);
    o.w32(limit ? limit : g_config.cpus);
    std::span<const u8> rsp;
    call(Op::SetCompletionConcurrency, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    return in.ok && in.at == in.n ? s : st::UNSUCCESSFUL;
}

NTSTATUS KernelClient::completion_activity(bool active) {
    BufOut o;
    o.w32(active);
    std::span<const u8> rsp;
    call(Op::CompletionActivity, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    return in.ok && in.at == in.n ? s : st::UNSUCCESSFUL;
}

void KernelClient::CompletionPause::pause(KernelClient& owner, u64 wait_target) {
    if (owner.completion_active_ && owner.completion_activity(false) == st::SUCCESS) {
        if (t_self) t_self->worker_wait.store(wait_target, std::memory_order_relaxed);
        owner_ = &owner;
    }
}

KernelClient::CompletionPause::~CompletionPause() {
    if (owner_ && t_self) t_self->worker_wait.store(0, std::memory_order_relaxed);
    if (owner_ && owner_->completion_active_ && owner_->completion_activity(true) != st::SUCCESS)
        owner_->completion_active_ = false;
}

NTSTATUS KernelClient::remove_completion(u64 id, CompletionPacket* packets, u32 capacity, u32& count) {
    BufOut o;
    o.w64(id);
    o.w32(capacity);
    std::span<const u8> rsp;
    call(Op::RemoveCompletion, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (!in.ok) return st::UNSUCCESSFUL;
    if (s == st::TIMEOUT) completion_active_ = false;
    if (s != st::SUCCESS) return s;
    u32 n = in.r32();
    if (!n || n > capacity || in.n - in.at != n * sizeof(*packets)) return st::UNSUCCESSFUL;
    std::memcpy(packets, in.p + in.at, n * sizeof(*packets));
    count = n;
    completion_active_ = true;
    return s;
}

NTSTATUS KernelClient::create_wait_packet(u64& id) {
    std::span<const u8> rsp;
    call(Op::CreateWaitPacket, {}, rsp);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (ok(s)) id = in.r64();
    return s;
}

NTSTATUS KernelClient::associate_wait_packet(u64 id, u64 port, u64 target, const CompletionPacket& packet, u8* signaled) {
    BufOut o;
    o.w64(id);
    o.w64(port);
    o.w64(target);
    o.raw(&packet, sizeof(packet));
    std::span<const u8> rsp;
    call(Op::AssociateWaitPacket, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (ok(s) && signaled) *signaled = in.r8();
    return s;
}

NTSTATUS KernelClient::cancel_wait_packet(u64 id, bool remove) {
    BufOut o;
    o.w64(id);
    o.w8(remove);
    std::span<const u8> rsp;
    call(Op::CancelWaitPacket, o.b, rsp);
    return BufIn(rsp).r32();
}

NameInfo KernelClient::create_timer(const std::u16string& name, bool manual, u32 flags) {
    BufOut o;
    o.wstr(name);
    o.w32(flags);
    o.w8(manual);
    return create_sync(Op::CreateTimer, o, static_cast<u32>(ObjType::Timer));
}

NTSTATUS KernelClient::update_timer(u64 id, bool arm, u64 deadline, u64 period, u8* previous,
                                    u64 routine, u64 context, int alert) {
    BufOut o;
    o.w64(id);
    o.w8(arm);
    o.w64(deadline);
    o.w64(period);
    o.w64(routine);
    o.w64(context);
    std::span<const u8> rsp;
    call(Op::UpdateTimer, o.b, rsp, alert);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (ok(s) && previous) *previous = in.r8();
    return s;
}

NTSTATUS KernelClient::query_timer(u64 id, i64& remaining, u8& signaled) {
    BufOut o;
    o.w64(id);
    std::span<const u8> rsp;
    call(Op::QueryTimer, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (ok(s)) {
        remaining = in.ri64();
        signaled = in.r8();
    }
    return s;
}

bool KernelClient::take_timer_apc(u64& routine, u64& context, u64& time) {
    std::span<const u8> rsp;
    call(Op::TakeTimerApc, {}, rsp);
    BufIn in(rsp);
    if (in.r32() != st::SUCCESS) return false;
    routine = in.r64();
    context = in.r64();
    time = in.r64();
    return true;
}

NTSTATUS KernelClient::get_sync_fd(u64 objid, int& fd) {
    fd = -1;
    BufOut o;
    o.w64(objid);
    std::span<const u8> rsp;
    int rfd = -1;
    call(Op::GetSyncFd, o.b, rsp, -1, &rfd);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (!ok(s)) {
        if (rfd >= 0) ::close(rfd);
        return s;
    }
    if (rfd < 0) return st::UNSUCCESSFUL;
    fd = rfd;
    return st::SUCCESS;
}

int KernelClient::ntsync_device() {
    static std::mutex mu;
    static int cached = -1;
    static bool attempted = false;
    std::lock_guard lk(mu);
    if (attempted) return cached;
    attempted = true;
    BufOut o;
    std::span<const u8> rsp;
    int rfd = -1;
    call(Op::GetNtsyncDevice, o.b, rsp, -1, &rfd);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (ok(s) && rfd >= 0) {
        cached = rfd;
        return cached;
    }
    if (rfd >= 0) ::close(rfd);
    return -1;
}

int ntsync_device_fd() { return client().ntsync_device(); }

}  // namespace nt
