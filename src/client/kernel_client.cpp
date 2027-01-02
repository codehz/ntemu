#include "kernel_client.hpp"
#include "bootstrap.hpp"
#include "cursor.hpp"
#include "nsi_changes.hpp"
#include "registry_roots.hpp"
#include "window_wire.hpp"
#include "abi/user_shared.hpp"

#include <poll.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "fs.hpp"
#include "instance.hpp"
#include "log.hpp"
#include "object.hpp"
#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif

namespace nt {

using proto::BufIn;
using proto::BufOut;
using proto::Op;

const u64* KernelClient::map_handle_epoch() {
    std::span<const u8> rsp;
    int fd = -1;
    call(Op::HandleEpoch, {}, rsp, -1, &fd);
    if (fd < 0) return nullptr;
    auto p = ::mmap(nullptr, 4096, PROT_READ, MAP_SHARED, fd, 0);
    ::close(fd);
    return p == MAP_FAILED ? nullptr : static_cast<const u64*>(p);
}

NTSTATUS KernelClient::publish_caption_glyphs(u32 bank, const CaptionGlyphs& glyphs) {
    static_assert(sizeof(glyphs) + 16 < proto::kMaxMessage);
    BufOut out;
    out.b.reserve(sizeof(glyphs) + 4);
    out.w32(bank);
    out.raw(&glyphs, sizeof(glyphs));
    std::span<const u8> reply;
    call(Op::PublishCaptionGlyphs, out.b, reply);
    return BufIn(reply).r32();
}

namespace {

int try_connect(const char* directory, std::string& error) {
    int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        error = "socket() failed";
        return -1;
    }
    int dir = ::open(directory, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (dir >= 0) {
        auto addr = instance_address(dir);
        int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        if (rc) error = std::strerror(errno);
        ::close(dir);
        if (!rc) return fd;
    } else {
        error = std::strerror(errno);
    }
    ::close(fd);
    return -1;
}

[[noreturn]] void fatal_connection(const std::string& why) {
    logf("fatal: kernel server connection failed: %s", why.c_str());
    _exit(70);
}

int negotiate(int sock) {
    BufOut out;
    out.w32(proto::kProtocolVersion);
    out.w32(proto::kAbiProfile);
    out.wbytes(fs_root().empty() ? "/" : fs_root());
    out.wbytes(roots::trust_profile());
    Op op{};
    int fd = -1;
    std::array<u8, sizeof(u32) + sizeof(u64)> storage;
    std::span<const u8> reply;
    if (!proto::send_message(sock, Op::Hello, out.b) || !proto::recv_message(sock, op, reply, fd, storage) ||
        op != Op(0) || fd >= 0) fatal_connection("invalid server handshake");
    BufIn in(reply);
    auto status = in.r32();
    if (status == st::NOT_SUPPORTED)
        fatal_connection("incompatible kernel server protocol; restart the instance or choose another --instance");
    if (status == st::INVALID_PARAMETER) fatal_connection("instance or trust profile does not match running server");
    u64 id = in.r64();
    if (!ok(status) || !in.ok || in.at != in.n || !id) fatal_connection("incompatible server protocol or ABI");
    if (host_boot_id && host_boot_id != id) fatal_connection("runtime generation changed");
    // A new worker connection may not reinterpret existing object IDs after a restart.
    static std::atomic<u64> instance{0};
    u64 current = 0;
    if (!instance.compare_exchange_strong(current, id) && current != id) fatal_connection("server instance changed");
    return sock;
}

}  // namespace

KernelClient& KernelClient::get() {
    static thread_local KernelClient c;
    return c;
}

KernelClient& client() { return KernelClient::get(); }

void KernelClient::connect_server() {
    const char* directory = std::getenv("NTEMU_INSTANCE");
    const char* installation = std::getenv("NTEMU_ROOT");
    if (!directory || !installation) fatal_connection("missing instance environment");
    std::string err;
    int fd = try_connect(directory, err);
    if (fd >= 0) {
        sock_ = negotiate(fd);
        recv_buffer_ = std::make_unique_for_overwrite<proto::RecvBuffer>();
        return;
    }
    fatal_connection(err);
}

void KernelClient::start() {
    std::lock_guard lk(mu_);
    if (sock_ >= 0) return;
    connect_server();
}

void KernelClient::job_control(const proto::BufOut& request, std::vector<u8>& response) {
    std::span<const u8> bytes;
    call(proto::Op::JobControl, request.b, bytes);
    response.assign(bytes.begin(), bytes.end());
}

NTSTATUS KernelClient::job_memory(u64 bytes, bool release) {
    BufOut out;
    out.w64(bytes);
    out.w32(release);
    std::span<const u8> response;
    call(proto::Op::JobMemory, out.b, response);
    return BufIn(response).r32();
}

NTSTATUS KernelClient::nsi_watch(const NsiTable& table, int& fd) {
    BufOut out;
    out.raw(&table, sizeof(table));
    std::span<const u8> response;
    fd = -1;
    call(Op::NsiWatch, out.b, response, -1, &fd);
    auto status = BufIn(response).r32();
    if (response.size() == sizeof(u32) && (status == st::SUCCESS) == (fd >= 0)) return status;
    if (fd >= 0) ::close(fd);
    return st::UNSUCCESSFUL;
}

proto::BufIn KernelClient::console_request(const proto::BufOut& out, int send_fd, int* recv_fd) {
    std::span<const u8> bytes;
    call(Op::ConDrv, out.b, bytes, send_fd, recv_fd);
    return BufIn(bytes);
}

NTSTATUS KernelClient::driver_service(bool unload, const std::u16string& path) {
    BufOut q;
    q.w8(unload);
    q.wstr(path);
    std::span<const u8> bytes;
    call(Op::DriverService, q.b, bytes);
    return bytes.size() == sizeof(NTSTATUS) ? BufIn(bytes).r32() : st::UNSUCCESSFUL;
}

NTSTATUS KernelClient::driver_resolve(const std::u16string& path, u64& device, std::u16string& suffix) {
    BufOut q;
    q.wstr(path);
    if (q.b.size() > proto::kMaxPayload) return st::NAME_TOO_LONG;
    std::span<const u8> bytes;
    call(Op::DriverResolve, q.b, bytes);
    BufIn in(bytes);
    auto s = in.r32();
    if (ok(s)) {
        device = in.r64();
        suffix = in.rstr();
        if (!device) return st::UNSUCCESSFUL;
    }
    return in.ok && in.at == in.n ? s : st::UNSUCCESSFUL;
}

NTSTATUS KernelClient::driver_request(const BufOut& out, int send_fd, int* recv_fd, u64* id) {
    std::span<const u8> bytes;
    call(Op::DriverIo, out.b, bytes, send_fd, recv_fd);
    BufIn in(bytes);
    auto s = in.r32();
    if (ok(s) && id) {
        *id = in.r64();
        if (!*id || *recv_fd < 0) return st::UNSUCCESSFUL;
    }
    return in.ok && in.at == in.n ? s : st::UNSUCCESSFUL;
}

NTSTATUS KernelClient::console_host_pid(u64 object, u64& pid) {
    BufOut q;
    q.w64(object);
    std::span<const u8> bytes;
    call(Op::ConsoleHostPid, q.b, bytes);
    BufIn in(bytes);
    auto s = in.r32();
    if (ok(s)) pid = in.r64();
    return in.ok ? s : st::UNSUCCESSFUL;
}

NTSTATUS KernelClient::get_console(u64 pid, std::string& key) {
    key.clear();
    proto::BufOut out;
    out.w64(pid);
    std::span<const u8> response;
    call(Op::GetConsole, out.b, response);
    proto::BufIn in(response);
    auto status = in.r32();
    if (in.ok && ok(status)) key = in.rbytes();
    return in.ok ? status : st::UNSUCCESSFUL;
}

int KernelClient::user_shared_fd() {
    int fd;
    std::span<const u8> response;
    call(Op::UserShared, {}, response, -1, &fd);
    return fd;
}

u32 KernelClient::create_menu(bool popup) {
    proto::BufOut out;
    out.w32(popup);
    std::span<const u8> response;
    call(Op::CreateMenu, out.b, response);
    proto::BufIn in(response);
    return ok(in.r32()) ? in.r32() : 0;
}

u32 KernelClient::change_menu(u64 handle, u32 action, u32 pos, u32 flags, const UserMenuItem& v,
                              const std::u16string& text) {
    BufOut out;
    out.w64(handle);
    for (auto word : {action, pos, flags, v.type, v.state, v.id}) out.w32(word);
    for (auto word : {v.submenu, v.checked, v.unchecked, v.data, v.bitmap}) out.w64(word);
    out.w32(v.caption_width);
    out.w32(v.shortcut_width);
    out.w32(v.text_height);
    out.wstr(text);
    std::span<const u8> response;
    call(Op::ChangeMenu, out.b, response);
    BufIn in(response);
    return ok(in.r32()) ? in.r32() : UINT32_MAX;
}

bool KernelClient::destroy_menu(u64 handle) {
    proto::BufOut out;
    out.w64(handle);
    std::span<const u8> response;
    call(Op::DestroyMenu, out.b, response);
    proto::BufIn in(response);
    return ok(in.r32()) && in.ok;
}

u32 KernelClient::system_icon(u32 type, u32 id) {
    BufOut out;
    out.w32(type);
    out.w32(id);
    std::span<const u8> response;
    call(Op::SystemIcon, out.b, response);
    BufIn in(response);
    return ok(in.r32()) ? in.r32() : 0;
}

u32 KernelClient::create_cursor() {
    std::span<const u8> response;
    call(Op::CreateCursor, {}, response);
    BufIn in(response);
    return ok(in.r32()) ? in.r32() : 0;
}

bool KernelClient::publish_cursor(u64 handle, u32 width, u32 height, u32 x, u32 y, std::span<const u32> pixels) {
    int fd = memfd_create("ntemu-cursor", MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL);
    if (fd < 0) return false;
    auto size = pixels.size_bytes();
    if (pwrite(fd, pixels.data(), size, 0) != ssize_t(size) ||
        fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) < 0) {
        ::close(fd);
        return false;
    }
    BufOut out;
    out.w64(handle);
    out.w32(width);
    out.w32(height);
    out.w32(x);
    out.w32(y);
    std::span<const u8> response;
    call(Op::PublishCursor, out.b, response, fd);
    ::close(fd);
    BufIn in(response);
    return ok(in.r32()) && in.ok;
}

bool KernelClient::publish_animation(u64 handle, const CursorSequence& sequence) {
    size_t bytes = 16 + 8 * (sequence.frames.size() + sequence.steps.size());
    if (bytes > proto::kMaxPayload) return false;
    BufOut out;
    out.b.reserve(bytes);
    out.w64(handle);
    out.w32(sequence.frames.size());
    out.w32(sequence.steps.size());
    for (auto frame : sequence.frames) out.w64(frame);
    for (auto step : sequence.steps) {
        out.w32(step.frame);
        out.w32(step.jiffies);
    }
    std::span<const u8> response;
    call(Op::PublishAnimation, out.b, response);
    BufIn in(response);
    return ok(in.r32()) && in.ok;
}

bool KernelClient::destroy_cursor(u64 handle) {
    BufOut out;
    out.w64(handle);
    std::span<const u8> response;
    call(Op::DestroyCursor, out.b, response);
    BufIn in(response);
    return ok(in.r32()) && in.ok;
}

WindowReply KernelClient::window(const WindowRequest& request) {
    WindowReply reply;
    std::span<const u8> response;
    if (request.op == WindowOp::Lookup || request.op == WindowOp::GetPlacement) {
        const u32 query[] = {static_cast<u32>(request.op), request.flags,
                             u32(request.window.hwnd), u32(request.window.hwnd >> 32)};
        call(Op::Window, {reinterpret_cast<const u8*>(query), sizeof(query)}, response);
    } else {
        BufOut out;
        out.b.reserve(256);
        out.w32(static_cast<u32>(request.op));
        proto::write_window(out, request.window, request.op == WindowOp::Create);
        out.w64(request.value);
        out.wi32(request.index);
        out.w32(request.flags);
        out.wstr(request.name);
        if (request.op == WindowOp::SetPlacement) proto::write_placement(out, request.placement);
        if (out.b.size() > proto::kMaxPayload) {
            reply.error = 87;
            return reply;
        }
        call(Op::Window, out.b, response);
    }
    BufIn in(response);
    reply.error = in.r32();
    if (in.ok && !reply.error) {
        reply.window = proto::read_window(in);
        reply.window.dark_caption = in.r32() != 0;
        reply.value = in.r64();
        auto count = in.r32();
        while (count-- && in.ok) reply.handles.push_back(in.r64());
        if (request.op == WindowOp::GetPlacement) reply.placement = proto::read_placement(in);
    }
    if (!in.ok || in.at != in.n) reply.error = 31;
    return reply;
}

QueueReply KernelClient::user_queue(const QueueRequest& r, int* wait_fd) {
    if (wait_fd) *wait_fd = -1;
    const u32 prefix[] = {static_cast<u32>(r.op), r.tid, r.first, r.last, r.flags, r.msg.message};
    const u64 fields[] = {r.msg.wparam, r.msg.lparam, r.msg.hwnd, r.msg.cookie};
    std::array<u8, sizeof(prefix) + sizeof(fields)> out;
    std::memcpy(out.data(), prefix, sizeof(prefix));
    std::memcpy(out.data() + sizeof(prefix), fields, sizeof(fields));
    int received;
    std::span<const u8> response;
    call(Op::UserQueue, out, response, -1, &received);
    proto::BufIn in(response);
    QueueReply reply;
    reply.status = in.r32();
    if (received >= 0 && (!ok(reply.status) || queue_event_ >= 0)) {
        ::close(received);
        fatal_connection("unexpected queue event");
    }
    if (ok(reply.status)) {
        reply.result = in.r32();
        auto waiting = in.r32();
        if (!in.ok || waiting > 1 || (waiting && received < 0 && queue_event_ < 0) || (!waiting && received >= 0))
            fatal_connection("invalid queue wait reply");
        if (received >= 0) queue_event_ = received;
        if (waiting && wait_fd) *wait_fd = queue_event_;
        if (reply.result == QueueReply::win_event &&
            (r.op == QueueOp::Get || r.op == QueueOp::Peek || r.op == QueueOp::PollSend)) {
            reply.event = {in.r64(), in.r64(), in.r32(), 0, in.r64(), in.ri32(), in.ri32(), in.r32(), in.r32()};
            if (!in.ok || in.at != in.n) reply.status = st::UNSUCCESSFUL;
            return reply;
        }
        if (reply.result && (r.op == QueueOp::Get || r.op == QueueOp::Peek ||
                             r.op == QueueOp::Send || r.op == QueueOp::PollSend ||
                             r.op == QueueOp::SetTimer ||
                             r.op == QueueOp::UpdateRegion || r.op == QueueOp::BeginPaint))
            reply.msg = {in.r32(), in.r32(), in.r64(), in.r64(), in.r64(), in.r64()};
        if (reply.result && (r.op == QueueOp::Get || r.op == QueueOp::Peek)) {
            reply.msg.x = i32(in.r32());
            reply.msg.y = i32(in.r32());
        }
    }
    if (!in.ok || in.at != in.n) reply.status = st::UNSUCCESSFUL;
    return reply;
}

UserReply KernelClient::user_object(UserOp op, u64 id, u32 access, std::u16string_view name, u64 thread) {
    UserReply result;
    if (name.size() > 255) {
        result.status = st::OBJECT_NAME_INVALID;
        return result;
    }
    proto::BufOut out;
    out.w32(static_cast<u32>(op));
    out.w64(id);
    out.w32(access);
    out.wstr(std::u16string(name));
    out.w64(thread);
    std::span<const u8> response;
    call(Op::UserObject, out.b, response);
    proto::BufIn in(response);
    result.status = in.r32();
    if (in.ok && ok(result.status)) {
        result.id = in.r64();
        result.access = in.r32();
        result.name = in.rstr();
        result.visible = in.r32() != 0;
        u32 count = in.r32();
        while (count-- && in.ok) result.names.push_back(in.rstr());
    }
    if (!in.ok) result.status = st::UNSUCCESSFUL;
    return result;
}

NTSTATUS KernelClient::ipc(Ipc& io, int& wait_fd) {
    wait_fd = -1;
    if (io.data.size() > 56 * 1024 || io.name.size() > 32767) return st::INVALID_PARAMETER;
    proto::BufOut out;
    io.encode(out);
    if (out.b.size() > proto::kMaxPayload) return st::INVALID_PARAMETER;
    std::span<const u8> response;
    call(Op::IpcControl, out.b, response, -1, &wait_fd);
    proto::BufIn in(response);
    auto status = in.r32();
    if (!in.ok || ((status == st::SUCCESS || status == st::PENDING || status == st::BUFFER_TOO_SMALL) &&
                   !io.decode(in))) {
        if (wait_fd >= 0) ::close(wait_fd);
        wait_fd = -1;
        return st::UNSUCCESSFUL;
    }
    if (io.action != IpcAction::IdentifySender) io.impersonation = 0;
    return status;
}

NTSTATUS KernelClient::atom_request(proto::AtomOp op, std::u16string_view name, u16& id,
                                    std::u16string* result, u16* refs, bool* pinned, std::vector<u16>* ids) {
    if (name.size() > 255) return st::INVALID_PARAMETER;
    proto::BufOut out;
    out.w32(static_cast<u32>(op));
    out.w32(id);
    out.w32(name.size());
    if (!name.empty()) out.raw(name.data(), name.size() * 2);
    std::span<const u8> response;
    call(Op::Atom, out.b, response);
    proto::BufIn in(response);
    auto status = in.r32();
    if (!in.ok) return st::UNSUCCESSFUL;
    if (status != st::SUCCESS) return status;
    if (ids) {
        auto count = in.r32();
        if (count > 0x4000 || in.n - in.at != count * 2) return st::UNSUCCESSFUL;
        ids->resize(count);
        if (count) std::memcpy(ids->data(), in.p + in.at, count * 2);
        in.at += count * 2;
    } else if (result) {
        auto usage = in.r32(), flags = in.r32();
        *result = in.rstr();
        if (refs) *refs = usage;
        if (pinned) *pinned = flags != 0;
    } else if (op != proto::AtomOp::Delete && op != proto::AtomOp::DeleteClass) {
        id = in.r32();
    }
    return in.ok && in.at == in.n ? st::SUCCESS : st::UNSUCCESSFUL;
}

NTSTATUS KernelClient::add_class_atom(std::u16string_view name, u16& id) {
    id = 0;
    return atom_request(proto::AtomOp::AddClass, name, id);
}

NTSTATUS KernelClient::delete_class_atom(u16 id) {
    return atom_request(proto::AtomOp::DeleteClass, {}, id);
}

NTSTATUS KernelClient::add_atom(std::u16string_view name, u16& id, bool pin) {
    id = 0;
    return atom_request(pin ? proto::AtomOp::Pin : proto::AtomOp::Add, name, id);
}

NTSTATUS KernelClient::find_atom(std::u16string_view name, u16& id) {
    id = 0;
    return atom_request(proto::AtomOp::Find, name, id);
}

NTSTATUS KernelClient::register_window_message(std::u16string_view name, u16& id) {
    id = 0;
    return atom_request(proto::AtomOp::RegisterMessage, name, id);
}

NTSTATUS KernelClient::delete_atom(u16 id) {
    return atom_request(proto::AtomOp::Delete, {}, id);
}

NTSTATUS KernelClient::query_atom(u16 id, std::u16string& name, u16* refs, bool* pinned) {
    return atom_request(proto::AtomOp::Query, {}, id, &name, refs, pinned);
}

NTSTATUS KernelClient::list_atoms(std::vector<u16>& ids) {
    u16 id = 0;
    return atom_request(proto::AtomOp::List, {}, id, nullptr, nullptr, nullptr, &ids);
}

int KernelClient::connect_font(u64& generation) {
    std::span<const u8> rsp;
    int channel;
    call(Op::ConnectFont, {}, rsp, -1, &channel);
    BufIn in(rsp);
    auto status = in.r32();
    if (channel < 0) return -1;
    generation = in.r64();
    if (!ok(status) || !in.ok || !generation) {
        close(channel);
        return -1;
    }
    return channel;
}

NTSTATUS KernelClient::factory_packet(u64 port, u64 cookie, proto::FactoryPacket action, u32& outstanding) {
    BufOut out;
    out.w64(port);
    out.w64(cookie);
    out.w32(static_cast<u32>(action));
    std::span<const u8> rsp;
    call(Op::FactoryPacket, out.b, rsp);
    BufIn in(rsp);
    NTSTATUS status = in.r32();
    if (ok(status)) outstanding = in.r32();
    return in.ok ? status : st::UNSUCCESSFUL;
}

u64 KernelClient::allocate_luid() {
    // Each thread owns a disjoint range; gaps after thread exit are harmless.
    static thread_local u64 next = 0, end = 0;
    if (next == end) {
        std::span<const u8> rsp;
        call(Op::AllocateLuids, {}, rsp);
        BufIn in(rsp);
        auto status = in.r32();
        next = in.r64();
        if (!ok(status) || !in.ok || !next) fatal_connection("cannot allocate LUIDs");
        end = next + proto::kLuidBatch;
    }
    return next++;
}

NTSTATUS KernelClient::bind_package(const PackageIdentity& package, const std::array<u64, 6>& objects) {
    proto::BufOut out;
    out.raw(package.sid().data(), package.sid().size());
    for (auto id : objects) out.w64(id);
    std::span<const u8> rsp;
    call(proto::Op::BindPackage, out.b, rsp);
    return proto::BufIn(rsp).r32();
}

NTSTATUS KernelClient::issue_logon(const LogonToken& data, u64& id) {
    BufOut out;
    out.raw(&data, sizeof(data));
    std::span<const u8> rsp;
    call(Op::IssueLogon, out.b, rsp);
    BufIn in(rsp);
    auto status = in.r32();
    if (ok(status)) id = in.r64();
    return in.ok ? status : st::UNSUCCESSFUL;
}

NTSTATUS KernelClient::duplicate_session_token(u32 request, u64 handle, u64& id, u64& luid) {
    BufOut out;
    out.w32(request);
    out.w64(handle);
    std::span<const u8> rsp;
    call(Op::DuplicateSessionToken, out.b, rsp);
    BufIn in(rsp);
    auto status = in.r32();
    if (ok(status)) {
        id = in.r64();
        luid = in.r64();
    }
    return in.ok && in.at == in.n ? status : st::UNSUCCESSFUL;
}

NTSTATUS KernelClient::set_token_policy(u64 id, u32 cls, u64 value, const DefaultDacl& dacl) {
    BufOut out;
    out.w64(id);
    out.w32(cls);
    out.w64(value);
    if (dacl) {
        if (dacl->size() > proto::kMaxMessage - sizeof(LogonToken) - 64) return st::NOT_SUPPORTED;
        out.raw(dacl->data(), dacl->size());
    }
    std::span<const u8> rsp;
    call(Op::SetTokenPolicy, out.b, rsp);
    BufIn in(rsp);
    auto status = in.r32();
    return in.ok ? status : st::UNSUCCESSFUL;
}

NTSTATUS KernelClient::read_logon(u64 id, LogonToken& data, DefaultDacl& dacl) {
    BufOut out;
    out.w64(id);
    std::span<const u8> rsp;
    call(Op::ReadLogon, out.b, rsp);
    BufIn in(rsp);
    auto status = in.r32();
    if (!ok(status)) return status;
    if (!in.ok || in.n - in.at < sizeof(data)) return st::UNSUCCESSFUL;
    std::memcpy(&data, in.p + in.at, sizeof(data));
    in.at += sizeof(data);
    if (in.at != in.n) dacl = std::make_shared<const std::vector<u8>>(in.p + in.at, in.p + in.n);
    return st::SUCCESS;
}

NTSTATUS KernelClient::wnf(const BufOut& request, std::vector<u8>& response) {
    std::span<const u8> bytes;
    call(Op::Wnf, request.b, bytes);
    response.assign(bytes.begin(), bytes.end());
    if (response.size() < sizeof(u32)) return st::UNSUCCESSFUL;
    return BufIn(response).r32();
}

NTSTATUS KernelClient::trace(const BufOut& request, std::vector<u8>& response, int consumer_fd) {
    std::span<const u8> bytes;
    call(Op::Trace, request.b, bytes, consumer_fd);
    response.assign(bytes.begin(), bytes.end());
    if (response.size() < sizeof(u32)) return st::UNSUCCESSFUL;
    return BufIn(response).r32();
}

NTSTATUS KernelClient::register_security_provider(bool ksec) {
    std::span<const u8> rsp;
    call(ksec ? Op::ConnectKsec : Op::RegisterSecurityProvider, {}, rsp);
    BufIn in(rsp);
    auto status = in.r32();
    return in.ok ? status : st::UNSUCCESSFUL;
}

NTSTATUS KernelClient::session_change(u32 session, u32 sequence, u32 event, u32 state, u32 previous) {
    BufOut out;
    out.w32(session);
    out.w32(sequence);
    out.w32(event);
    out.w32(state);
    out.w32(previous);
    std::span<const u8> rsp;
    call(Op::SessionChange, out.b, rsp);
    BufIn in(rsp);
    auto status = in.r32();
    return in.ok ? status : st::UNSUCCESSFUL;
}

NTSTATUS KernelClient::ksec_memory(bool encrypt, bool console_user, std::span<u8> data) {
    if (data.size() > proto::kMaxMessage - 16) return st::INVALID_PARAMETER;
    BufOut out;
    out.w32((encrypt ? 1 : 0) | (console_user ? 2 : 0));
    out.raw(data.data(), data.size());
    std::span<const u8> rsp;
    call(Op::KsecMemory, out.b, rsp);
    BufIn in(rsp);
    auto status = in.r32();
    if (!in.ok || (ok(status) && in.at + data.size() != in.n)) status = st::UNSUCCESSFUL;
    if (ok(status)) std::memcpy(data.data(), in.p + in.at, data.size());
    explicit_bzero(out.b.data(), out.b.size());
    explicit_bzero(recv_buffer_->data(), rsp.size());
    return status;
}

void KernelClient::call(Op op, std::span<const u8> body, std::span<const u8>& rsp, int send_fd, int* recv_fd) {
    if (recv_fd) *recv_fd = -1;
    std::lock_guard lk(mu_);
    if (sock_ < 0) connect_server();
    if (body.size() > proto::kMaxPayload) {
        // A local encoding error must not tear down a healthy runtime connection.
        constexpr NTSTATUS invalid = st::INVALID_PARAMETER;
        std::memcpy(recv_buffer_->data(), &invalid, sizeof(invalid));
        rsp = std::span(*recv_buffer_).first(sizeof(invalid));
        return;
    }
    if (!proto::send_message(sock_, op, body, send_fd)) fatal_connection("send");
    Op rop{};
    int fd = -1;
    if (!proto::recv_message(sock_, rop, rsp, fd, *recv_buffer_) || rop != Op(0)) fatal_connection("invalid reply");
    if (recv_fd) {
        *recv_fd = fd;
    } else if (fd >= 0) {
        ::close(fd);
    }
}

void KernelClient::disconnect() {
    completion_active_ = false;
    if (queue_event_ >= 0) {
        ::close(queue_event_);
        queue_event_ = -1;
    }
    recv_buffer_.reset();
    if (sock_ >= 0) {
        ::close(sock_);
        sock_ = -1;
    }
}

}  // namespace nt
