#include "kernel_client.hpp"

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "fs.hpp"
#include "log.hpp"
#include "object.hpp"

namespace nt {

namespace {
thread_local int g_client_fd = -1;
}

void close_current_client_socket() {
    if (g_client_fd >= 0) {
        ::close(g_client_fd);
        g_client_fd = -1;
    }
}

using proto::BufIn;
using proto::BufOut;
using proto::Op;

namespace {

std::string socket_path() {
    if (const char* e = std::getenv("NTEMU_SERVER"); e && *e) return e;
    const char* xdg = std::getenv("XDG_RUNTIME_DIR");
    std::string dir = (xdg && *xdg) ? xdg : "/tmp";
    dir += "/ntemu-" + std::to_string(static_cast<unsigned long>(getuid()));
    ::mkdir(dir.c_str(), 0700);
    u64 h = 1469598103934665603ull;
    for (unsigned char c : fs_root()) {
        h ^= c;
        h *= 1099511628211ull;
    }
    char name[64];
    std::snprintf(name, sizeof(name), "session-%016llx.sock", static_cast<unsigned long long>(h));
    return dir + "/" + name;
}

int try_connect(const std::string& path, std::string& error) {
    int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        error = "socket() failed";
        return -1;
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (path.size() + 1 > sizeof(addr.sun_path)) {
        error = "server socket path too long";
        ::close(fd);
        return -1;
    }
    std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
    socklen_t len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path.size() + 1);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), len) == 0) return fd;
    error = std::strerror(errno);
    ::close(fd);
    return -1;
}

[[noreturn]] void fatal_connection(const std::string& why) {
    logf("fatal: kernel server connection failed: %s", why.c_str());
    _exit(70);
}

}  // namespace

KernelClient& KernelClient::get() {
    static thread_local KernelClient c;
    return c;
}

KernelClient& client() { return KernelClient::get(); }

void KernelClient::connect_server() {
    std::string path = socket_path();
    std::string err;
    int fd = try_connect(path, err);
    if (fd >= 0) {
        sock_ = fd;
        g_client_fd = fd;
        return;
    }

    // Not running: spawn a detached server process. Double-fork so the client does
    // not have to reap the long-lived server.
    pid_t p = ::fork();
    if (p < 0) fatal_connection("fork failed");
    if (p == 0) {
        ::setsid();
        pid_t p2 = ::fork();
        if (p2 != 0) _exit(0);
        int dn = ::open("/dev/null", O_RDWR | O_CLOEXEC);
        if (dn >= 0) {
            ::dup2(dn, 0);
            ::dup2(dn, 1);
            ::dup2(dn, 2);
            if (dn > 2) ::close(dn);
        }
        ::syscall(SYS_close_range, 3u, ~0u, 0);
        execl("/proc/self/exe", "ntemu", "--server", path.c_str(), static_cast<char*>(nullptr));
        _exit(127);
    }
    int st = 0;
    ::waitpid(p, &st, 0);
    for (int attempt = 0; attempt < 1000; ++attempt) {
        fd = try_connect(path, err);
        if (fd >= 0) {
            sock_ = fd;
            g_client_fd = fd;
            return;
        }
        ::usleep(2000);
    }
    fatal_connection("cannot start server at " + path + ": " + err);
}

void KernelClient::start() {
    std::lock_guard lk(mu_);
    if (sock_ >= 0) return;
    connect_server();
}

int KernelClient::call(Op op, const std::vector<u8>& body, std::vector<u8>& rsp, int send_fd, int* recv_fd) {
    if (recv_fd) *recv_fd = -1;
    if (sock_ < 0) {
        std::lock_guard lk(mu_);
        if (sock_ < 0) connect_server();
    }
    std::lock_guard lk(mu_);
    if (!proto::send_message(sock_, op, body, send_fd)) fatal_connection("send");
    Op rop{};
    int fd = -1;
    if (!proto::recv_message(sock_, rop, rsp, fd)) fatal_connection("recv");
    if (recv_fd) {
        *recv_fd = fd;
    } else if (fd >= 0) {
        ::close(fd);
    }
    return 0;
}

ProcIds KernelClient::new_process(u64 host_pid, const std::u16string& image_path, const std::u16string& cmdline) {
    BufOut o;
    o.w64(host_pid);
    o.w64(static_cast<u64>(::syscall(SYS_gettid)));
    o.wstr(image_path);
    o.wstr(cmdline);
    std::vector<u8> rsp;
    call(Op::NewProcess, o.b, rsp);
    BufIn in(rsp);
    ProcIds ids;
    ids.status = in.r32();
    if (!ok(ids.status)) return ids;
    ids.pid = in.r64();
    ids.tid = in.r64();
    ids.proc_obj = in.r64();
    ids.thread_obj = in.r64();
    ids.auth = in.r64();
    return ids;
}

void KernelClient::set_process_image(u64 pid, const std::u16string& image_path, const std::u16string& cmdline) {
    BufOut o;
    o.w64(pid);
    o.wstr(image_path);
    o.wstr(cmdline);
    std::vector<u8> rsp;
    call(Op::SetProcessImage, o.b, rsp);
}

ProcessInfo KernelClient::open_process(u64 pid) {
    BufOut o;
    o.w64(pid);
    std::vector<u8> rsp;
    call(Op::OpenProcess, o.b, rsp);
    BufIn in(rsp);
    ProcessInfo pi;
    pi.status = in.r32();
    if (!ok(pi.status)) return pi;
    pi.objid = in.r64();
    pi.pid = in.r64();
    pi.parent_pid = in.r64();
    pi.create_time = in.r64();
    pi.image_path = in.rstr();
    pi.host_pid = in.r64();
    pi.command_line = in.rstr();
    return pi;
}

ThreadInfo KernelClient::open_thread(u64 pid, u64 tid) {
    BufOut o;
    o.w64(pid);
    o.w64(tid);
    std::vector<u8> rsp;
    call(Op::OpenThread, o.b, rsp);
    BufIn in(rsp);
    ThreadInfo ti;
    ti.status = in.r32();
    if (!ok(ti.status)) return ti;
    ti.objid = in.r64();
    ti.pid = in.r64();
    ti.tid = in.r64();
    ti.start = in.r64();
    ti.param = in.r64();
    ti.teb = in.r64();
    ti.stack_base = in.r64();
    ti.stack_alloc = in.r64();
    ti.create_time = in.r64();
    ti.exit_status = in.r32();
    ti.exited = in.r8() != 0;
    ti.suspended = in.r8() != 0;
    ti.last = in.r8() != 0;
    return ti;
}

bool KernelClient::terminate_thread(u64 thread_objid, NTSTATUS status) {
    BufOut o;
    o.w64(thread_objid);
    o.w32(status);
    std::vector<u8> rsp;
    call(Op::TerminateThread, o.b, rsp);
    BufIn in(rsp);
    if (!ok(in.r32())) return false;
    return in.r8() != 0;
}

void KernelClient::terminate_process(u64 proc_objid, NTSTATUS status) {
    BufOut o;
    o.w64(proc_objid);
    o.w32(status);
    std::vector<u8> rsp;
    call(Op::TerminateProcess, o.b, rsp);
}

std::vector<ProcessInfo> KernelClient::list_processes() {
    BufOut o;
    std::vector<u8> rsp;
    call(Op::ListProcesses, o.b, rsp);
    BufIn in(rsp);
    std::vector<ProcessInfo> out;
    NTSTATUS s = in.r32();
    if (!ok(s)) return out;
    u32 n = in.r32();
    for (u32 i = 0; i < n && in.ok; ++i) {
        ProcessInfo pi;
        pi.status = st::SUCCESS;
        pi.pid = in.r64();
        pi.parent_pid = in.r64();
        pi.create_time = in.r64();
        pi.image_path = in.rstr();
        u32 nt = in.r32();
        for (u32 k = 0; k < nt && in.ok; ++k) pi.threads.push_back(in.r64());
        out.push_back(std::move(pi));
    }
    return out;
}

NameInfo KernelClient::lookup_name(const std::u16string& name) {
    BufOut o;
    o.wstr(name);
    std::vector<u8> rsp;
    call(Op::LookupName, o.b, rsp);
    BufIn in(rsp);
    NameInfo ni;
    ni.status = in.r32();
    if (!ok(ni.status)) return ni;
    ni.objid = in.r64();
    ni.kind = in.r32();
    ni.target = in.rstr();
    ni.aux = in.r32();
    return ni;
}

void KernelClient::release_object(u64 objid) {
    if (!objid) return;
    BufOut o;
    o.w64(objid);
    std::vector<u8> rsp;
    call(Op::ReleaseObject, o.b, rsp);
}

NTSTATUS KernelClient::publish_handle(u64 handle, u64 id, u32 access) {
    BufOut o;
    o.w64(handle);
    o.w64(id);
    o.w32(access);
    std::vector<u8> rsp;
    call(Op::PublishHandle, o.b, rsp);
    return BufIn(rsp).r32();
}

NTSTATUS KernelClient::duplicate_handle(u64 source_pid, u64 handle, u64 target_pid, u32 attributes,
                                     u32 access, u32 options, u64& result) {
    BufOut o;
    o.w64(source_pid);
    o.w64(handle);
    o.w64(target_pid);
    o.w32(attributes);
    o.w32(access);
    o.w32(options);
    std::vector<u8> rsp;
    call(Op::DuplicateHandle, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS status = in.r32();
    if (ok(status)) result = in.r64();
    return status;
}

NTSTATUS KernelClient::lookup_handle(u64 handle, InheritedHandle& info) {
    BufOut o;
    o.w64(handle);
    std::vector<u8> rsp;
    call(Op::LookupHandle, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS status = in.r32();
    if (ok(status)) {
        info.objid = in.r64();
        info.access = in.r32();
        info.attributes = in.r32();
    }
    return status;
}

NTSTATUS KernelClient::acquire_object(u64 objid) {
    if (!objid) return st::SUCCESS;
    BufOut o;
    o.w64(objid);
    std::vector<u8> rsp;
    call(Op::AcquireObject, o.b, rsp);
    BufIn in(rsp);
    return in.r32();
}

NameInfo KernelClient::create_directory(const std::u16string& name, bool open_if) {
    BufOut o;
    o.wstr(name);
    o.w8(open_if ? 1 : 0);
    std::vector<u8> rsp;
    call(Op::CreateDirectory, o.b, rsp);
    BufIn in(rsp);
    NameInfo ni;
    ni.status = in.r32();
    if (!ok(ni.status)) return ni;
    ni.objid = in.r64();
    ni.kind = static_cast<u32>(ObjType::Directory);
    return ni;
}

std::vector<DirEntry> KernelClient::list_directory(u64 objid, NTSTATUS& status) {
    BufOut o;
    o.w64(objid);
    std::vector<u8> rsp;
    call(Op::ListDirectory, o.b, rsp);
    BufIn in(rsp);
    std::vector<DirEntry> out;
    status = in.r32();
    if (!ok(status)) return out;
    u32 n = in.r32();
    for (u32 i = 0; i < n && in.ok; ++i) {
        DirEntry e;
        e.name = in.rstr();
        e.kind = in.r32();
        out.push_back(std::move(e));
    }
    return out;
}

NameInfo KernelClient::create_event(const std::u16string& name, bool manual, bool initial, bool open_if) {
    BufOut o;
    o.wstr(name);
    o.w8(manual ? 1 : 0);
    o.w8(initial ? 1 : 0);
    o.w8(open_if ? 1 : 0);
    std::vector<u8> rsp;
    call(Op::CreateEvent, o.b, rsp);
    BufIn in(rsp);
    NameInfo ni;
    ni.status = in.r32();
    if (!ok(ni.status)) return ni;
    ni.objid = in.r64();
    ni.kind = static_cast<u32>(ObjType::Event);
    return ni;
}
NameInfo KernelClient::create_mutant(const std::u16string& name, bool initial, bool open_if) {
    BufOut o;
    o.wstr(name);
    o.w8(initial ? 1 : 0);
    o.w8(open_if ? 1 : 0);
    std::vector<u8> rsp;
    call(Op::CreateMutant, o.b, rsp);
    BufIn in(rsp);
    NameInfo ni;
    ni.status = in.r32();
    if (!ok(ni.status)) return ni;
    ni.objid = in.r64();
    ni.kind = static_cast<u32>(ObjType::Mutant);
    return ni;
}

NameInfo KernelClient::create_semaphore(const std::u16string& name, i32 initial, i32 maximum, bool open_if) {
    BufOut o;
    o.wstr(name);
    o.wi32(initial);
    o.wi32(maximum);
    o.w8(open_if ? 1 : 0);
    std::vector<u8> rsp;
    call(Op::CreateSemaphore, o.b, rsp);
    BufIn in(rsp);
    NameInfo ni;
    ni.status = in.r32();
    if (!ok(ni.status)) return ni;
    ni.objid = in.r64();
    ni.kind = static_cast<u32>(ObjType::Semaphore);
    return ni;
}

NameInfo KernelClient::create_completion(const std::u16string& name, bool open_if) {
    BufOut o;
    o.wstr(name);
    o.w8(open_if);
    std::vector<u8> rsp;
    call(Op::CreateCompletion, o.b, rsp);
    BufIn in(rsp);
    NameInfo ni;
    ni.status = in.r32();
    if (ok(ni.status)) {
        ni.objid = in.r64();
        ni.kind = static_cast<u32>(ObjType::IoCompletion);
    }
    return ni;
}

NTSTATUS KernelClient::post_completion(u64 id, const CompletionPacket& packet) {
    BufOut o;
    o.w64(id);
    o.raw(&packet, sizeof(packet));
    std::vector<u8> rsp;
    call(Op::PostCompletion, o.b, rsp);
    return BufIn(rsp).r32();
}

NTSTATUS KernelClient::query_completion(u64 id, u32& depth) {
    BufOut o;
    o.w64(id);
    std::vector<u8> rsp;
    call(Op::QueryCompletion, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (ok(s)) depth = in.r32();
    return s;
}

NTSTATUS KernelClient::remove_completion(u64 id, CompletionPacket* packets, u32 capacity, u32& count) {
    BufOut o;
    o.w64(id);
    o.w32(capacity);
    std::vector<u8> rsp;
    call(Op::RemoveCompletion, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (s != st::SUCCESS) return s;
    u32 n = in.r32();
    if (!n || n > capacity || in.n - in.at != n * sizeof(*packets)) return st::UNSUCCESSFUL;
    std::memcpy(packets, in.p + in.at, n * sizeof(*packets));
    count = n;
    return s;
}

NTSTATUS KernelClient::create_wait_packet(u64& id) {
    std::vector<u8> rsp;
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
    std::vector<u8> rsp;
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
    std::vector<u8> rsp;
    call(Op::CancelWaitPacket, o.b, rsp);
    return BufIn(rsp).r32();
}

NameInfo KernelClient::create_timer(const std::u16string& name, bool manual, bool open_if) {
    BufOut o;
    o.wstr(name);
    o.w8(open_if);
    o.w8(manual);
    std::vector<u8> rsp;
    call(Op::CreateTimer, o.b, rsp);
    BufIn in(rsp);
    NameInfo ni;
    ni.status = in.r32();
    if (ok(ni.status)) {
        ni.objid = in.r64();
        ni.kind = static_cast<u32>(ObjType::Timer);
    }
    return ni;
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
    std::vector<u8> rsp;
    call(Op::UpdateTimer, o.b, rsp, alert);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (ok(s) && previous) *previous = in.r8();
    return s;
}

NTSTATUS KernelClient::query_timer(u64 id, i64& remaining, u8& signaled) {
    BufOut o;
    o.w64(id);
    std::vector<u8> rsp;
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
    std::vector<u8> rsp;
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
    std::vector<u8> rsp;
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
    std::vector<u8> rsp;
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

static SectionInfo parse_section(BufIn& in, int fd) {
    SectionInfo si;
    si.status = in.r32();
    si.fd = fd;
    if (!ok(si.status)) {
        if (fd >= 0) ::close(fd);
        si.fd = -1;
        return si;
    }
    si.objid = in.r64();
    si.image = in.r8() != 0;
    si.attrs = in.r32();
    si.prot = in.r32();
    si.size = in.r64();
    si.nt_path = in.rstr();
    si.host_path = in.rstr();
    return si;
}

SectionInfo KernelClient::create_section(const std::u16string& name, bool image, bool open_if, bool acquire, u32 attrs,
                                         u32 prot, u64 size, const std::u16string& nt_path,
                                         const std::u16string& host_path, int fd) {
    BufOut o;
    o.wstr(name);
    o.w8(image ? 1 : 0);
    o.w8(open_if ? 1 : 0);
    o.w8(acquire ? 1 : 0);
    o.w32(attrs);
    o.w32(prot);
    o.w64(size);
    o.wstr(nt_path);
    o.wstr(host_path);
    std::vector<u8> rsp;
    int rfd = -1;
    call(Op::CreateSection, o.b, rsp, fd, &rfd);
    BufIn in(rsp);
    return parse_section(in, rfd);
}

SectionInfo KernelClient::open_section(const std::u16string& name) {
    BufOut o;
    o.wstr(name);
    std::vector<u8> rsp;
    int rfd = -1;
    call(Op::OpenSection, o.b, rsp, -1, &rfd);
    BufIn in(rsp);
    return parse_section(in, rfd);
}

NTSTATUS KernelClient::extend_section(u64 objid, u64 size) {
    BufOut o;
    o.w64(objid);
    o.w64(size);
    std::vector<u8> rsp;
    call(Op::ExtendSection, o.b, rsp);
    BufIn in(rsp);
    return in.r32();
}

NameInfo KernelClient::create_port(const std::u16string& name, bool csr, bool open_if, bool acquire) {
    BufOut o;
    o.wstr(name);
    o.w8(csr ? 1 : 0);
    o.w8(open_if ? 1 : 0);
    o.w8(acquire ? 1 : 0);
    std::vector<u8> rsp;
    call(Op::CreatePort, o.b, rsp);
    BufIn in(rsp);
    NameInfo ni;
    ni.status = in.r32();
    if (!ok(ni.status)) return ni;
    ni.objid = in.r64();
    ni.kind = static_cast<u32>(ObjType::Port);
    return ni;
}

NTSTATUS KernelClient::process_exit_status(u64 objid, u32& exit_status) {
    BufOut o;
    o.w64(objid);
    std::vector<u8> rsp;
    call(Op::ProcessStatus, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    exit_status = in.r32();
    return s;
}

FileInfo KernelClient::open_file(const std::string& host_path, const std::u16string& nt_path, u32 access,
                                 u32 disposition, u32 options, u32 share, u32 file_attributes) {
    BufOut o;
    o.wbytes(host_path);
    o.wstr(nt_path);
    o.w32(access);
    o.w32(disposition);
    o.w32(options);
    o.w32(share);
    o.w32(file_attributes);
    std::vector<u8> rsp;
    int rfd = -1;
    call(Op::OpenFile, o.b, rsp, -1, &rfd);
    BufIn in(rsp);
    FileInfo fi;
    fi.status = in.r32();
    fi.fd = rfd;
    if (!ok(fi.status)) {
        if (rfd >= 0) ::close(rfd);
        fi.fd = -1;
        return fi;
    }
    fi.objid = in.r64();
    fi.info = in.r32();
    fi.directory = in.r8() != 0;
    fi.delete_pending = in.r8() != 0;
    return fi;
}

static PipeInfo parse_pipe(BufIn& in, int fd) {
    PipeInfo pi;
    pi.status = in.r32();
    pi.fd = fd;
    if (!ok(pi.status)) {
        if (fd >= 0) ::close(fd);
        pi.fd = -1;
        return pi;
    }
    pi.objid = in.r64();
    pi.name = in.rstr();
    pi.message = in.r8();
    return pi;
}

PipeInfo KernelClient::create_pipe(const std::u16string& name, u32 options, bool message, bool read_message,
                                   bool exclusive, u32 limit, i64 timeout) {
    BufOut o;
    o.wstr(name);
    o.w32(options);
    o.w8(message);
    o.w8(read_message);
    o.w8(exclusive);
    o.w32(limit);
    o.w64(timeout);
    std::vector<u8> rsp;
    int rfd = -1;
    call(Op::CreatePipe, o.b, rsp, -1, &rfd);
    BufIn in(rsp);
    return parse_pipe(in, rfd);
}

NTSTATUS KernelClient::wait_pipe(const std::u16string& name, int& fd, i64& timeout) {
    BufOut o;
    o.wstr(name);
    std::vector<u8> rsp;
    call(Op::WaitPipe, o.b, rsp, -1, &fd);
    BufIn in(rsp);
    NTSTATUS status = in.r32();
    if (status == st::PENDING) timeout = in.r64();
    return status;
}

PipeInfo KernelClient::open_pipe(const std::u16string& name, u32 options) {
    BufOut o;
    o.wstr(name);
    o.w32(options);
    std::vector<u8> rsp;
    int rfd = -1;
    call(Op::OpenPipe, o.b, rsp, -1, &rfd);
    BufIn in(rsp);
    return parse_pipe(in, rfd);
}

NTSTATUS KernelClient::set_pipe_mode(u64 id, bool read_message) {
    BufOut o;
    o.w64(id);
    o.w8(read_message);
    std::vector<u8> rsp;
    call(Op::SetPipeMode, o.b, rsp);
    BufIn in(rsp);
    return in.r32();
}

NTSTATUS KernelClient::listen_pipe(u64 objid, int& fd) {
    BufOut o;
    o.w64(objid);
    std::vector<u8> rsp;
    call(Op::ListenPipe, o.b, rsp, -1, &fd);
    BufIn in(rsp);
    return in.r32();
}

NTSTATUS KernelClient::file_range(u64 id, RangeOp op, u64 start, u64 length, u32 key) {
    BufOut o;
    o.w64(id);
    o.w8(static_cast<u8>(op));
    o.w64(start);
    o.w64(length);
    o.w32(key);
    std::vector<u8> rsp;
    call(Op::FileRange, o.b, rsp);
    BufIn in(rsp);
    return in.r32();
}

NTSTATUS KernelClient::set_file_delete(u64 objid, bool pending) {
    BufOut o;
    o.w64(objid);
    o.w8(pending ? 1 : 0);
    std::vector<u8> rsp;
    call(Op::SetFileDelete, o.b, rsp);
    BufIn in(rsp);
    return in.r32();
}

NTSTATUS KernelClient::query_file(u64 objid, bool& delete_pending) {
    BufOut o;
    o.w64(objid);
    std::vector<u8> rsp;
    call(Op::QueryFile, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    delete_pending = in.r8() != 0;
    return s;
}

NTSTATUS KernelClient::rename_file(u64 objid, const std::string& new_host_path, const std::u16string& new_nt_path) {
    BufOut o;
    o.w64(objid);
    o.wbytes(new_host_path);
    o.wstr(new_nt_path);
    std::vector<u8> rsp;
    call(Op::RenameFile, o.b, rsp);
    BufIn in(rsp);
    return in.r32();
}

NTSTATUS KernelClient::attach_factory(u64 pid, u64 auth) {
    BufOut o;
    o.w64(pid);
    o.w64(auth);
    std::vector<u8> rsp;
    call(Op::AttachFactory, o.b, rsp);
    return BufIn(rsp).r32();
}

ThreadInfo KernelClient::create_thread(u64 proc_objid, u64 start, u64 param, u32 flags) {
    BufOut o;
    o.w64(proc_objid);
    o.w64(start);
    o.w64(param);
    o.w32(flags);
    std::vector<u8> rsp;
    call(Op::CreateThread, o.b, rsp);
    BufIn in(rsp);
    ThreadInfo ti;
    ti.status = in.r32();
    if (!ok(ti.status)) return ti;
    ti.tid = in.r64();
    ti.objid = in.r64();
    return ti;
}

AttachInfo KernelClient::attach_thread(u64 pid, u64 auth, u64 tid, u64 host_tid, u64 teb, u64 stack_base,
                                       u64 stack_alloc) {
    BufOut o;
    o.w64(pid);
    o.w64(auth);
    o.w64(tid);
    o.w64(host_tid);
    o.w64(teb);
    o.w64(stack_base);
    o.w64(stack_alloc);
    std::vector<u8> rsp;
    call(Op::AttachThread, o.b, rsp);
    BufIn in(rsp);
    AttachInfo ai;
    ai.status = in.r32();
    if (!ok(ai.status)) return ai;
    ai.exited = in.r8() != 0;
    ai.exit_status = in.r32();
    return ai;
}

ThreadInfo KernelClient::query_thread(u64 objid) {
    BufOut o;
    o.w64(objid);
    std::vector<u8> rsp;
    call(Op::QueryThread, o.b, rsp);
    BufIn in(rsp);
    ThreadInfo ti;
    ti.status = in.r32();
    if (!ok(ti.status)) return ti;
    ti.objid = in.r64();
    ti.pid = in.r64();
    ti.tid = in.r64();
    ti.start = in.r64();
    ti.param = in.r64();
    ti.teb = in.r64();
    ti.stack_base = in.r64();
    ti.stack_alloc = in.r64();
    ti.create_time = in.r64();
    ti.exit_status = in.r32();
    ti.exited = in.r8() != 0;
    ti.suspended = in.r8() != 0;
    ti.last = in.r8() != 0;
    return ti;
}

NTSTATUS KernelClient::set_thread_suspended(u64 objid, bool suspended, bool* prev) {
    BufOut o;
    o.w64(objid);
    o.w8(suspended ? 1 : 0);
    std::vector<u8> rsp;
    call(Op::SetThreadSuspended, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (prev) *prev = in.r8() != 0;
    return s;
}

NTSTATUS KernelClient::set_thread_info(u64 objid, u64 teb, u64 stack_base, u64 stack_alloc, int* gate_fd) {
    if (gate_fd) *gate_fd = -1;
    BufOut o;
    o.w64(objid);
    o.w64(teb);
    o.w64(stack_base);
    o.w64(stack_alloc);
    std::vector<u8> rsp;
    int rfd = -1;
    call(Op::SetThreadInfo, o.b, rsp, -1, &rfd);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (!nt::ok(s)) {
        if (rfd >= 0) ::close(rfd);
        return s;
    }
    if (gate_fd) *gate_fd = rfd;
    else if (rfd >= 0) ::close(rfd);
    return s;
}

void KernelClient::disconnect() {
    if (sock_ >= 0) {
        ::close(sock_);
        sock_ = -1;
    }
    g_client_fd = -1;
}

CreateProcessInfo KernelClient::create_process(const std::u16string& image_path, const std::u16string& cmdline,
                                               const std::u16string& cwd, u32 flags,
                                               const std::vector<InheritedHandle>& inherited,
                                               const std::string& console_sock, u64 std_in, u64 std_out, u64 std_err) {
    BufOut o;
    o.wstr(image_path);
    o.wstr(cmdline);
    o.wstr(cwd);
    o.w32(flags);
    o.w32(static_cast<u32>(inherited.size()));
    for (auto& h : inherited) {
        o.w64(h.handle);
        o.w64(h.objid);
        o.w32(h.access);
        o.w32(h.attributes);
        o.w8(h.kind);
        o.w8(h.con_kind);
        o.wbytes(h.console_sock);
    }
    o.wbytes(console_sock);
    o.w64(std_in);
    o.w64(std_out);
    o.w64(std_err);
    std::vector<u8> rsp;
    int rfd = -1;
    call(Op::CreateProcess, o.b, rsp, -1, &rfd);
    BufIn in(rsp);
    CreateProcessInfo ci;
    ci.status = in.r32();
    if (!ok(ci.status)) {
        if (rfd >= 0) ::close(rfd);
        return ci;
    }
    ci.pid = in.r64();
    ci.tid = in.r64();
    ci.proc_obj = in.r64();
    ci.thread_obj = in.r64();
    ci.auth = in.r64();
    ci.create_time = in.r64();
    ci.ready_fd = rfd;
    return ci;
}

AttachProcessInfo KernelClient::attach_process(u64 pid, u64 auth) {
    BufOut o;
    o.w64(pid);
    o.w64(auth);
    o.w64(static_cast<u64>(::getpid()));
    o.w64(static_cast<u64>(::syscall(SYS_gettid)));
    std::vector<u8> rsp;
    call(Op::AttachProcess, o.b, rsp);
    BufIn in(rsp);
    AttachProcessInfo ai;
    ai.status = in.r32();
    if (!ok(ai.status)) return ai;
    ai.pid = in.r64();
    ai.tid = in.r64();
    ai.proc_obj = in.r64();
    ai.thread_obj = in.r64();
    ai.auth = in.r64();
    ai.parent_pid = in.r64();
    ai.create_time = in.r64();
    ai.image_path = in.rstr();
    ai.cmdline = in.rstr();
    ai.cwd = in.rstr();
    ai.suspended = in.r8() != 0;
    u32 n = in.r32();
    for (u32 i = 0; i < n && in.ok; ++i) {
        InheritedHandle h;
        h.handle = in.r64();
        h.objid = in.r64();
        h.access = in.r32();
        h.attributes = in.r32();
        h.kind = in.r8();
        h.con_kind = in.r8();
        h.console_sock = in.rbytes();
        ai.inherited.push_back(h);
    }
    ai.console_sock = in.rbytes();
    for (int i = 0; i < 3; ++i) ai.std_handle[i] = in.r64();
    return ai;
}

NTSTATUS KernelClient::set_process_ready(u64 proc_obj, u64 peb, u64 image_base, u64 pp, u64 arena_base,
                                         u64 arena_size) {
    BufOut o;
    o.w64(proc_obj);
    o.w64(peb);
    o.w64(image_base);
    o.w64(pp);
    o.w64(arena_base);
    o.w64(arena_size);
    std::vector<u8> rsp;
    call(Op::SetProcessReady, o.b, rsp);
    BufIn in(rsp);
    return in.r32();
}

ProcessStateInfo KernelClient::process_state(u64 proc_obj) {
    BufOut o;
    o.w64(proc_obj);
    std::vector<u8> rsp;
    call(Op::ProcessState, o.b, rsp);
    BufIn in(rsp);
    ProcessStateInfo ps;
    ps.status = in.r32();
    if (!ok(ps.status)) return ps;
    ps.exit_status = in.r32();
    ps.host_pid = in.r64();
    ps.peb = in.r64();
    ps.image_base = in.r64();
    ps.pp = in.r64();
    ps.ready = in.r8() != 0;
    ps.exited = in.r8() != 0;
    ps.arena_base = in.r64();
    ps.arena_size = in.r64();
    return ps;
}

DescribeInfo KernelClient::describe_object(u64 objid) {
    BufOut o;
    o.w64(objid);
    std::vector<u8> rsp;
    int fd = -1;
    call(Op::DescribeObject, o.b, rsp, -1, &fd);
    BufIn in(rsp);
    DescribeInfo di;
    di.status = in.r32();
    if (!ok(di.status)) {
        if (fd >= 0) ::close(fd);
        return di;
    }
    di.type = in.r32();
    di.aux = in.r32();
    for (u64& x : di.v) x = in.r64();
    di.s1 = in.rbytes();
    di.u1 = in.rstr();
    di.u2 = in.rstr();
    di.fd = fd;
    return di;
}

RemoteAllocInfo KernelClient::remote_alloc(u64 proc_obj, u64 base, u64 size, u32 type, u32 prot) {
    BufOut o;
    o.w64(proc_obj);
    o.w64(base);
    o.w64(size);
    o.w32(type);
    o.w32(prot);
    std::vector<u8> rsp;
    call(Op::RemoteAlloc, o.b, rsp);
    BufIn in(rsp);
    RemoteAllocInfo ri;
    ri.status = in.r32();
    if (!ok(ri.status)) return ri;
    ri.base = in.r64();
    ri.size = in.r64();
    return ri;
}

NTSTATUS KernelClient::remote_free(u64 proc_obj, u64 base, u64 size, u32 type) {
    BufOut o;
    o.w64(proc_obj);
    o.w64(base);
    o.w64(size);
    o.w32(type);
    std::vector<u8> rsp;
    call(Op::RemoteFree, o.b, rsp);
    BufIn in(rsp);
    return in.r32();
}

NTSTATUS KernelClient::remote_protect(u64 proc_obj, u64 base, u64 size, u32 prot, u32& old_prot) {
    BufOut o;
    o.w64(proc_obj);
    o.w64(base);
    o.w64(size);
    o.w32(prot);
    std::vector<u8> rsp;
    call(Op::RemoteProtect, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    old_prot = in.r32();
    return s;
}

NTSTATUS KernelClient::remote_query(u64 proc_obj, u64 addr, MemInfo& out) {
    BufOut o;
    o.w64(proc_obj);
    o.w64(addr);
    std::vector<u8> rsp;
    call(Op::RemoteQuery, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (!ok(s)) return s;
    out.BaseAddress = in.r64();
    out.AllocationBase = in.r64();
    out.RegionSize = in.r64();
    u32 prot = in.r32();
    out.State = in.r32();
    out.Type = in.r32();
    u32 aprot = in.r32();
    out.AllocationProtect = aprot;
    out.Protect = prot;
    out.PartitionId = 0;
    out.pad0 = 0;
    out.pad1 = 0;
    return st::SUCCESS;
}

}  // namespace nt
