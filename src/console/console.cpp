// Client side of the Windows console: \Device\ConDrv objects and requests to the console host.
#include "console.hpp"

#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "boot.hpp"
#include "conproto.hpp"
#include "fs.hpp"
#include "image.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "ntsync.hpp"
#include "protocol.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {

namespace {

std::recursive_mutex console_mu;
std::weak_ptr<File> connection;
u64 generation = 0;
std::string g_console_sock;
int g_console_keep = -1;
std::atomic<u64> ctrl_routine{0};
std::atomic<u32> g_sock_seq{0};
struct ConsoleConnection {
    int fd = -1;
    u64 generation = 0;
    void reset() {
        if (fd >= 0) ::close(fd);
        fd = -1;
    }
    ~ConsoleConnection() { reset(); }
};
thread_local ConsoleConnection t_console;

std::string make_addr(const std::string& path, sockaddr_un& a) {
    a = {};
    a.sun_family = AF_UNIX;
    size_t n = std::min(path.size(), sizeof(a.sun_path) - 1);
    std::memcpy(a.sun_path, path.data(), n);
    return path;
}

socklen_t addr_len(const sockaddr_un& a) {
    return static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + std::strlen(a.sun_path) + 1);
}

int connect_console(const std::string& path) {
    int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    sockaddr_un a;
    make_addr(path, a);
    int r;
    do r = ::connect(fd, reinterpret_cast<sockaddr*>(&a), addr_len(a));
    while (r != 0 && errno == EINTR);
    if (r != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

bool attach_fd(int fd) {
    proto::BufOut o;
    o.w64(process().pid);
    o.w32(process().console_group);
    o.w32(process().session_id);
    if (!conproto::send_frame(fd, conproto::Attach, o.b)) return false;
    u32 op = 0;
    std::vector<u8> rsp;
    if (!conproto::recv_frame(fd, op, rsp)) return false;
    proto::BufIn in(rsp);
    auto status = in.r32();
    return op == conproto::Attach && in.ok && ok(status);
}

int thread_console_fd() {
    std::lock_guard guard(console_mu);
    if (t_console.generation != generation) t_console.reset();
    if (t_console.fd >= 0) return t_console.fd;
    if (g_console_sock.empty()) return -1;
    int fd = connect_console(g_console_sock);
    if (fd < 0) return -1;
    t_console.fd = fd;
    t_console.generation = generation;
    return fd;
}

// Sends one request over the thread's console connection and waits for its response.
bool console_call(u32 cop, const std::vector<u8>& req, std::vector<u8>& rsp) {
    for (int attempt = 0; attempt < 2; ++attempt) {
        int fd = thread_console_fd();
        if (fd < 0) return false;
        if (!conproto::send_frame(fd, cop, req)) {
            t_console.reset();
            continue;
        }
        u32 op = 0;
        if (!conproto::recv_frame(fd, op, rsp)) {
            t_console.reset();
            continue;
        }
        return true;
    }
    return false;
}

std::string unique_socket_path() {
    const char* xdg = std::getenv("XDG_RUNTIME_DIR");
    std::string dir = (xdg && *xdg) ? xdg : "/tmp";
    dir += "/ntemu-con-" + std::to_string(static_cast<unsigned long>(::getuid()));
    ::mkdir(dir.c_str(), 0700);
    char name[96];
    u32 seq = g_sock_seq.fetch_add(1);
    std::snprintf(name, sizeof(name), "/c-%d-%u-%llu-%u.sock", static_cast<int>(::getpid()),
                  seq, static_cast<unsigned long long>(system_time_100ns()), seq);
    // Never reuse a path a live helper still owns.
    for (int attempt = 0; attempt < 100; ++attempt) {
        std::string p = dir + name;
        if (::access(p.c_str(), F_OK) != 0) return p;
        seq = g_sock_seq.fetch_add(1);
        std::snprintf(name, sizeof(name), "/c-%d-%u-%llu-%u.sock", static_cast<int>(::getpid()),
                      seq, static_cast<unsigned long long>(system_time_100ns()), seq);
    }
    return dir + name;
}

// After the framed Attach reply, the keepalive carries one byte per event.
// KernelBase owns the handler list, Ctrl+C ignore bit and default exit action.
void receive_controls(int fd, u64 epoch, std::shared_ptr<Process> proc, bool shutdown) {
    set_process_ref(proc);
    bool attached = false;
    for (;;) {
        u8 event;
        auto n = ::read(fd, &event, 1);
        if (n < 0 && errno == EINTR) continue;
        if (n != 1 || (shutdown ? event != 6 : event > 1)) break;
        if (!shutdown) {
            std::lock_guard guard(console_mu);
            if (generation != epoch) break;
        }
        if (!attached) {
            if (!ok(client().attach_factory(proc->pid, proc->auth))) break;
            attached = true;
        }
        std::shared_ptr<Thread> th;
        auto entry = ctrl_routine.load();
        if (!entry) break;
        auto s = create_guest_thread(entry, event, 0, 0, 0, th);
        if (!ok(s)) {
            LOG_INFO("[console] cannot start control routine: %x", s);
            if (shutdown) break;
            continue;
        }
        client().release_object(th->server_obj);
        spawn_guest_thread(proc, th);
        if (shutdown) {
            // Close the one-shot channel only when the guest handler returns.
            // The server remains free to service RPC and enforce its deadline.
            u32 index;
            int dev = ntsync_device_fd();
            while (ntsync::wait_any(dev, &th->sync_fd, 1, 1, UINT64_MAX, &index) == -EINTR) {}
            break;
        }
    }
    if (attached) client().disconnect();
    ::close(fd);
}

}  // namespace

void console_bind_kernelbase(u64 base) {
    if (!ctrl_routine.load()) ctrl_routine.store(pe_export(base, "CtrlRoutine"));
}

void console_watch_shutdown(int fd) {
    try {
        std::thread(receive_controls, fd, 0, process_ref(), true).detach();
    } catch (const std::system_error&) {
        ::close(fd);
        LOG_WARN("[console] cannot start shutdown receiver");
    }
}

std::string console_socket() {
    std::lock_guard guard(console_mu);
    return g_console_sock;
}
bool console_attached() {
    std::lock_guard guard(console_mu);
    return g_console_keep >= 0;
}

void console_attach(const std::string& sock) {
    std::lock_guard guard(console_mu);
    if (sock.empty() || g_console_sock == sock) return;
    console_detach();
    int fd = connect_console(sock);
    if (fd < 0) return;
    if (!attach_fd(fd) || !ok(client().set_console(sock))) {
        ::close(fd);
        return;
    }
    g_console_keep = fd;
    g_console_sock = sock;
}

void console_detach() {
    std::lock_guard guard(console_mu);
    connection.reset();
    ++generation;
    t_console.reset();
    if (g_console_keep >= 0) {
        client().set_console({});
        // Wait for membership removal before normal exit signals the process.
        ::shutdown(g_console_keep, SHUT_WR);
        pollfd p{g_console_keep, POLLIN, 0};
        ::poll(&p, 1, 1000);
        ::close(g_console_keep);
        g_console_keep = -1;
    }
    g_console_sock.clear();
}

void console_close_connection(File& file) {
    std::lock_guard guard(console_mu);
    if (connection.lock().get() == &file) console_detach();
}

void console_shutdown_process() { console_detach(); }

std::string console_alloc_socket_path() { return unique_socket_path(); }

bool console_spawn_host(const std::string& sock, bool tty, bool new_terminal, std::string& err) {
    if (new_terminal) {
        // Launch a Linux terminal emulator with the host inside its pty.
        const char* term = nullptr;
        const char* forced = std::getenv("NTEMU_TERMINAL");
        if (forced && *forced) term = forced;
        else {
            const char* envterm = std::getenv("TERMINAL");
            if (envterm && *envterm && (::access(envterm, X_OK) == 0 || ::access((std::string("/usr/bin/") + envterm).c_str(), X_OK) == 0))
                term = envterm;
            if (!term) {
                const char* candidates[] = {"foot", "alacritty", "kitty", "xterm", "gnome-terminal"};
                for (const char* c : candidates) {
                    if (::access(c, X_OK) == 0 || ::access((std::string("/usr/bin/") + c).c_str(), X_OK) == 0) {
                        term = c;
                        break;
                    }
                }
            }
            const char* disp = std::getenv("WAYLAND_DISPLAY");
            const char* xdisp = std::getenv("DISPLAY");
            if (!(disp && *disp) && !(xdisp && *xdisp)) {
                err = "no graphical display available";
                return false;
            }
        }
        if (!term || !*term) {
            err = "no terminal emulator found";
            return false;
        }
        char exe[PATH_MAX];
        ssize_t elen = ::readlink("/proc/self/exe", exe, sizeof(exe) - 1);
        if (elen <= 0) { err = "cannot resolve executable"; return false; }
        exe[elen] = 0;
        pid_t p = ::fork();
        if (p < 0) { err = "fork failed"; return false; }
        if (p == 0) {
            ::setsid();
            // The launcher is short-lived for terminals that fork a server (kitty, foot).
            // Its child host will be reparented and keeps running.
            pid_t keeper = ::fork();
            if (keeper != 0) ::_exit(0);
            ::setsid();
            int dn = ::open("/dev/null", O_RDWR | O_CLOEXEC);
            if (dn >= 0) {
                ::dup2(dn, 0);
                ::dup2(dn, 1);
                ::dup2(dn, 2);
                if (dn > 2) ::close(dn);
            }
            ::syscall(SYS_close_range, 3u, ~0u, 0);
            char ps[64];
            std::snprintf(ps, sizeof(ps), "%d", g_verbose);
            const char* base = std::strrchr(term, '/');
            base = base ? base + 1 : term;
            if (std::strstr(base, "gnome-terminal")) {
                ::execlp(term, term, "--", exe, "--console-host", sock.c_str(), "tty", ps,
                         static_cast<char*>(nullptr));
            } else {
                ::execlp(term, term, "-e", exe, "--console-host", sock.c_str(), "tty", ps,
                         static_cast<char*>(nullptr));
            }
            ::_exit(127);
        }
        int st = 0;
        while (::waitpid(p, &st, 0) < 0 && errno == EINTR) {}
        return true;
    }
    pid_t p = ::fork();
    if (p < 0) { err = "fork failed"; return false; }
    if (p == 0) {
        if (!tty) {
            ::setsid();
            pid_t p2 = ::fork();
            if (p2 != 0) ::_exit(0);
            int dn = ::open("/dev/null", O_RDWR | O_CLOEXEC);
            if (dn >= 0) {
                ::dup2(dn, 0); ::dup2(dn, 1); ::dup2(dn, 2);
                if (dn > 2) ::close(dn);
            }
            ::syscall(SYS_close_range, 3u, ~0u, 0);
        } else {
            // Keep the terminal's process group; drop unrelated descriptors.
            ::syscall(SYS_close_range, 3u, ~0u, 0);
        }
        char ps[64];
        std::snprintf(ps, sizeof(ps), "%d", g_verbose);
        const char* mode = tty ? "tty" : "hidden";
        ::execl("/proc/self/exe", "ntemu", "--console-host", sock.c_str(), mode, ps, static_cast<char*>(nullptr));
        ::_exit(127);
    }
    if (!tty) {
        int st = 0;
        while (::waitpid(p, &st, 0) < 0 && errno == EINTR) {}
    }
    return true;
}

bool console_wait_host(const std::string& sock, int timeout_ms) {
    for (int waited = 0; waited < timeout_ms; waited += 5) {
        int fd = connect_console(sock);
        if (fd >= 0) {
            ::close(fd);
            return true;
        }
        ::usleep(5000);
    }
    return false;
}

bool console_is_condrv_path(const std::u16string& path) {
    std::u16string up = upcase(path);
    if (up.rfind(u"\\??\\", 0) == 0) up = up.substr(4);
    return up.rfind(u"\\DEVICE\\CONDRV", 0) == 0;
}

bool console_is_con_device(const std::u16string& path) {
    std::u16string up = upcase(path);
    for (const char16_t* p : {u"\\??\\", u"\\\\?\\", u"\\\\.\\"})
        if (up.rfind(p, 0) == 0) { up = up.substr(4); break; }
    return up == u"CON" || up == u"CONIN$" || up == u"CONOUT$" || up == u"CONERR$";
}

std::shared_ptr<File> console_make_file(ConKind kind, const std::string& sock, int fd) {
    auto f = std::make_shared<File>();
    f->dev = File::Dev::Console;
    f->con = static_cast<u8>(kind);
    f->con_sock = sock;
    f->fd = fd;
    f->owns_fd = false;
    static const char16_t* names[] = {u"", u"\\Reference", u"\\Connect", u"\\Input", u"\\Output",
                                      u"\\Server", u"\\CurrentIn", u"\\CurrentOut"};
    f->nt_path = std::u16string(u"\\Device\\ConDrv") + names[static_cast<int>(kind)];
    return f;
}

// KernelBase supplies a server EA followed by either an NT PID or the
// desktop name for a new console. The startup Reference\\Connect is relative
// to an already established attachment and does not need this handshake.
static NTSTATUS connect_ea(u64 ea, u32 length) {
    if (!AddressSpace::get().readable(ea, length)) return st::ACCESS_VIOLATION;
    if (length < 15 || std::memcmp(gp<void>(ea + 5), "\x06\x3c\x05server", 10)) return st::INVALID_PARAMETER;
    u32 next = *gp<u32>(ea);
    if (next < 0x54b || next % 4 || next > length - 15) return st::INVALID_PARAMETER;
    u64 entry = ea + next;
    u16 size = *gp<u16>(entry + 6);
    if (*gp<u32>(entry) || *gp<u8>(entry + 5) != 6 || size > length - next - 15)
        return st::INVALID_PARAMETER;
    std::string sock;
    if (!std::memcmp(gp<void>(entry + 8), "attach", 7) && size == 8) {
        u64 pid;
        std::memcpy(&pid, gp<void>(entry + 15), sizeof(pid));
        // ATTACH_PARENT_PROCESS is a DWORD carried in a pointer-sized EA.
        if (pid == ~0ull || pid == UINT32_MAX) pid = process().parent_pid;
        auto status = client().get_console(pid, sock);
        if (!ok(status)) return status;
    } else if (!std::memcmp(gp<void>(entry + 8), "broker", 7) && size == 0x208) {
        sock = console_alloc_socket_path();
        std::string error;
        if (!console_spawn_host(sock, false, false, error) || !console_wait_host(sock, 3000))
            return st::INSUFFICIENT_RESOURCES;
    } else return st::NOT_SUPPORTED;
    console_attach(sock);
    return console_attached() ? st::SUCCESS : st::INVALID_HANDLE;
}

NTSTATUS console_open(u64 attrs, const std::u16string& path, u32 access, u32 options, u32 disposition,
                      u64 ea, u32 ea_len, std::shared_ptr<File>& out, bool& handled) {
    handled = false;
    std::u16string up = upcase(path);
    bool condrv = console_is_condrv_path(path);
    std::u16string dev;
    if (!condrv) {
        ResolvedPath rp;
        NTSTATUS rs = resolve_nt_path(path, rp);
        if (nt::ok(rs) && !rp.device.empty()) {
            std::u16string d = upcase(rp.device);
            if (d == u"CONIN$" || d == u"CONOUT$" || d == u"CONERR$" || d == u"CON") dev = d;
        }
        if (dev.empty()) return st::SUCCESS;
    }
    handled = true;
    std::lock_guard guard(console_mu);
    if (up == u"\\DEVICE\\CONDRV\\CONNECT") {
        if (console_attached()) return st::ACCESS_DENIED;
        auto status = connect_ea(ea, ea_len);
        if (!ok(status)) return status;
    }
    if (!console_attached()) {
        LOG_TRACE("[console] open %s without an attached console", narrow(path).c_str());
        return st::OBJECT_NAME_NOT_FOUND;
    }
    ConKind k = ConKind::None;
    if (condrv) {
        std::u16string last = up.substr(up.find_last_of(u'\\') + 1);
        if (last == u"CONNECT") k = ConKind::Connect;
        else if (last == u"INPUT") k = ConKind::Input;
        else if (last == u"OUTPUT") k = ConKind::Output;
        else if (last == u"REFERENCE") k = ConKind::Reference;
        else if (last == u"CURRENTIN") k = ConKind::CurrentIn;
        else if (last == u"CURRENTOUT") k = ConKind::CurrentOut;
        else if (last == u"SERVER") k = ConKind::Server;
        else if (last == u"CONSOLE" || last == u"CON") {
            bool write = (access & 0x40000000u) || (access & 0x2u);
            k = write ? ConKind::CurrentOut : ConKind::CurrentIn;
        }
        if (k == ConKind::None) {
            // Names like \Device\ConDrv\Reference\... or unknown: treat as generic.
            k = ((access & 0x2u) || (access & 0x40000000u)) ? ConKind::Output : ConKind::Input;
        }
    } else {
        if (dev == u"CONIN$") k = ConKind::Input;
        else if (dev == u"CONOUT$") k = ConKind::Output;
        else if (dev == u"CONERR$") k = ConKind::Output;
        else if (dev == u"CON") {
            bool write = (access & 0x40000000u) || (access & 0x2u);
            k = write ? ConKind::Output : ConKind::Input;
        }
    }
    LOG_TRACE("[console] open %s -> kind %d", narrow(path).c_str(), static_cast<int>(k));
    out = console_make_file(k, g_console_sock);
    if (k == ConKind::Connect && connection.expired()) {
        if (ctrl_routine.load()) {
            int fd = ::fcntl(g_console_keep, F_DUPFD_CLOEXEC, 0);
            if (fd < 0) {
                console_detach();
                return st::INSUFFICIENT_RESOURCES;
            }
            try {
                std::thread(receive_controls, fd, generation, process_ref(), false).detach();
            } catch (const std::system_error&) {
                ::close(fd);
                console_detach();
                return st::INSUFFICIENT_RESOURCES;
            }
        }
        connection = out;
    }
    out->nt_path = path;
    out->options = options;
    out->access = access;
    (void)attrs; (void)disposition;
    return st::SUCCESS;
}

NTSTATUS console_ioctl(File& f, u32 code, u64 in, u32 in_len, u64 outp, u32 out_len, u64& info) {
    info = 0;
    proto::BufOut o;
    o.w32(code);
    if (code == 0x500023) {  // IOCTL_CONDRV_GET_SERVER_PID
        o.w64(0);
        o.wbytes(std::string());
        o.w32(0);
        std::vector<u8> rsp;
        if (console_call(conproto::GetServerPid, o.b, rsp)) {
            proto::BufIn r(rsp);
            NTSTATUS s = static_cast<NTSTATUS>(r.r32());
            u32 pid = r.r32();
            if (nt::ok(s) && outp && out_len >= 8) *gp<u64>(outp) = pid;
            info = 8;
            return s;
        }
        return st::PIPE_DISCONNECTED;
    }
    if (code == 0x500016) {  // IOCTL_CONDRV_ISSUE_USER_IO: CD_USER_DEFINED_IO buffers
        if (in_len < 16) return st::INVALID_PARAMETER;
        u64 client = *gp<u64>(in);
        u32 nin = *gp<u32>(in + 8), nout = *gp<u32>(in + 12);
        if (!nin || 16 + 16ull * (u64{nin} + nout) > in_len) return st::INVALID_PARAMETER;
        auto buf = [&](u32 i) { return std::pair<u64, u64>(*gp<u64>(in + 24 + 16ull * i), *gp<u64>(in + 16 + 16ull * i)); };
        auto [hdr, hdr_len] = buf(0);
        if (hdr_len < 8) return st::INVALID_PARAMETER;
        File* target = &f;
        HandleEntry entry;
        const u32 api = *gp<u32>(hdr);
        LOG_TRACE("[console] issue client=%llx hdr=%llx api=%x nin=%u nout=%u", (unsigned long long)client,
                  (unsigned long long)hdr, api, nin, nout);
        if (client) {
            if (!handles().entry(client, entry) || entry.obj->type != ObjType::File) return st::INVALID_HANDLE;
            target = static_cast<File*>(entry.obj.get());
            if (target->dev != File::Dev::Console) return st::INVALID_HANDLE;
        }
        // Geometry requests address an output handle, not the ConDrv connection.
        // Check the grant on this slot before sending the kind to the host.
        if (api == 0x02000007 || api == 0x02000009 || api == 0x0200000a ||
            api == 0x0200000b || api == 0x0200000e) {
            auto kind = static_cast<ConKind>(target->con);
            if (!client || (kind != ConKind::Output && kind != ConKind::CurrentOut)) return st::INVALID_HANDLE;
            duplicate_access(ObjType::File, 0x1f01ff, entry.access);
            if (!(entry.access & (api == 0x02000007 ? 1u : 2u))) return st::ACCESS_DENIED;
        }
        proto::BufOut o;
        o.w32(0);  // tag: user-defined console IO
        o.w32(static_cast<u32>(target->con));
        o.w32(api);
        u32 dsize = *gp<u32>(hdr + 4);
        if (dsize > hdr_len - 8) return st::INVALID_PARAMETER;
        o.w32(dsize);
        o.raw(gp<void>(hdr + 8), dsize);
        o.w32(nin - 1);
        for (u32 i = 1; i < nin; ++i) {
            auto [p, n] = buf(i);
            o.w32(n);
            o.raw(gp<void>(p), n);
        }
        u64 desc_out = nout ? buf(nin).first : 0;
        u64 desc_out_len = nout ? buf(nin).second : 0;
        o.w32(nout ? nout - 1 : 0);
        for (u32 i = 1; i < nout; ++i) {
            auto [p, n] = buf(nin + i);
            o.w32(n);
        }
        std::vector<u8> rsp;
        if (!console_call(conproto::Issue, o.b, rsp)) return st::PIPE_DISCONNECTED;
        proto::BufIn r(rsp);
        NTSTATUS s = static_cast<NTSTATUS>(r.r32());
        info = r.r64();
        u32 ndesc = r.r32();
        if (desc_out && desc_out_len) {
            u32 n = std::min<u32>(ndesc, static_cast<u32>(desc_out_len));
            std::memcpy(gp<void>(desc_out), r.p + r.at, n);
        }
        r.at += ndesc;
        u32 noutdata = r.r32();
        for (u32 i = 1; i < nout && i - 1 < noutdata; ++i) {
            u32 n = r.r32();
            auto [p, room] = buf(nin + i);
            u32 take = std::min(n, static_cast<u32>(room));
            if (take) std::memcpy(gp<void>(p), r.p + r.at, take);
            r.at += n;
            info += take;
        }
        return s;
    }
    // CD_IO_DESCRIPTOR traffic from the console server: forward the descriptor as is.
    proto::BufOut desc_o;
    desc_o.w32(1);  // tag: raw descriptor IO
    desc_o.w32(code);
    desc_o.w32(static_cast<u32>(f.con));
    std::vector<u8> payload;
    if (in && in_len) payload.assign(gp<u8>(in), gp<u8>(in) + in_len);
    desc_o.wbytes(std::string(reinterpret_cast<const char*>(payload.data()), payload.size()));
    desc_o.w32(out_len);
    std::vector<u8> rsp;
    if (!console_call(conproto::Issue, desc_o.b, rsp)) return st::PIPE_DISCONNECTED;
    proto::BufIn r(rsp);
    NTSTATUS s = static_cast<NTSTATUS>(r.r32());
    info = r.r64();
    std::string data = r.rbytes();
    if (outp && out_len) std::memcpy(gp<void>(outp), data.data(), std::min<size_t>(data.size(), out_len));
    return s;
}

NTSTATUS console_read(File& f, u64 buf, u32 len, u64& done) {
    done = 0;
    proto::BufOut o;
    o.w32(static_cast<u32>(f.con));
    o.w32(len);
    std::vector<u8> rsp;
    if (!console_call(conproto::RawRead, o.b, rsp)) return st::PIPE_DISCONNECTED;
    proto::BufIn r(rsp);
    NTSTATUS s = static_cast<NTSTATUS>(r.r32());
    u32 n = r.r32();
    if (s != st::SUCCESS) return s;
    if (n > len) n = len;
    if (n > 0) std::memcpy(gp<void>(buf), r.p + r.at, n);
    done = n;
    return n == 0 && len ? st::END_OF_FILE : st::SUCCESS;
}

NTSTATUS console_write(File& f, u64 buf, u32 len, u64& done) {
    done = 0;
    proto::BufOut o;
    o.w32(static_cast<u32>(f.con));
    o.w32(len);
    o.raw(gp<void>(buf), len);
    std::vector<u8> rsp;
    if (!console_call(conproto::RawWrite, o.b, rsp)) return st::PIPE_DISCONNECTED;
    proto::BufIn r(rsp);
    NTSTATUS s = static_cast<NTSTATUS>(r.r32());
    done = r.r32();
    return s;
}

}  // namespace nt
