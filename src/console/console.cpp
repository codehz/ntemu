// Guest side of the ConDrv file interface. API messages are opaque to the driver.
#include "console.hpp"
#include "boot.hpp"
#include "condrv_transport.hpp"
#include "fs.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "ntsync.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include <atomic>
#include <map>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace nt {
namespace {
std::recursive_mutex console_mu;
std::weak_ptr<File> connection;
std::string console_key;
// Explicit Server and its References keep an unconnected launch alive.
// Handle aliases share a File, so only last-slot close decrements this count.
std::map<std::string, size_t> launch_files;
u64 generation = 0;
std::atomic<u64> ctrl_routine{0};
std::atomic<u32> sequence{0};

void receive_controls(int fd, u64 epoch, std::shared_ptr<Process> proc, bool shutdown) {
    set_process_ref(proc);
    bool attached = false;
    for (;;) {
        u8 event;
        auto n = ::read(fd, &event, 1);
        if (n < 0 && errno == EINTR) continue;
        if (n != 1 || (shutdown && event != 6)) break;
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
            u32 index;
            int dev = ntsync_device_fd();
            while (ntsync::wait_any(dev, &th->sync_fd, 1, 1, UINT64_MAX, &index) == -EINTR) {}
            break;
        }
    }
    if (attached) client().disconnect();
    ::close(fd);
}

NTSTATUS watch_controls() {
    int pair[2];
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) return st::INSUFFICIENT_RESOURCES;
    proto::BufOut q;
    q.w32(condrv::RegisterControl);
    q.wbytes(console_key);
    auto s = client().console_request(q, pair[0]).r32();
    ::close(pair[0]);
    if (ok(s)) {
        try {
            std::thread(receive_controls, pair[1], generation, process_ref(), false).detach();
            return st::SUCCESS;
        } catch (const std::system_error&) { s = st::INSUFFICIENT_RESOURCES; }
    }
    ::close(pair[1]);
    return s;
}

NTSTATUS connect_client(u64 attrs, u64 ea, u32 length, std::shared_ptr<File>& file) {
    if (!connection.expired()) return st::ACCESS_DENIED;
    if (length < 0x54b) return st::INVALID_PARAMETER;
    if (!AddressSpace::get().readable(ea, length)) return st::ACCESS_VIOLATION;
    if (std::memcmp(gp<void>(ea + 5), "\x06\x3c\x05server", 10)) return st::INVALID_PARAMETER;
    auto root = gp<ObjectAttributes>(attrs)->RootDirectory;
    std::string key;
    u32 next = *gp<u32>(ea);
    if (root) {
        auto obj = handles().get(root);
        if (!obj || obj->type != ObjType::File) return st::INVALID_HANDLE;
        auto& ref = static_cast<File&>(*obj);
        if (ref.dev != File::Dev::Console || ref.con != static_cast<u8>(ConKind::Reference))
            return st::INVALID_HANDLE;
        key = ref.con_key;
    } else {
        if (next < 0x54b || next % 4 || next > length - 15) return st::INVALID_PARAMETER;
        u64 entry = ea + next;
        u16 size = *gp<u16>(entry + 6);
        if (*gp<u32>(entry) || *gp<u8>(entry + 5) != 6 || size > length - next - 15)
            return st::INVALID_PARAMETER;
        if (!std::memcmp(gp<void>(entry + 8), "attach", 7) && size == 8) {
            u64 pid;
            std::memcpy(&pid, gp<void>(entry + 15), sizeof(pid));
            if (pid == ~0ull || pid == UINT32_MAX) pid = process().parent_pid;
            auto status = client().get_console(pid, key);
            if (!ok(status)) return status;
        } else if (!std::memcmp(gp<void>(entry + 8), "broker", 7) && size == 0x208) {
            key = allocate_console_key();
            std::string error;
            if (!console_spawn_host(key, false, process().session_id != 0, error)) return st::INSUFFICIENT_RESOURCES;
        } else return st::NOT_SUPPORTED;
    }
    file = console_make_file(ConKind::Connect, key);
    u64 info;
    auto s = condrv::submit(*file, condrv::Function::Connect, {gp<u8>(ea + 15), 0x53c}, {}, info);
    if (!ok(s)) return s;
    connection = file;
    console_key = key;
    s = watch_controls();
    if (!ok(s)) console_detach();
    return s;
}
} // namespace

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
std::string attached_console_key() {
    std::lock_guard guard(console_mu);
    return console_key;
}
bool console_attached() {
    std::lock_guard guard(console_mu);
    return !console_key.empty();
}
void console_attach(const std::string& key) {
    // Boot only publishes a Reference; KernelBase supplies the real Connect EA.
    std::lock_guard guard(console_mu);
    console_key = key;
}
void console_detach() {
    std::lock_guard guard(console_mu);
    ++generation;
    if (auto f = connection.lock()) {
        proto::BufOut q;
        q.w32(condrv::Detach);
        q.wbytes(f->con_key);
        client().console_request(q);
    }
    connection.reset();
    console_key.clear();
}
void console_close_connection(File& file) {
    if (file.con_object) {
        u64 info;
        condrv::submit(file, condrv::Function::Close, {}, {}, info);
    }
    std::lock_guard guard(console_mu);
    if (connection.lock().get() == &file) console_detach();
    if (file.con == static_cast<u8>(ConKind::Server) || file.con == static_cast<u8>(ConKind::Reference)) {
        auto it = launch_files.find(file.con_key);
        if (it != launch_files.end() && !--it->second) {
            launch_files.erase(it);
            proto::BufOut q;
            q.w32(condrv::ReleaseLaunch);
            q.wbytes(file.con_key);
            client().console_request(q);
        }
    }
}
void console_shutdown_process() { console_detach(); }

std::string allocate_console_key() {
    return "condrv:" + std::to_string(process().pid) + ":" + std::to_string(sequence.fetch_add(1));
}
bool console_spawn_host(const std::string& key, bool tty, bool new_terminal, std::string& err) {
    using proto::ConsoleMode;
    auto mode = new_terminal ? ConsoleMode::Terminal : tty ? ConsoleMode::Tty : ConsoleMode::Hidden;
    return client().spawn_console(key, mode, err);
}

bool console_is_condrv_path(const std::u16string& path) {
    auto up = upcase(path);
    if (up.starts_with(u"\\??\\")) up.erase(0, 4);
    return up == u"\\DEVICE\\CONDRV" || up.starts_with(u"\\DEVICE\\CONDRV\\");
}

std::shared_ptr<File> console_make_file(ConKind kind, const std::string& key, int fd) {
    auto f = std::make_shared<File>();
    f->dev = File::Dev::Console;
    f->con = static_cast<u8>(kind);
    f->con_key = key;
    f->fd = fd;
    f->owns_fd = false;
    static const char16_t* names[] = {u"", u"\\Reference", u"\\Connect", u"\\Input", u"\\Output",
                                      u"\\Server", u"\\CurrentIn", u"\\CurrentOut"};
    f->nt_path = std::u16string(u"\\Device\\ConDrv") + names[static_cast<int>(kind)];
    return f;
}

NTSTATUS console_open(u64 attrs, const std::u16string& path, u32 access, u32 options, u32 disposition,
                      u32 share, u64 ea, u32 ea_len, std::shared_ptr<File>& out, bool& handled) {
    handled = false;
    auto up = upcase(path);
    bool driver = console_is_condrv_path(up);
    std::u16string name;
    if (!driver) {
        if (up.starts_with(u"\\??\\")) name = up.substr(4);
        if (name != u"CONIN$" && name != u"CONOUT$" && name != u"CONERR$" && name != u"CON") {
            ResolvedPath rp;
            if (!ok(resolve_nt_path(path, rp))) return st::SUCCESS;
            name = upcase(rp.device);
        }
        if (name != u"CONIN$" && name != u"CONOUT$" && name != u"CONERR$" && name != u"CON")
            return st::SUCCESS;
    } else name = up.substr(up.find_last_of(u'\\') + 1);
    handled = true;
    std::lock_guard guard(console_mu);
    LOG_TRACE("[condrv] open %s ea=%u", narrow(path).c_str(), ea_len);
    auto root = gp<ObjectAttributes>(attrs)->RootDirectory;
    if (name == u"SERVER" && !root && disposition == 2) {
        out = console_make_file(ConKind::Server, allocate_console_key());
        launch_files.emplace(out->con_key, 1);
    } else if (name == u"REFERENCE" && root) {
        auto obj = handles().get(root);
        if (!obj || obj->type != ObjType::File) return st::INVALID_HANDLE;
        auto& server = static_cast<File&>(*obj);
        if (server.dev != File::Dev::Console || (server.con != static_cast<u8>(ConKind::Server) &&
            server.con != static_cast<u8>(ConKind::Connect)))
            return st::INVALID_HANDLE;
        out = console_make_file(ConKind::Reference, server.con_key);
        auto launch = launch_files.find(server.con_key);
        if (launch != launch_files.end()) ++launch->second;
    } else if (name == u"CONNECT") {
        auto s = connect_client(attrs, ea, ea_len, out);
        if (!ok(s)) return s;
    } else {
        if (console_key.empty()) return st::OBJECT_NAME_NOT_FOUND;
        ConKind kind;
        if (name == u"INPUT") kind = ConKind::Input;
        else if (name == u"OUTPUT") kind = ConKind::Output;
        else if (name == u"CURRENTIN" || name == u"CONIN$") kind = ConKind::CurrentIn;
        else if (name == u"CURRENTOUT" || name == u"CONOUT$" || name == u"CONERR$") kind = ConKind::CurrentOut;
        else if (name == u"SCREENBUFFER") kind = ConKind::CurrentOut;
        else if (name == u"CONSOLE" || name == u"CON")
            kind = access & 0x40000002u ? ConKind::CurrentOut : ConKind::CurrentIn;
        else return st::OBJECT_NAME_NOT_FOUND;
        out = console_make_file(kind, console_key);
        if (kind == ConKind::CurrentIn || kind == ConKind::CurrentOut) {
            auto type = kind == ConKind::CurrentIn ? condrv::ObjectType::CurrentInput : condrv::ObjectType::CurrentOutput;
            struct Packet {
                condrv::CreateObject create;
                u32 flags, bitmap_length, extra;
            } packet{{type, share, access}, 0, 0, 0};
            static_assert(sizeof(Packet) == 24);
            size_t length = sizeof(packet.create);
            if (name == u"SCREENBUFFER") {
                // KernelBase passes an unnamed EA. Padding after the value is not input.
                if (root || disposition != 2 || ea_len < 21) return st::INVALID_PARAMETER;
                if (!AddressSpace::get().readable(ea, ea_len)) return st::ACCESS_VIOLATION;
                auto size = *gp<u16>(ea + 6);
                if (*gp<u32>(ea) || *gp<u16>(ea + 4) || *gp<u8>(ea + 8) || size < 12 || size > ea_len - 9)
                    return st::INVALID_PARAMETER;
                std::memcpy(&packet.flags, gp<void>(ea + 9), 12);
                if (packet.bitmap_length != size - 12u) return st::INVALID_PARAMETER;
                if (packet.flags == 2) return st::NOT_SUPPORTED; // graphics buffer mappings
                if (packet.flags != 1 || packet.bitmap_length) return st::INVALID_PARAMETER;
                packet.create.type = condrv::ObjectType::NewOutput;
                length = sizeof(packet);
                out->nt_path = u"\\Device\\ConDrv\\ScreenBuffer";
            }
            auto s = condrv::submit(*out, condrv::Function::Create,
                                    {reinterpret_cast<const u8*>(&packet), length}, {}, out->con_object);
            if (!ok(s)) return s;
        }
    }
    out->access = access;
    out->options = options;
    return st::SUCCESS;
}

NTSTATUS console_ioctl(File& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info) {
    if (code == condrv::IssueUserIo) return condrv::user_io(f, in, in_len, info);
    return condrv::server_io(f, code, in, in_len, out, out_len, info);
}
NTSTATUS console_read(File& f, u64 buf, u32 len, u64& done) {
    return condrv::raw_io(f, false, buf, len, done);
}
NTSTATUS console_write(File& f, u64 buf, u32 len, u64& done) {
    return condrv::raw_io(f, true, buf, len, done);
}
} // namespace nt
