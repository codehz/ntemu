// File services.
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/eventfd.h>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <memory>
#include <mutex>
#include <vector>

#include "afd.hpp"
#include "file_handle.hpp"
#include "driver_file.hpp"
#include "file_pending.hpp"
#include "ksec_device.hpp"
#include "key_security.hpp"
#include "fs.hpp"
#include "console.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "ntsync.hpp"
#include "cm_notify.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {

constexpr u32 FILE_SUPERSEDE = 0, FILE_OPEN = 1, FILE_CREATE = 2, FILE_OPEN_IF = 3, FILE_OVERWRITE = 4,
              FILE_OVERWRITE_IF = 5;
constexpr u32 FILE_SUPERSEDED = 0, FILE_OPENED = 1, FILE_CREATED = 2, FILE_OVERWRITTEN = 3;
constexpr u32 FILE_DIRECTORY_FILE = 0x1, FILE_NON_DIRECTORY_FILE = 0x40, FILE_DELETE_ON_CLOSE = 0x1000,
              FILE_SYNCHRONOUS_IO_NONALERT = 0x20;

static void init_file_wait(File& f) {
    // FindFirstChangeNotification waits on the directory itself, not an explicit event.
    if (!file_is_sync(f) && f.sync_fd < 0)
        f.sync_fd = ntsync::create_event(ntsync_device_fd(), true, true);
}

// NtCreateNamedPipeFile with an empty name under \Device\NamedPipe creates anonymous pipe
// instances; the following open on the same root connects the client end.
static thread_local std::vector<std::u16string> t_pending_anon_pipes;

static std::u16string canonical_pipe_path(std::u16string p) {
    for (char16_t& c : p)
        if (c == u'/') c = u'\\';
    const std::u16string up = upcase(p);
    for (std::u16string_view prefix : {u"\\??\\PIPE", u"\\\\.\\PIPE", u"\\DOSDEVICES\\PIPE"}) {
        size_t n = prefix.size();
        if (up.starts_with(prefix) && (up.size() == n || up[n] == u'\\')) {
            p.replace(0, n, u"\\Device\\NamedPipe");
            return p;
        }
    }
    return p;
}

// ---- open/create ---------------------------------------------------------------------------

static NTSTATUS open_file(Call& c, u64 handle_out, u32 access, u64 attrs, u64 iosb, u32 disposition, u32 options,
                          u32 share, u32 file_attributes, u64 ea_buf = 0, u32 ea_len = 0) {
    if (attrs && !AddressSpace::get().readable(attrs, sizeof(ObjectAttributes))) return st::ACCESS_VIOLATION;
    if (attrs && gp<ObjectAttributes>(attrs)->ObjectName) {
        auto name = gp<ObjectAttributes>(attrs)->ObjectName;
        auto& vm = AddressSpace::get();
        if (!vm.readable(name, sizeof(UnicodeString))) return st::ACCESS_VIOLATION;
        auto us = *gp<UnicodeString>(name);
        if (us.Length % 2) return st::OBJECT_NAME_INVALID;
        if (us.Length && !vm.readable(us.Buffer, us.Length)) return st::ACCESS_VIOLATION;
    }
    std::u16string path;
    NTSTATUS s = object_path(attrs, path);
    if (!nt::ok(s)) return s;
    path = canonical_pipe_path(std::move(path));
    if (path.size() == 7 && upcase(path) == u"\\??\\NSI") path = u"\\Device\\Nsi";
    LOG_TRACE("[file] open %s (access %x disp %u opts %x share %x)", narrow(path).c_str(), access, disposition, options, share);
    {
        std::shared_ptr<File> cf;
        bool handled = false;
        NTSTATUS cs = console_open(attrs, path, access, options, disposition, share, ea_buf, ea_len, cf, handled);
        if (handled) {
            if (!nt::ok(cs)) return cs;
            init_file_wait(*cf);
            // ConDrv receives the requested mask; the handle table stores
            // concrete grants so DuplicateHandle can narrow them correctly.
            duplicate_access(ObjType::File, 0x1f01ff, access);
            *gp<u64>(handle_out) = handles().insert(cf, access, handle_attributes(attrs));
            put_iosb(iosb, st::SUCCESS, FILE_OPENED);
            return st::SUCCESS;
        }
    }
    ResolvedPath rp;
    // DOS device aliases are not relative files under C:\Windows. Route
    // them before filesystem resolution, but leave drives, built-in DOS
    // devices and GLOBALROOT's NT paths to their usual handlers.
    std::u16string alias;
    if (auto n = driver_io::dos_prefix(path); n && path.size() > n &&
        (path.size() == n + 1 || path[n + 1] != u':')) {
        auto head = upcase(path.substr(n, 19));
        if (!head.starts_with(u"GLOBALROOT\\") && !head.starts_with(u"UNC\\") && head != u"NUL" &&
            head != u"MOUNTPOINTMANAGER") alias = driver_io::normalize_name(path);
    }
    if (alias.empty()) s = resolve_nt_path(path, rp);
    else rp.device = alias;
    if (!nt::ok(s)) {
        LOG_TRACE("[file] open %s: bad path 0x%x", narrow(path).c_str(), s);
        return s;
    }
    if (!rp.device.empty()) {
        const std::u16string d = upcase(rp.device);
        if (process().logon && process().logon->restrictions.package.active() &&
            d != u"NULL" && d != u"NUL" && d != u"CNG" && d != u"KSECDD") return st::ACCESS_DENIED;
        std::shared_ptr<File> f;
        u64 info = FILE_OPENED;
        // Without an open packet, a single component is a caller-selected
        // name for an AFD control handle, not a transport endpoint.
        if (d == u"AFD" || d == u"AFD\\ENDPOINT" ||
            (!ea_len && d.starts_with(u"AFD\\") && d.size() > 4 && d.find(u'\\', 4) == d.npos)) {
            s = afd_open(f, ea_buf, ea_len);
            if (!ok(s)) return s;
        } else if (d == u"NSI") {
            f = std::make_shared<File>();
            f->dev = File::Dev::Nsi;
        } else if (d == u"DEVICEAPI\\CMAPI" || d == u"DEVICEAPI\\CMNOTIFY") {
            if (options & FILE_DIRECTORY_FILE) return st::NOT_A_DIRECTORY;
            if (disposition != FILE_OPEN && disposition != FILE_OPEN_IF) return st::INVALID_DEVICE_REQUEST;
            if (d == u"DEVICEAPI\\CMNOTIFY") f = std::make_shared<CmNotify>();
            else f = std::make_shared<File>();
            f->dev = File::Dev::CmApi;
            f->access = access;
        } else if (d == u"MOUNTPOINTMANAGER") {
            f = std::make_shared<File>();
            f->dev = File::Dev::MountMgr;
        } else if (d == u"CNG") {
            f = std::make_shared<File>();
            f->dev = File::Dev::Cng;
        } else if (d == u"KSECDD") {
            f = std::make_shared<KsecDevice>();
            f->dev = File::Dev::Ksec;
        } else if (d == u"NULL" || d == u"NUL") {
            f = std::make_shared<File>();
            f->fd = ::open("/dev/null", O_RDWR | O_CLOEXEC);
            f->owns_fd = true;
            f->dev = File::Dev::Null;
        } else if (d.rfind(u"NAMEDPIPE", 0) == 0) {
            // FileAccessInformation must expose FILE_READ_DATA / FILE_WRITE_DATA
            // to callers detecting the direction of an inherited pipe.
            duplicate_access(ObjType::File, 0x1f01ff, access);
            std::u16string up = upcase(path);
            const bool root = up == u"\\DEVICE\\NAMEDPIPE" || up == u"\\DEVICE\\NAMEDPIPE\\";
            if (root && (options & FILE_NON_DIRECTORY_FILE) && !t_pending_anon_pipes.empty()) {
                std::u16string anon = t_pending_anon_pipes.back();
                t_pending_anon_pipes.pop_back();
                auto pi = client().open_pipe(anon, options);
                if (!nt::ok(pi.status)) return pi.status;
                auto pf = std::make_shared<File>();
                pf->fd = pi.fd;
                pf->owns_fd = true;
                pf->dev = File::Dev::Pipe;
                pf->pipe_name = pi.name;
                pf->pipe_message = pi.message;
                pf->nt_path = pi.name;
                pf->access = access;
                pf->options = options;
                pf->server_obj = pi.objid;
                init_file_wait(*pf);
                *gp<u64>(handle_out) = handles().insert(pf, access, handle_attributes(attrs));
                put_iosb(iosb, st::SUCCESS, FILE_OPENED);
                return st::SUCCESS;
            }
            if (!root && (options & FILE_DIRECTORY_FILE)) {
                std::vector<u8> security;
                if (auto sd = gp<ObjectAttributes>(attrs)->SecurityDescriptor) {
                    s = cm::capture_security(sd, security);
                    if (!ok(s)) return s;
                }
                auto dir = client().open_pipe_directory(path, disposition, security);
                if (!ok(dir.status)) return dir.status;
                if (dir.info == FILE_OPENED) {
                    s = client().check_object_access(dir.objid, access, access);
                    if (!ok(s)) {
                        client().release_object(dir.objid);
                        return s;
                    }
                }
                f = std::make_shared<File>();
                f->dev = File::Dev::Pipe;
                f->directory = true;
                f->access = access;
                f->nt_path = path;
                f->options = options;
                f->server_obj = dir.objid;
                init_file_wait(*f);
                *gp<u64>(handle_out) = handles().insert(f, access, handle_attributes(attrs));
                if (!*gp<u64>(handle_out)) return st::INSUFFICIENT_RESOURCES;
                put_iosb(iosb, st::SUCCESS, dir.info);
                return st::SUCCESS;
            }
            if (root) {
                f = std::make_shared<File>();
                f->directory = true;
                f->dev = File::Dev::Pipe;
                f->nt_path = path;
                f->options = options;
                init_file_wait(*f);
                *gp<u64>(handle_out) = handles().insert(f, access, handle_attributes(attrs));
                put_iosb(iosb, st::SUCCESS, FILE_OPENED);
                return st::SUCCESS;
            }
            auto pi = client().open_pipe(path, options);
            if (!nt::ok(pi.status)) return pi.status;
            auto pf = std::make_shared<File>();
            pf->fd = pi.fd;
            pf->owns_fd = true;
            pf->dev = File::Dev::Pipe;
            pf->pipe_name = pi.name;
            pf->pipe_message = pi.message;
            pf->nt_path = path;
            pf->access = access;
            pf->options = options;
            pf->server_obj = pi.objid;
            init_file_wait(*pf);
            *gp<u64>(handle_out) = handles().insert(pf, access, handle_attributes(attrs));
            put_iosb(iosb, st::SUCCESS, FILE_OPENED);
            return st::SUCCESS;
        } else {
            auto& vm = AddressSpace::get();
            if (!vm.writable(handle_out, sizeof(u64)) || !vm.writable(iosb, sizeof(IoStatusBlock)))
                return st::ACCESS_VIOLATION;
            // resolve_nt_path folds device names; the driver owns the suffix
            // and should see it with the caller's original capitalization.
            auto device = alias.empty() ? u"\\Device\\" + path.substr(path.size() - rp.device.size()) : std::move(alias);
            s = open_driver_file(attrs, device, access, options, disposition, share, ea_buf, ea_len, f, info);
            if (!ok(s)) return s;
        }
        f->nt_path = path;
        f->options = options;
        init_file_wait(*f);
        *gp<u64>(handle_out) = handles().insert(f, access, handle_attributes(attrs));
        put_iosb(iosb, st::SUCCESS, info);
        return st::SUCCESS;
    }
    if (!rp.parent_exists) return st::OBJECT_PATH_NOT_FOUND;

    std::vector<u8> supplied;
    if (attrs && disposition != FILE_OPEN) {
        auto sd = gp<const ObjectAttributes>(attrs)->SecurityDescriptor;
        if (sd) {
            s = cm::capture_security(sd, supplied);
            if (!ok(s)) return s;
        }
    }
    auto fi = client().open_file(rp.host, path, access, disposition, options, share, file_attributes, supplied);
    if (!nt::ok(fi.status)) {
        LOG_TRACE("[file] open %s rejected 0x%x", narrow(path).c_str(), fi.status);
        return fi.status;
    }
    auto f = std::make_shared<File>();
    f->fd = fi.fd;
    f->owns_fd = true;
    f->directory = fi.directory;
    f->dev = File::Dev::Disk;
    f->host_path = rp.host;
    f->nt_path = path;
    f->access = fi.granted;
    f->options = options;
    f->delete_on_close = fi.delete_pending;
    f->server_obj = fi.objid;
    init_file_wait(*f);
    *gp<u64>(handle_out) = handles().insert(f, fi.granted, handle_attributes(attrs));
    put_iosb(iosb, st::SUCCESS, fi.info);
    LOG_TRACE("[file] open %s -> handle %llx server %llu (%s)", narrow(path).c_str(),
              (unsigned long long)*gp<u64>(handle_out), (unsigned long long)fi.objid, fi.directory ? "dir" : "file");
    (void)c;
    return st::SUCCESS;
}

NTSYS(NtCreateFile) {
    return open_file(c, c.arg(0), c.arg32(1), c.arg(2), c.arg(3), c.arg32(7), c.arg32(8), c.arg32(6), c.arg32(5), c.arg(9), c.arg32(10));
}

NTSYS(NtOpenFile) {
    return open_file(c, c.arg(0), c.arg32(1), c.arg(2), c.arg(3), FILE_OPEN, c.arg32(5), c.arg32(4), 0);
}

NTSYS(NtDeleteFile) {
    if (!c.arg(0) || !AddressSpace::get().readable(c.arg(0), sizeof(ObjectAttributes))) return st::ACCESS_VIOLATION;
    std::u16string path;
    auto s = object_path(c.arg(0), path);
    if (!ok(s)) return s;
    ResolvedPath rp;
    s = resolve_nt_path(path, rp);
    if (!ok(s)) return s;
    if (!rp.device.empty()) return st::INVALID_DEVICE_REQUEST;
    if (!rp.parent_exists) return st::OBJECT_PATH_NOT_FOUND;
    auto fi = client().open_file(rp.host, path, 0x10000, FILE_OPEN, 0x1000, 7, 0, {});
    if (!ok(fi.status)) return fi.status;
    ::close(fi.fd);
    client().release_object(fi.objid);
    return st::SUCCESS;
}

void File::close_io() {
    if (dev == Dev::Afd) {
        std::lock_guard lk(mu);
        if (local_close_fd >= 0) {
            while (::eventfd_write(local_close_fd, 1) < 0 && errno == EINTR) {}
        }
    }
    cancel_file_ops(*this, 0, 0, true);
    if (dev == Dev::Driver) close_driver_file(*this);
    std::shared_ptr<Object> port;
    {
        std::lock_guard lk(mu);
        port = std::move(completion_port);
    }
    if (port) client().release_object(port->server_obj);
}

NTSYS(NtClose) {
    u64 h = c.arg(0);
    u64 id = 0;
    auto status = handles().close(h, id);
    if (ok(status) && id) client().release_object(id);
    return status;
}

NTSYS(NtCreateNamedPipeFile) {
    u64 handle_out = c.arg(0);
    u32 access = c.arg32(1);
    duplicate_access(ObjType::File, 0x1f01ff, access);
    u64 attrs = c.arg(2);
    u64 iosb = c.arg(3);
    if (!handle_out) return st::ACCESS_VIOLATION;
    std::u16string path;
    NTSTATUS s = object_path(attrs, path);
    if (!nt::ok(s)) return s;
    path = canonical_pipe_path(std::move(path));
    std::u16string up = upcase(path);
    const bool root = path.empty() || up == u"\\DEVICE\\NAMEDPIPE" || up == u"\\DEVICE\\NAMEDPIPE\\";
    if (!root) {
        if (up.rfind(u"\\DEVICE\\NAMEDPIPE\\", 0) != 0) {
            if (path.rfind(u"\\Device\\", 0) == 0) path = u"\\Device\\NamedPipe\\" + path.substr(8);
            else path = u"\\Device\\NamedPipe\\" + path;
        }
    } else {
        path.clear();
    }
    u32 options = c.arg32(6);
    bool message = c.arg32(7) & 1, read_message = c.arg32(8) & 1;
    if (read_message && !message) return st::INVALID_PARAMETER;
    if (!c.arg32(10)) return st::INVALID_PARAMETER;
    if (c.arg(13) && !AddressSpace::get().readable(c.arg(13), 8)) return st::ACCESS_VIOLATION;
    i64 timeout = c.arg(13) ? *gp<i64>(c.arg(13)) : 0;
    auto pi = client().create_pipe(path, options, message, read_message, c.arg32(5) == FILE_CREATE,
                                   c.arg32(10), timeout ? timeout : -500000);
    if (!nt::ok(pi.status)) return pi.status;
    auto f = std::make_shared<File>();
    f->fd = pi.fd;
    f->owns_fd = true;
    f->dev = File::Dev::Pipe;
    f->pipe_name = pi.name;
    f->pipe_server_end = true;
    f->pipe_message = pi.message;
    f->pipe_read_message = read_message;
    f->nt_path = pi.name;
    f->access = access;
    f->options = options;
    f->server_obj = pi.objid;
    init_file_wait(*f);
    if (root) t_pending_anon_pipes.push_back(pi.name);
    *gp<u64>(handle_out) = handles().insert(f, access, handle_attributes(attrs));
    put_iosb(iosb, st::SUCCESS, 2);  // FILE_CREATED
    return st::SUCCESS;
}

}  // namespace nt
