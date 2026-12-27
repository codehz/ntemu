// File services.
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <vector>

#include "fs.hpp"
#include "console.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "ntsync.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE 1
#endif
namespace nt {

constexpr u32 FILE_ATTRIBUTE_READONLY = 0x1, FILE_ATTRIBUTE_HIDDEN = 0x2, FILE_ATTRIBUTE_SYSTEM = 0x4,
              FILE_ATTRIBUTE_DIRECTORY = 0x10, FILE_ATTRIBUTE_ARCHIVE = 0x20, FILE_ATTRIBUTE_NORMAL = 0x80;

constexpr u32 FILE_SUPERSEDE = 0, FILE_OPEN = 1, FILE_CREATE = 2, FILE_OPEN_IF = 3, FILE_OVERWRITE = 4,
              FILE_OVERWRITE_IF = 5;
constexpr u32 FILE_SUPERSEDED = 0, FILE_OPENED = 1, FILE_CREATED = 2, FILE_OVERWRITTEN = 3;
constexpr u32 FILE_DIRECTORY_FILE = 0x1, FILE_NON_DIRECTORY_FILE = 0x40, FILE_DELETE_ON_CLOSE = 0x1000,
              FILE_SYNCHRONOUS_IO_NONALERT = 0x20;

static u64 nt_time(const struct stat& sb) {
    return static_cast<u64>(sb.st_mtim.tv_sec) * 10000000ull + sb.st_mtim.tv_nsec / 100 +
           116444736000000000ull;
}

static u64 nt_time(const struct statx_timestamp& ts) {
    return static_cast<u64>(ts.tv_sec) * 10000000ull + static_cast<u64>(ts.tv_nsec) / 100 +
           116444736000000000ull;
}

static u32 attributes_of(const struct stat& sb) {
    if (S_ISDIR(sb.st_mode)) return FILE_ATTRIBUTE_DIRECTORY;
    if (S_ISFIFO(sb.st_mode) || S_ISSOCK(sb.st_mode)) return FILE_ATTRIBUTE_NORMAL;
    u32 a = FILE_ATTRIBUTE_ARCHIVE;
    if (!(sb.st_mode & S_IWUSR)) a |= FILE_ATTRIBUTE_READONLY;
    return a;
}

struct BasicInfo {
    u64 CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    u32 FileAttributes, pad;
};

static BasicInfo basic_with_statx(const struct stat& sb, const struct statx* sx) {
    u64 t = nt_time(sb);
    BasicInfo b{t, t, t, t, attributes_of(sb), 0};
    if (!sx) return b;
    auto pick = [&](u32 bit, const struct statx_timestamp& ts, u64 fallback) {
        return (sx->stx_mask & bit) ? nt_time(ts) : fallback;
    };
    b.CreationTime = (sx->stx_mask & STATX_BTIME) ? nt_time(sx->stx_btime) : t;
    b.LastAccessTime = pick(STATX_ATIME, sx->stx_atime, t);
    b.LastWriteTime = pick(STATX_MTIME, sx->stx_mtime, t);
    b.ChangeTime = pick(STATX_CTIME, sx->stx_ctime, t);
    return b;
}

static BasicInfo basic_of_fd(int fd, const struct stat& sb) {
    struct statx sx{};
    bool ok = fd >= 0 && ::statx(fd, "", AT_EMPTY_PATH | AT_STATX_SYNC_AS_STAT,
                                 STATX_BTIME | STATX_ATIME | STATX_MTIME | STATX_CTIME, &sx) == 0;
    return basic_with_statx(sb, ok ? &sx : nullptr);
}

static NTSTATUS errno_status(int e) {
    switch (e) {
        case ENOENT: return st::OBJECT_NAME_NOT_FOUND;
        case ENOTDIR: return st::OBJECT_PATH_NOT_FOUND;
        case EEXIST: return st::OBJECT_NAME_COLLISION;
        case EACCES:
        case EPERM: return st::ACCESS_DENIED;
        case EISDIR: return st::FILE_IS_A_DIRECTORY;
        case ENOTEMPTY: return st::DIRECTORY_NOT_EMPTY;
        case ENOSPC: return 0xC000007F;
        case EPIPE: return st::PIPE_BROKEN;
    }
    return st::UNSUCCESSFUL;
}



static std::shared_ptr<File> file_of(u64 h, NTSTATUS& s) { return ref_as<File>(h, ObjType::File, s); }

static void complete_plain(u64 event, u64 iosb, NTSTATUS s, u64 info) {
    put_iosb(iosb, s, info);
    if (event) {
        NTSTATUS es;
        if (auto ev = ref_as<Event>(event, ObjType::Event, es)) {
            if (ev->sync_fd >= 0) ntsync::event_set(ev->sync_fd);
        }
    }
}

// NtCreateNamedPipeFile with an empty name under \Device\NamedPipe creates anonymous pipe
// instances; the following open on the same root connects the client end.
static thread_local std::vector<std::u16string> t_pending_anon_pipes;

static std::u16string canonical_pipe_path(std::u16string p) {
    for (char16_t& c : p)
        if (c == u'/') c = u'\\';
    const std::u16string up = upcase(p);
    for (const char16_t* prefix : {u"\\??\\PIPE\\", u"\\\\.\\PIPE\\", u"\\??\\PIPE", u"\\\\.\\PIPE"}) {
        size_t n = std::u16string(prefix).size();
        if (up.rfind(prefix, 0) == 0) {
            std::u16string rest = p.substr(n);
            if (rest.empty()) return u"\\Device\\NamedPipe";
            if (rest[0] != u'\\') rest = u"\\" + rest;
            return u"\\Device\\NamedPipe" + rest;
        }
    }
    return p;
}

// ---- open/create ---------------------------------------------------------------------------

static NTSTATUS open_file(Call& c, u64 handle_out, u32 access, u64 attrs, u64 iosb, u32 disposition, u32 options,
                          u32 share, u32 file_attributes, u64 ea_buf = 0, u32 ea_len = 0) {
    std::u16string path;
    NTSTATUS s = object_path(attrs, path);
    if (!nt::ok(s)) return s;
    path = canonical_pipe_path(std::move(path));
    LOG_TRACE("[file] open %s (access %x disp %u opts %x share %x)", narrow(path).c_str(), access, disposition, options, share);
    {
        std::shared_ptr<File> cf;
        bool handled = false;
        NTSTATUS cs = console_open(attrs, path, access, options, disposition, ea_buf, ea_len, cf, handled);
        if (handled) {
            if (!nt::ok(cs)) return cs;
            *gp<u64>(handle_out) = handles().insert(cf, access, handle_attributes(attrs));
            put_iosb(iosb, st::SUCCESS, FILE_OPENED);
            return st::SUCCESS;
        }
    }
    ResolvedPath rp;
    s = resolve_nt_path(path, rp);
    if (!nt::ok(s)) {
        LOG_TRACE("[file] open %s: bad path 0x%x", narrow(path).c_str(), s);
        return s;
    }
    if (!rp.device.empty()) {
        const std::u16string d = upcase(rp.device);
        std::shared_ptr<File> f;
        if (d == u"NULL" || d == u"NUL") {
            f = std::make_shared<File>();
            f->fd = ::open("/dev/null", O_RDWR | O_CLOEXEC);
            f->owns_fd = true;
            f->dev = File::Dev::Null;
        } else if (d.rfind(u"NAMEDPIPE", 0) == 0) {
            std::u16string up = upcase(path);
            const bool root = up == u"\\DEVICE\\NAMEDPIPE" || up == u"\\DEVICE\\NAMEDPIPE\\";
            if (root && (options & FILE_NON_DIRECTORY_FILE) && !t_pending_anon_pipes.empty()) {
                std::u16string anon = t_pending_anon_pipes.back();
                t_pending_anon_pipes.pop_back();
                auto pi = client().open_pipe(anon);
                if (!nt::ok(pi.status)) return pi.status;
                auto pf = std::make_shared<File>();
                pf->fd = pi.fd;
                pf->owns_fd = true;
                pf->dev = File::Dev::Pipe;
                pf->pipe_name = pi.name;
                pf->nt_path = pi.name;
                pf->access = access;
                pf->options = options;
                pf->server_obj = pi.objid;
                *gp<u64>(handle_out) = handles().insert(pf, access, handle_attributes(attrs));
                put_iosb(iosb, st::SUCCESS, FILE_OPENED);
                return st::SUCCESS;
            }
            if (root) {
                f = std::make_shared<File>();
                f->directory = true;
                f->dev = File::Dev::Pipe;
                f->nt_path = path;
                f->options = options;
                *gp<u64>(handle_out) = handles().insert(f, access, handle_attributes(attrs));
                put_iosb(iosb, st::SUCCESS, FILE_OPENED);
                return st::SUCCESS;
            }
            auto pi = client().open_pipe(path);
            if (!nt::ok(pi.status)) return pi.status;
            auto pf = std::make_shared<File>();
            pf->fd = pi.fd;
            pf->owns_fd = true;
            pf->dev = File::Dev::Pipe;
            pf->pipe_name = pi.name;
            pf->nt_path = path;
            pf->access = access;
            pf->options = options;
            pf->server_obj = pi.objid;
            *gp<u64>(handle_out) = handles().insert(pf, access, handle_attributes(attrs));
            put_iosb(iosb, st::SUCCESS, FILE_OPENED);
            return st::SUCCESS;
        } else {
            LOG_TRACE("[file] device %s not available (%s)", narrow(rp.device).c_str(), narrow(path).c_str());
            return st::OBJECT_NAME_NOT_FOUND;
        }
        f->nt_path = path;
        f->options = options;
        *gp<u64>(handle_out) = handles().insert(f, access, handle_attributes(attrs));
        put_iosb(iosb, st::SUCCESS, FILE_OPENED);
        return st::SUCCESS;
    }
    if (!rp.parent_exists) return st::OBJECT_PATH_NOT_FOUND;

    auto fi = client().open_file(rp.host, path, access, disposition, options, share, file_attributes);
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
    f->access = access;
    f->options = options;
    f->delete_on_close = fi.delete_pending;
    f->server_obj = fi.objid;
    *gp<u64>(handle_out) = handles().insert(f, access, handle_attributes(attrs));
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

NTSYS(NtClose) {
    u64 h = c.arg(0);
    HandleEntry e;
    if (handles().entry(h, e) && e.obj && e.obj->server_obj) client().release_object(e.obj->server_obj);
    return handles().close(h);
}

// Signals an event when one was supplied to an I/O request.
static bool event_signal(u64 event) {
    if (!event) return false;
    NTSTATUS es;
    if (auto ev = ref_as<Event>(event, ObjType::Event, es)) {
        if (ev->sync_fd >= 0) ntsync::event_set(ev->sync_fd);
        return true;
    }
    return false;
}

// ---- read/write ----------------------------------------------------------------------------

NTSYS(NtReadFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    u64 buf = c.arg(5);
    u32 len = c.arg32(6);
    u64 off_ptr = c.arg(7);
    ssize_t n;
    if (f->dev == File::Dev::Console) {
        u64 done = 0;
        NTSTATUS cs = console_read(*f, buf, len, done);
        put_iosb(c.arg(4), cs, done);
        if (event_signal(c.arg(1))) {}
        return cs;
    }
    if (f->dev == File::Dev::Pipe || f->dev == File::Dev::Null) {
        n = ::read(f->fd, gp<void>(buf), len);
    } else {
        std::lock_guard lk(f->mu);
        i64 off = off_ptr ? *gp<i64>(off_ptr) : -2;
        u64 at = (off == -2) ? static_cast<u64>(f->pos()) : static_cast<u64>(off);
        n = pread(f->fd, gp<void>(buf), len, static_cast<off_t>(at));
        if (n > 0) f->set_pos(static_cast<i64>(at + static_cast<u64>(n)));
    }
    if (n < 0) return errno_status(errno);
    if (n == 0 && len) {
        NTSTATUS eof = f->dev == File::Dev::Pipe ? st::PIPE_BROKEN : st::END_OF_FILE;
        complete_plain(c.arg(1), c.arg(4), eof, 0);
        return eof;
    }
    complete_plain(c.arg(1), c.arg(4), st::SUCCESS, static_cast<u64>(n));
    return st::SUCCESS;
}

NTSYS(NtWriteFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    u64 buf = c.arg(5);
    u32 len = c.arg32(6);
    u64 off_ptr = c.arg(7);
    ssize_t n;
    if (f->dev == File::Dev::Console) {
        u64 done = 0;
        NTSTATUS cs = console_write(*f, buf, len, done);
        put_iosb(c.arg(4), cs, done);
        if (event_signal(c.arg(1))) {}
        return cs;
    }
    if (f->dev == File::Dev::Pipe || f->dev == File::Dev::Null) {
        n = ::write(f->fd, gp<void>(buf), len);
    } else {
        std::lock_guard lk(f->mu);
        i64 off = off_ptr ? *gp<i64>(off_ptr) : -2;
        u64 at;
        if (off == -1) {
            struct stat sb;
            fstat(f->fd, &sb);
            at = static_cast<u64>(sb.st_size);
        } else {
            at = (off == -2) ? static_cast<u64>(f->pos()) : static_cast<u64>(off);
        }
        n = pwrite(f->fd, gp<void>(buf), len, static_cast<off_t>(at));
        if (n > 0) f->set_pos(static_cast<i64>(at + static_cast<u64>(n)));
    }
    if (n < 0) return errno_status(errno);
    complete_plain(c.arg(1), c.arg(4), st::SUCCESS, static_cast<u64>(n));
    return st::SUCCESS;
}

NTSYS(NtFlushBuffersFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    if (f->dev == File::Dev::Disk && f->fd >= 0) fsync(f->fd);
    put_iosb(c.arg(1), st::SUCCESS, 0);
    return st::SUCCESS;
}

NTSYS(NtFlushBuffersFileEx) {
    put_iosb(c.arg(4), st::SUCCESS, 0);
    return st::SUCCESS;
}

NTSYS(NtCancelIoFile) {
    put_iosb(c.arg(1), st::SUCCESS, 0);
    return st::SUCCESS;
}

// ---- information --------------------------------------------------------------------------

static NTSTATUS fill_file_info(File* f, u32 cls, u64 buf, u32 len, u32& written) {
    struct stat sb {};
    bool have = f->fd >= 0 && fstat(f->fd, &sb) == 0;
    auto need = [&](u32 n) {
        written = n;
        return len >= n;
    };
    std::u16string nt = f->nt_path;
    if (nt.rfind(u"\\??\\", 0) == 0) nt = nt.substr(4);
    std::u16string name_no_drive = nt.size() > 2 && nt[1] == u':' ? nt.substr(2) : nt;
    if (!name_no_drive.empty() && name_no_drive[0] != u'\\') name_no_drive = u"\\" + name_no_drive;
    switch (cls) {
        case 4: {  // FileBasicInformation
            if (!need(sizeof(BasicInfo))) return st::INFO_LENGTH_MISMATCH;
            BasicInfo bi = (have && f->dev == File::Dev::Disk) ? basic_of_fd(f->fd, sb) : BasicInfo{};
            if (f->dev != File::Dev::Disk) bi.FileAttributes = FILE_ATTRIBUTE_NORMAL;
            std::memcpy(gp<void>(buf), &bi, sizeof(bi));
            return st::SUCCESS;
        }
        case 5: {  // FileStandardInformation
            if (!need(0x18)) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, 0x18);
            if (have && f->dev == File::Dev::Disk) {
                *gp<u64>(buf) = align_up(static_cast<u64>(sb.st_size), 4096);
                *gp<u64>(buf + 8) = static_cast<u64>(sb.st_size);
                *gp<u32>(buf + 16) = static_cast<u32>(sb.st_nlink);
                gp<u8>(buf)[21] = S_ISDIR(sb.st_mode) ? 1 : 0;
            } else {
                *gp<u32>(buf + 16) = 1;
            }
            bool delete_pending = f->delete_on_close;
            if (f->server_obj) {
                bool dp = false;
                if (nt::ok(client().query_file(f->server_obj, dp))) delete_pending = dp;
            }
            gp<u8>(buf)[20] = delete_pending ? 1 : 0;
            return st::SUCCESS;
        }
        case 6: {  // FileInternalInformation
            if (!need(8)) return st::INFO_LENGTH_MISMATCH;
            *gp<u64>(buf) = have ? static_cast<u64>(sb.st_ino) : 0;
            return st::SUCCESS;
        }
        case 7: {  // FileEaInformation
            if (!need(4)) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = 0;
            return st::SUCCESS;
        }
        case 8: {  // FileAccessInformation
            if (!need(4)) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = f->access;
            return st::SUCCESS;
        }
        case 9: {  // FileNameInformation
            u32 n = static_cast<u32>(name_no_drive.size() * 2);
            written = 4 + n;
            if (len < 4) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = n;
            u32 copy = std::min<u32>(n, len - 4);
            std::memcpy(gp<void>(buf + 4), name_no_drive.data(), copy);
            if (copy < n) {
                written = len;
                return st::BUFFER_OVERFLOW;
            }
            return st::SUCCESS;
        }
        case 14: {  // FilePositionInformation
            if (!need(8)) return st::INFO_LENGTH_MISMATCH;
            *gp<u64>(buf) = static_cast<u64>(f->pos());
            return st::SUCCESS;
        }
        case 16: {  // FileModeInformation
            if (!need(4)) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = f->options & 0x103E;
            return st::SUCCESS;
        }
        case 17: {  // FileAlignmentInformation
            if (!need(4)) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = 0;
            return st::SUCCESS;
        }
        case 18: {  // FileAllInformation
            u32 w;
            if (len < 0x68) {
                written = 0x68;
                return st::INFO_LENGTH_MISMATCH;
            }
            fill_file_info(f, 4, buf, 0x28, w);
            fill_file_info(f, 5, buf + 0x28, 0x18, w);
            fill_file_info(f, 6, buf + 0x40, 8, w);
            fill_file_info(f, 7, buf + 0x48, 4, w);
            fill_file_info(f, 8, buf + 0x4C, 4, w);
            fill_file_info(f, 14, buf + 0x50, 8, w);
            fill_file_info(f, 16, buf + 0x58, 4, w);
            fill_file_info(f, 17, buf + 0x5C, 4, w);
            NTSTATUS s = fill_file_info(f, 9, buf + 0x60, len - 0x60, w);
            written = 0x60 + w;
            return s;
        }
        case 34: {  // FileNetworkOpenInformation
            if (!need(0x38)) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, 0x38);
            if (have) {
                BasicInfo bi = basic_of_fd(f->fd, sb);
                std::memcpy(gp<void>(buf), &bi, 32);
                *gp<u64>(buf + 32) = align_up(static_cast<u64>(sb.st_size), 4096);
                *gp<u64>(buf + 40) = static_cast<u64>(sb.st_size);
                *gp<u32>(buf + 48) = bi.FileAttributes;
            }
            return st::SUCCESS;
        }
        case 35: {  // FileAttributeTagInformation
            if (!need(8)) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = have ? attributes_of(sb) : FILE_ATTRIBUTE_NORMAL;
            *gp<u32>(buf + 4) = 0;
            return st::SUCCESS;
        }
        case 43: {  // FileIoPriorityHintInformation
            if (!need(4)) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = 2;
            return st::SUCCESS;
        }
        case 59: {  // FileIdInformation
            if (!need(24)) return st::INFO_LENGTH_MISMATCH;
            *gp<u64>(buf) = have ? static_cast<u64>(sb.st_dev) : 0;
            *gp<u64>(buf + 8) = have ? static_cast<u64>(sb.st_ino) : 0;
            *gp<u64>(buf + 16) = 0;
            return st::SUCCESS;
        }
        case 68: {  // FileStatInformation
            if (!need(0x48)) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, 0x48);
            if (have) {
                *gp<u64>(buf) = static_cast<u64>(sb.st_ino);
                BasicInfo bi = basic_of_fd(f->fd, sb);
                std::memcpy(gp<void>(buf + 8), &bi, 32);
                *gp<u64>(buf + 40) = align_up(static_cast<u64>(sb.st_size), 4096);
                *gp<u64>(buf + 48) = static_cast<u64>(sb.st_size);
                *gp<u32>(buf + 56) = bi.FileAttributes;
                *gp<u32>(buf + 64) = static_cast<u32>(sb.st_nlink);
                *gp<u32>(buf + 68) = f->access;
            }
            return st::SUCCESS;
        }
    }
    LOG_TRACE("[file] NtQueryInformationFile class %u not supported", cls);
    return st::INVALID_INFO_CLASS;
}

NTSYS(NtQueryInformationFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    u32 written = 0;
    s = fill_file_info(f.get(), c.arg32(4), c.arg(2), c.arg32(3), written);
    if (nt::ok(s) || s == st::BUFFER_OVERFLOW || s == st::INFO_LENGTH_MISMATCH) put_iosb(c.arg(1), s, written);
    return s;
}

NTSYS(NtSetInformationFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    u64 buf = c.arg(2);
    u32 len = c.arg32(3);
    u32 cls = c.arg32(4);
    switch (cls) {
        case 4: {  // FileBasicInformation
            if (len < 0x28) return st::INFO_LENGTH_MISMATCH;
            // Attributes are not really enforced; ignore.
            break;
        }
        case 13:
        case 64: {  // disposition: delete on close
            NTSTATUS rs = f->server_obj ? client().set_file_delete(f->server_obj, true) : st::SUCCESS;
            if (!nt::ok(rs)) return rs;
            f->delete_on_close = true;
            break;
        }
        case 14: {  // FilePositionInformation
            if (len < 8) return st::INFO_LENGTH_MISMATCH;
            std::lock_guard lk(f->mu);
            f->set_pos(*gp<i64>(buf));
            break;
        }
        case 19: break;  // FileAllocationInformation
        case 20: {  // FileEndOfFileInformation
            if (len < 8) return st::INFO_LENGTH_MISMATCH;
            if (f->fd >= 0 && f->dev == File::Dev::Disk && ftruncate(f->fd, *gp<i64>(buf)) != 0)
                return errno_status(errno);
            break;
        }
        case 10:
        case 65: {  // FileRenameInformation(Ex)
            u32 flags = cls == 65 ? *gp<u32>(buf) : gp<const u8>(buf)[0];
            bool replace = cls == 65 ? (flags & 1) : flags != 0;
            u64 root = *gp<u64>(buf + 8);
            u32 nlen = *gp<u32>(buf + 16);
            std::u16string name(gp<const char16_t>(buf + 20), nlen / 2);
            if (root) {
                auto r = handles().get(root);
                if (!r || r->type != ObjType::File) return st::INVALID_HANDLE;
                name = static_cast<File*>(r.get())->nt_path + u"\\" + name;
            }
            ResolvedPath rp;
            s = resolve_nt_path(name, rp);
            if (!nt::ok(s)) return s;
            int rflags = replace ? 0 : RENAME_NOREPLACE;
            if (::syscall(SYS_renameat2, AT_FDCWD, f->host_path.c_str(), AT_FDCWD, rp.host.c_str(), rflags) != 0)
                return errno_status(errno);
            f->host_path = rp.host;
            f->nt_path = dos_to_nt(rp.dos);
            if (f->server_obj) {
                NTSTATUS rs = client().rename_file(f->server_obj, f->host_path, f->nt_path);
                if (!nt::ok(rs)) return rs;
            }
            break;
        }
        default:
            LOG_TRACE("[file] NtSetInformationFile class %u accepted/ignored", cls);
            break;
    }
    put_iosb(c.arg(1), st::SUCCESS, 0);
    return st::SUCCESS;
}

// ---- attributes and directory --------------------------------------------------------------

static NTSTATUS attributes_from_path(u64 attrs, struct stat& sb, NTSTATUS& error, BasicInfo* basic = nullptr) {
    std::u16string path;
    error = object_path(attrs, path);
    if (!nt::ok(error)) return error;
    LOG_TRACE("[file] attributes %s", narrow(path).c_str());
    ResolvedPath rp;
    error = resolve_nt_path(path, rp);
    if (!nt::ok(error)) return error;
    if (!rp.exists) {
        error = st::OBJECT_NAME_NOT_FOUND;
        return error;
    }
    if (stat(rp.host.c_str(), &sb) != 0) {
        error = errno_status(errno);
        return error;
    }
    if (basic) {
        struct statx sx{};
        bool ok = ::statx(AT_FDCWD, rp.host.c_str(), AT_STATX_SYNC_AS_STAT,
                          STATX_BTIME | STATX_ATIME | STATX_MTIME | STATX_CTIME, &sx) == 0;
        *basic = basic_with_statx(sb, ok ? &sx : nullptr);
    }
    error = st::SUCCESS;
    return st::SUCCESS;
}

NTSYS(NtQueryAttributesFile) {
    struct stat sb;
    BasicInfo bi{};
    NTSTATUS s;
    attributes_from_path(c.arg(0), sb, s, &bi);
    if (!nt::ok(s)) return s;
    std::memcpy(gp<void>(c.arg(1)), &bi, sizeof(bi));
    return st::SUCCESS;
}

NTSYS(NtQueryFullAttributesFile) {
    struct stat sb;
    BasicInfo bi{};
    NTSTATUS s;
    attributes_from_path(c.arg(0), sb, s, &bi);
    if (!nt::ok(s)) return s;
    std::memset(gp<void>(c.arg(1)), 0, 0x38);
    std::memcpy(gp<void>(c.arg(1)), &bi, 32);
    *gp<u64>(c.arg(1) + 32) = align_up(static_cast<u64>(sb.st_size), 4096);
    *gp<u64>(c.arg(1) + 40) = static_cast<u64>(sb.st_size);
    *gp<u32>(c.arg(1) + 48) = bi.FileAttributes;
    return st::SUCCESS;
}

NTSYS(NtQueryVolumeInformationFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    u64 buf = c.arg(2);
    u32 len = c.arg32(3);
    u32 cls = c.arg32(4);
    u32 written = 0;
    NTSTATUS r = st::SUCCESS;
    switch (cls) {
        case 1: {  // FileFsVolumeInformation
            const char16_t* label = u"Windows";
            const u32 label_bytes = 7 * 2;
            const u32 need = 0x12 + label_bytes;
            written = need;
            if (len < need) {
                r = st::INFO_LENGTH_MISMATCH;
                break;
            }
            std::memset(gp<void>(buf), 0, need);
            *gp<u64>(buf) = 134000000000000000ull;
            *gp<u32>(buf + 8) = 0xC1D00001;  // volume serial
            *gp<u32>(buf + 12) = label_bytes;
            *gp<u8>(buf + 16) = 0;  // SupportsObjects
            std::memcpy(gp<void>(buf + 18), label, label_bytes);
            break;
        }
        case 2: {  // FileFsLabelInformation
            const char16_t* label = u"Windows";
            const u32 label_bytes = 7 * 2;
            const u32 need = 4 + label_bytes;
            written = need;
            if (len < need) {
                r = st::INFO_LENGTH_MISMATCH;
                break;
            }
            *gp<u32>(buf) = label_bytes;
            std::memcpy(gp<void>(buf + 4), label, label_bytes);
            break;
        }
        case 3: {  // FileFsSizeInformation
            constexpr u32 need = 0x18;
            written = need;
            if (len < need) {
                r = st::INFO_LENGTH_MISMATCH;
                break;
            }
            *gp<u64>(buf) = 1ull << 24;
            *gp<u64>(buf + 8) = 1ull << 22;
            *gp<u32>(buf + 16) = 8;
            *gp<u32>(buf + 20) = 512;
            break;
        }
        case 4: {  // FileFsDeviceInformation {DeviceType, Characteristics}
            constexpr u32 need = 8;
            written = need;
            if (len < need) {
                r = st::INFO_LENGTH_MISMATCH;
                break;
            }
            u32 type = 7;  // FILE_DEVICE_DISK
            u32 chars = 0;
            switch (f->dev) {
                case File::Dev::Pipe: type = 0x11; break;  // FILE_DEVICE_NAMED_PIPE
                case File::Dev::Null: type = 0x15; break;  // FILE_DEVICE_NULL
                case File::Dev::Console: type = 0x50; break;  // FILE_DEVICE_CONSOLE
                default: break;
            }
            *gp<u32>(buf) = type;
            *gp<u32>(buf + 4) = chars;
            break;
        }
        case 5: {  // FileFsAttributeInformation
            const char16_t* fsname = u"NTFS";
            const u32 name_bytes = 4 * 2;
            const u32 need = 0x0C + name_bytes + 2;
            written = need;
            if (len < need) {
                r = st::INFO_LENGTH_MISMATCH;
                break;
            }
            std::memset(gp<void>(buf), 0, need);
            *gp<u32>(buf) = 0x00000003;      // FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK
            *gp<u32>(buf + 4) = 255;         // MaximumComponentNameLength
            *gp<u32>(buf + 8) = name_bytes;  // FileSystemNameLength
            std::memcpy(gp<void>(buf + 12), fsname, name_bytes);
            break;
        }
        case 7: {  // FileFsFullSizeInformation
            constexpr u32 need = 0x20;
            written = need;
            if (len < need) {
                r = st::INFO_LENGTH_MISMATCH;
                break;
            }
            *gp<u64>(buf) = 1ull << 24;
            *gp<u64>(buf + 8) = 1ull << 22;
            *gp<u64>(buf + 16) = 1ull << 22;
            *gp<u32>(buf + 24) = 8;
            *gp<u32>(buf + 28) = 512;
            break;
        }
        default:
            LOG_TRACE("[file] NtQueryVolumeInformationFile class %u not supported", cls);
            r = st::INVALID_INFO_CLASS;
            break;
    }
    put_iosb(c.arg(1), r, written);
    return r;
}

NTSYS(NtDeviceIoControlFile) {
    // (FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, IoControlCode,
    //  InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength)
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    u64 iosb = c.arg(4), event = c.arg(1);
    u32 code = c.arg32(5);
    u64 inbuf = c.arg(6);
    u32 inlen = c.arg32(7);
    u64 outbuf = c.arg(8);
    u32 outlen = c.arg32(9);
    if (f->dev != File::Dev::Console) {
        LOG_TRACE("[ioctl] %x on non-console device", code);
        if (iosb) put_iosb(iosb, st::INVALID_DEVICE_REQUEST, 0);
        event_signal(event);
        return st::INVALID_DEVICE_REQUEST;
    }
    u64 info = 0;
    NTSTATUS r = console_ioctl(*f, code, inbuf, inlen, outbuf, outlen, info);
    if (iosb) put_iosb(iosb, r, info);
    event_signal(event);
    return r;
}

NTSYS(NtFsControlFile) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    u64 iosb = c.arg(4), event = c.arg(1);
    if (f->dev == File::Dev::Console) {
        u64 info = 0;
        NTSTATUS r = console_ioctl(*f, c.arg32(5), c.arg(6), c.arg32(7), c.arg(8), c.arg32(9), info);
        if (iosb) put_iosb(iosb, r, info);
        event_signal(event);
        return r;
    }
    if (f->dev == File::Dev::Pipe) {
        u32 code = c.arg32(5);
        NTSTATUS r = st::INVALID_DEVICE_REQUEST;
        if (code == 0x00110008 || code == 0x00110004) r = st::SUCCESS;  // PIPE_LISTEN / PIPE_DISCONNECT
        LOG_TRACE("[pipe] fsctl %x -> 0x%x", code, r);
        if (iosb) put_iosb(iosb, r, 0);
        event_signal(event);
        return r;
    }
    if (iosb) put_iosb(iosb, st::INVALID_DEVICE_REQUEST, 0);
    event_signal(event);
    return st::INVALID_DEVICE_REQUEST;
}

NTSYS(NtCreateNamedPipeFile) {
    u64 handle_out = c.arg(0);
    u32 access = c.arg32(1);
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
    auto pi = client().create_pipe(path);
    if (!nt::ok(pi.status)) return pi.status;
    auto f = std::make_shared<File>();
    f->fd = pi.fd;
    f->owns_fd = true;
    f->dev = File::Dev::Pipe;
    f->pipe_name = pi.name;
    f->pipe_server_end = true;
    f->nt_path = pi.name;
    f->access = access;
    f->options = c.arg32(6);
    f->server_obj = pi.objid;
    if (root) t_pending_anon_pipes.push_back(pi.name);
    *gp<u64>(handle_out) = handles().insert(f, access, handle_attributes(attrs));
    put_iosb(iosb, st::SUCCESS, 2);  // FILE_CREATED
    return st::SUCCESS;
}

// ---- directory enumeration ------------------------------------------------------------------

struct LinuxDirent64 {
    u64 d_ino;
    i64 d_off;
    u16 d_reclen;
    u8 d_type;
    char d_name[];
};

static char16_t lower_ascii(char16_t c) {
    return (c >= u'A' && c <= u'Z') ? static_cast<char16_t>(c - u'A' + u'a') : c;
}

static bool wildcard_match(const std::u16string& s, const std::u16string& pat) {
    size_t si = 0, pi = 0, star = static_cast<size_t>(-1), mark = 0;
    while (si < s.size()) {
        if (pi < pat.size()) {
            char16_t c = pat[pi];
            if (c == u'*' || c == u'<') {  // DOS_STAR ('<') is emitted by kernelbase
                star = pi++;
                mark = si;
                continue;
            }
            if (c == u'?' || c == u'>') {
                ++si;
                ++pi;
                continue;
            }
            if (c == u'"') {  // DOS_DOT: dot, or end-of-name
                if (s[si] == u'.') {
                    ++si;
                    ++pi;
                    continue;
                }
            } else if (lower_ascii(c) == lower_ascii(s[si])) {
                ++si;
                ++pi;
                continue;
            }
        }
        if (star != static_cast<size_t>(-1)) {
            pi = star + 1;
            si = ++mark;
        } else {
            return false;
        }
    }
    while (pi < pat.size() && (pat[pi] == u'*' || pat[pi] == u'<' || pat[pi] == u'"')) ++pi;
    return pi == pat.size();
}

static u32 directory_name_offset(u32 cls) {
    switch (cls) {
        case 1: return 0x40;   // FileDirectoryInformation
        case 2: return 0x44;   // FileFullDirectoryInformation
        case 3: return 94;     // FileBothDirectoryInformation
        case 12: return 12;    // FileNamesInformation
        case 37: return 104;   // FileIdBothDirectoryInformation
        case 38: return 80;    // FileIdFullDirectoryInformation
        case 60: return 88;    // FileIdExtdDirectoryInformation
        default: return static_cast<u32>(-1);
    }
}

static BasicInfo directory_entry_basic(int dirfd, const char* name, struct stat& sb) {
    if (fstatat(dirfd, name, &sb, AT_SYMLINK_NOFOLLOW) != 0) {
        sb = {};
        return BasicInfo{};
    }
    struct statx sx{};
    bool ok = ::statx(dirfd, name, AT_SYMLINK_NOFOLLOW | AT_STATX_SYNC_AS_STAT,
                      STATX_BTIME | STATX_ATIME | STATX_MTIME | STATX_CTIME, &sx) == 0;
    return basic_with_statx(sb, ok ? &sx : nullptr);
}

static void fill_directory_entry(u32 cls, u64 p, u32 index, const std::u16string& name, const struct stat& sb,
                                 const BasicInfo& bi, u32 name_off) {
    u32 name_bytes = static_cast<u32>(name.size() * 2);
    std::memcpy(gp<void>(p + name_off), name.data(), name_bytes);
    if (cls == 12) {
        *gp<u32>(p + 0) = 0;
        *gp<u32>(p + 4) = index;
        *gp<u32>(p + 8) = name_bytes;
        return;
    }
    *gp<u32>(p + 0) = 0;  // NextEntryOffset, patched when another entry follows
    *gp<u32>(p + 4) = index;
    *gp<u64>(p + 8) = bi.CreationTime;
    *gp<u64>(p + 16) = bi.LastAccessTime;
    *gp<u64>(p + 24) = bi.LastWriteTime;
    *gp<u64>(p + 32) = bi.ChangeTime;
    u64 size = static_cast<u64>(sb.st_size);
    *gp<u64>(p + 40) = size;
    *gp<u64>(p + 48) = align_up(size, 4096);
    *gp<u32>(p + 56) = bi.FileAttributes;
    *gp<u32>(p + 60) = name_bytes;
    *gp<u32>(p + 64) = 0;  // EaSize
    if (cls == 3 || cls == 37) {
        *gp<u8>(p + 68) = 0;  // ShortNameLength
    }
    if (cls == 37) *gp<u64>(p + 96) = static_cast<u64>(sb.st_ino);
    if (cls == 38) *gp<u64>(p + 72) = static_cast<u64>(sb.st_ino);
    if (cls == 60) {
        *gp<u32>(p + 68) = 0;  // ReparsePointTag
        *gp<u64>(p + 72) = static_cast<u64>(sb.st_ino);
        *gp<u64>(p + 80) = 0;
    }
}

static NTSTATUS query_directory(Call& c, bool extended) {
    u64 event = c.arg(1);
    u64 iosb = c.arg(4);
    u64 buf = c.arg(5);
    u32 len = c.arg32(6);
    u32 cls = c.arg32(7);
    bool single = false, restart = false;
    u64 name_ptr = 0;
    if (!extended) {
        single = c.flag(8);
        name_ptr = c.arg(9);
        restart = c.flag(10);
    } else {
        u32 flags = c.arg32(8);
        single = (flags & 0x2) != 0;
        restart = (flags & 0x1) != 0;
        name_ptr = c.arg(9);
    }
    NTSTATUS s;
    auto f = file_of(c.arg(0), s);
    if (!f) return s;
    if (!f->directory || f->fd < 0) return st::NOT_A_DIRECTORY;
    if (len && (!buf || !AddressSpace::get().writable(buf, len))) return st::ACCESS_VIOLATION;
    u32 name_off = directory_name_offset(cls);
    if (name_off == static_cast<u32>(-1)) return st::INVALID_INFO_CLASS;

    std::lock_guard lk(f->mu);
    if (!f->dir_pattern_set) {
        f->dir_pattern = name_ptr ? read_ustr(name_ptr) : std::u16string();
        f->dir_pattern_set = true;
    }
    const std::u16string& pattern = f->dir_pattern;
    if (restart && ::lseek(f->fd, 0, SEEK_SET) < 0) {
        s = errno_status(errno);
        complete_plain(event, iosb, s, 0);
        return s;
    }
    LOG_TRACE("[file] query dir handle %llx cls %u len %u single=%d restart=%d pattern='%s'",
              (unsigned long long)c.arg(0), cls, len, single, restart, narrow(pattern).c_str());
    off_t resume = ::lseek(f->fd, 0, SEEK_CUR);
    if (resume < 0) resume = 0;

    u8 dent_buf[8192];
    u32 used = 0, count = 0, index = 0, prev_off = 0;
    bool stop = false;
    while (!stop) {
        ssize_t n = ::syscall(SYS_getdents64, f->fd, dent_buf, sizeof(dent_buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            s = errno_status(errno);
            complete_plain(event, iosb, s, 0);
            return s;
        }
        if (n == 0) break;
        for (ssize_t off = 0; off < n;) {
            auto* de = reinterpret_cast<LinuxDirent64*>(dent_buf + off);
            if (!de->d_reclen || off + de->d_reclen > n) {
                off = n;
                break;
            }
            off += de->d_reclen;
            const char* dname = de->d_name;
            if (!std::strcmp(dname, ".") || !std::strcmp(dname, "..")) {
                resume = de->d_off;
                continue;
            }
            std::u16string name = widen(std::string(dname));
            if (!pattern.empty() && !wildcard_match(name, pattern)) {
                resume = de->d_off;
                continue;
            }
            u32 name_bytes = static_cast<u32>(name.size() * 2);
            u32 need = name_off + name_bytes;
            u32 padded = (need + 7) & ~7u;
            if (used == 0 && padded > len) {
                ::lseek(f->fd, resume, SEEK_SET);
                complete_plain(event, iosb, st::INFO_LENGTH_MISMATCH, need);
                return st::INFO_LENGTH_MISMATCH;
            }
            if (used + padded > len) {
                stop = true;
                break;
            }
            if (count) *gp<u32>(buf + prev_off) = used - prev_off;
            struct stat sb {};
            BasicInfo bi = directory_entry_basic(f->fd, dname, sb);
            std::memset(gp<void>(buf + used), 0, padded);
            fill_directory_entry(cls, buf + used, index++, name, sb, bi, name_off);
            prev_off = used;
            used += padded;
            ++count;
            resume = de->d_off;
            if (single) {
                stop = true;
                break;
            }
        }
    }
    ::lseek(f->fd, resume, SEEK_SET);
    if (!count) {
        complete_plain(event, iosb, st::NO_MORE_FILES, 0);
        return st::NO_MORE_FILES;
    }
    complete_plain(event, iosb, st::SUCCESS, used);
    return st::SUCCESS;
}

NTSYS(NtQueryDirectoryFile) { return query_directory(c, false); }
NTSYS(NtQueryDirectoryFileEx) { return query_directory(c, true); }

}  // namespace nt
