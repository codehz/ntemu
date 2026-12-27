#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include "file_security.hpp"

#include "file_internal.hpp"
#include "fs.hpp"
#include "console.hpp"
#include "boot.hpp"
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

BasicInfo basic_with_statx(const struct stat& sb, const struct statx* sx) {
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

static void file_stat_info(u64 buf, u32 cls, const struct stat& sb, const BasicInfo& bi, u32 access) {
    *gp<u64>(buf) = sb.st_ino;
    std::memcpy(gp<void>(buf + 8), &bi, 32);
    *gp<u64>(buf + 40) = align_up(static_cast<u64>(sb.st_size), 4096);
    *gp<u64>(buf + 48) = sb.st_size;
    *gp<u32>(buf + 56) = bi.FileAttributes;
    *gp<u32>(buf + 64) = sb.st_nlink;
    if (cls == 77) {
        *gp<u32>(buf + 68) = 7; // FILE_DEVICE_DISK
        *gp<u64>(buf + 80) = 0xC1D00001;
        *gp<u64>(buf + 88) = sb.st_ino;
    } else *gp<u32>(buf + 68) = access;
}

static NTSTATUS fill_file_info(File* f, u32 cls, u64 buf, u32 len, u32& written, u32 granted = 0) {
    struct stat sb {};
    bool have = f->fd >= 0 && fstat(f->fd, &sb) == 0;
    auto need = [&](u32 n) {
        written = n;
        return len >= n;
    };
    std::u16string nt = f->nt_path;
    if (cls == 9 && f->dev == File::Dev::Disk && f->server_obj) {
        bool pending;
        auto status = client().query_file(f->server_obj, pending, &nt);
        if (!ok(status)) return status;
    }
    if (nt.rfind(u"\\??\\", 0) == 0) nt = nt.substr(4);
    std::u16string name_no_drive = nt.size() > 2 && nt[1] == u':' ? nt.substr(2) : nt;
    if (!name_no_drive.empty() && name_no_drive[0] != u'\\') name_no_drive = u"\\" + name_no_drive;
    switch (cls) {
        case 41:  // FileIoCompletionNotificationInformation
            if (!need(4)) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf) = f->notification_modes.load();
            return st::SUCCESS;
        case 23: {  // FilePipeInformation
            if (f->dev != File::Dev::Pipe) return st::INVALID_DEVICE_REQUEST;
            if (!need(8)) return st::INFO_LENGTH_MISMATCH;
            std::lock_guard lk(f->mu);
            *gp<u32>(buf) = f->pipe_read_message;
            *gp<u32>(buf + 4) = 0;
            return st::SUCCESS;
        }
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
            *gp<u32>(buf) = granted;
            return st::SUCCESS;
        }
        case 48:    // FileNormalizedNameInformation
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
            fill_file_info(f, 8, buf + 0x4C, 4, w, granted);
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
        case 68: // FileStatInformation
        case 77: { // FileStatBasicInformation
            if (!need(cls == 77 ? 104 : 72)) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, written);
            if (have) file_stat_info(buf, cls, sb, basic_of_fd(f->fd, sb), granted);
            return st::SUCCESS;
        }
    }
    LOG_TRACE("[file] NtQueryInformationFile class %u not supported", cls);
    return st::INVALID_INFO_CLASS;
}

NTSYS(NtQueryInformationFile) {
    NTSTATUS s;
    u32 granted;
    auto f = file_of(c.arg(0), s, &granted);
    if (!f) return s;
    u32 written = 0;
    u32 cls = c.arg32(4);
    if (f->dev == File::Dev::Disk && !(granted & 0x80) &&
        (cls == 4 || cls == 18 || cls == 34 || cls == 35 || cls == 68 || cls == 77)) return st::ACCESS_DENIED;
    s = fill_file_info(f.get(), cls, c.arg(2), c.arg32(3), written, granted);
    if (nt::ok(s) || s == st::BUFFER_OVERFLOW || s == st::INFO_LENGTH_MISMATCH) put_iosb(c.arg(1), s, written);
    return s;
}

NTSYS(NtSetInformationFile) {
    NTSTATUS s;
    u32 granted;
    auto f = file_of(c.arg(0), s, &granted);
    if (!f) return s;
    u64 buf = c.arg(2);
    u32 len = c.arg32(3);
    u32 cls = c.arg32(4);
    if (f->dev == File::Dev::Disk) {
        if (cls == 4 && !(granted & 0x100)) return st::ACCESS_DENIED;
        if ((cls == 19 || cls == 20) && !(granted & 2)) return st::ACCESS_DENIED;
        if ((cls == 10 || cls == 65 || cls == 13 || cls == 64) && !(granted & 0x10000)) return st::ACCESS_DENIED;
    }
    switch (cls) {
        case 41: {  // FileIoCompletionNotificationInformation
            if (len < 4) return st::INFO_LENGTH_MISMATCH;
            if (!AddressSpace::get().readable(buf, 4)) return st::ACCESS_VIOLATION;
            u32 modes = *gp<u32>(buf);
            if (modes & ~(File::skip_port_on_success | File::skip_handle_event)) return st::INVALID_PARAMETER;
            if ((modes & File::skip_port_on_success) && file_is_sync(*f)) return st::INVALID_PARAMETER;
            f->notification_modes.fetch_or(modes);
            break;
        }
        case 23: {  // FilePipeInformation
            if (f->dev != File::Dev::Pipe) return st::INVALID_DEVICE_REQUEST;
            if (len < 8) return st::INFO_LENGTH_MISMATCH;
            if (!AddressSpace::get().readable(buf, 8)) return st::ACCESS_VIOLATION;
            u32 mode = *gp<u32>(buf);
            if (mode > 1 || (mode && !f->pipe_message)) return st::INVALID_PARAMETER;
            if (!f->pipe_message) break;
            std::lock_guard lk(f->mu);
            s = client().set_pipe_mode(f->server_obj, mode);
            if (!ok(s)) return s;
            f->pipe_read_message = mode;
            break;
        }
        case 4: {  // FileBasicInformation
            if (len < 0x28) return st::INFO_LENGTH_MISMATCH;
            // Attributes are not really enforced; ignore.
            break;
        }
        case 30:     // FileCompletionInformation
        case 61: {   // FileReplaceCompletionInformation
            if (len < 16) return st::INFO_LENGTH_MISMATCH;
            if (!buf || !AddressSpace::get().readable(buf, 16)) return st::ACCESS_VIOLATION;
            u64 port_handle = *gp<u64>(buf);
            u64 key = *gp<u64>(buf + 8);
            std::shared_ptr<Object> port;
            if (port_handle) {
                port = ref_as<Object>(port_handle, ObjType::IoCompletion, s);
                if (!port) return s;
            }
            std::lock_guard lk(f->mu);
            if (f->locally_closed) return st::INVALID_HANDLE;
            if (file_is_sync(*f) || (cls == 30 && (!port_handle || f->completion_port))) return st::INVALID_PARAMETER;
            if (transferable(*f)) {
                u64 id = port ? port->server_obj : 0;
                s = client().file_completion(f->server_obj, cls, id, key);
                if (!ok(s)) return s;
                break;
            }
            if (port) {
                if (port->server_obj) {
                    NTSTATUS as = client().acquire_object(port->server_obj);
                    if (!nt::ok(as)) return as;
                }
            }
            if (f->completion_port) client().release_object(f->completion_port->server_obj);
            f->completion_port = port;
            f->completion_key = key;
            break;
        }
        case 13:
        case 64: {  // disposition: delete on close
            u32 size = cls == 64 ? 4 : 1;
            if (len < size) return st::INFO_LENGTH_MISMATCH;
            if (!AddressSpace::get().readable(buf, size)) return st::ACCESS_VIOLATION;
            bool pending = cls == 64 ? (*gp<u32>(buf) & 1) != 0 : *gp<u8>(buf) != 0;
            if (f->server_obj) {
                auto status = client().set_file_delete(f->server_obj, pending);
                if (!ok(status)) return status;
            } else f->delete_on_close = pending;
            break;
        }
        case 14: {  // FilePositionInformation
            if (len < 8) return st::INFO_LENGTH_MISMATCH;
            std::lock_guard lk(f->mu);
            if (!f->set_pos(*gp<i64>(buf))) return st::INVALID_PARAMETER;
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
            if (len < 20) return st::INFO_LENGTH_MISMATCH;
            if (!AddressSpace::get().readable(buf, len)) return st::ACCESS_VIOLATION;
            u32 flags = cls == 65 ? *gp<u32>(buf) : gp<const u8>(buf)[0];
            bool replace = cls == 65 ? (flags & 1) : flags != 0;
            u64 root = *gp<u64>(buf + 8);
            u32 nlen = *gp<u32>(buf + 16);
            if (!nlen || (nlen & 1) || nlen > len - 20) return st::INVALID_PARAMETER;
            std::u16string name(gp<const char16_t>(buf + 20), nlen / 2);
            if (root) {
                auto r = handles().get(root);
                if (!r || r->type != ObjType::File) return st::INVALID_HANDLE;
                name = static_cast<File*>(r.get())->nt_path + u"\\" + name;
            }
            ResolvedPath rp;
            s = resolve_nt_path(name, rp);
            if (!nt::ok(s)) return s;
            if (!f->server_obj || f->dev != File::Dev::Disk) return st::INVALID_DEVICE_REQUEST;
            auto path = dos_to_nt(rp.dos);
            s = client().rename_file(f->server_obj, rp.host, path, replace);
            if (!ok(s)) return s;
            f->host_path = std::move(rp.host);
            f->nt_path = std::move(path);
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
    error = disk::check_path(rp.host, 0x80, cm::effective_subject());
    if (!ok(error)) return error;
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

NTSYS(NtQueryInformationByName) {
    u32 cls = c.arg32(4);
    if (cls != 68 && cls != 77) return st::INVALID_INFO_CLASS;
    u32 size = cls == 77 ? 104 : 72;
    if (c.arg32(3) < size) return st::INFO_LENGTH_MISMATCH;
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(1), sizeof(IoStatusBlock)) || !vm.writable(c.arg(2), size)) return st::ACCESS_VIOLATION;
    struct stat sb;
    BasicInfo bi{};
    NTSTATUS s;
    attributes_from_path(c.arg(0), sb, s, &bi);
    if (ok(s)) {
        std::memset(gp<void>(c.arg(2)), 0, size);
        file_stat_info(c.arg(2), cls, sb, bi, 0);
    }
    put_iosb(c.arg(1), s, ok(s) ? size : 0);
    return s;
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
            written = std::min(len, need);
            if (len < 0x12) {
                r = st::INFO_LENGTH_MISMATCH;
                break;
            }
            if (len < need) r = st::BUFFER_OVERFLOW;
            std::memset(gp<void>(buf), 0, written);
            *gp<u64>(buf) = 134000000000000000ull;
            *gp<u32>(buf + 8) = 0xC1D00001;  // volume serial
            *gp<u32>(buf + 12) = label_bytes;
            *gp<u8>(buf + 16) = 0;  // SupportsObjects
            std::memcpy(gp<void>(buf + 18), label, written - 18);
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

}  // namespace nt
