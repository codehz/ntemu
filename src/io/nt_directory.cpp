#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "dir_notify.hpp"
#include "file_completion.hpp"
#include "file_handle.hpp"
#include "file_pending.hpp"
#include "object.hpp"
#include "fs.hpp"
#include "log.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "user/shell_view.hpp"

namespace nt {
namespace {

struct LinuxDirent64 {
    u64 d_ino;
    i64 d_off;
    u16 d_reclen;
    u8 d_type;
    char d_name[];
};

char16_t lower_ascii(char16_t c) {
    return (c >= u'A' && c <= u'Z') ? static_cast<char16_t>(c - u'A' + u'a') : c;
}

bool wildcard_match(const std::u16string& s, const std::u16string& pat) {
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

u32 directory_name_offset(u32 cls) {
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

BasicInfo directory_entry_basic(int dirfd, const char* name, struct stat& sb) {
    if (fstatat(dirfd, name, &sb, AT_SYMLINK_NOFOLLOW) != 0) {
        sb = {};
        return BasicInfo{};
    }
    struct statx sx{};
    bool ok = ::statx(dirfd, name, AT_SYMLINK_NOFOLLOW | AT_STATX_SYNC_AS_STAT,
                      STATX_BTIME | STATX_ATIME | STATX_MTIME | STATX_CTIME, &sx) == 0;
    return basic_with_statx(sb, ok ? &sx : nullptr);
}

void fill_directory_entry(u32 cls, u64 p, u32 index, const std::u16string& name, const struct stat& sb,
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

NTSTATUS query_directory(Call& c, bool extended) {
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
    auto f = file_of(c.arg(0), s, nullptr, 1);
    if (!f) return s;
    if (!f->directory || f->fd < 0) return st::NOT_A_DIRECTORY;
    if (len && (!buf || !AddressSpace::get().writable(buf, len))) return st::ACCESS_VIOLATION;
    u32 name_off = directory_name_offset(cls);
    if (name_off == static_cast<u32>(-1)) return st::INVALID_INFO_CLASS;

    // Reuse the Shell's own FileIdBothDirectoryInformation enumeration.
    // Single-entry path probes do not describe the view's contents.
    bool capture = cls == 37 && !single && messages::collecting_files();
    std::vector<messages::IconFile> batch;
    std::lock_guard lk(f->mu);
    const bool first = !f->dir_pattern_set;
    if (first) {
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
            if (capture && sb.st_ino && batch.size() < 4096)
                batch.push_back({name, sb.st_dev, sb.st_ino, bi.CreationTime});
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
    if (capture && restart && !count) messages::collect_files(batch, true, f->fd);
    if (!count) {
        s = first ? st::NO_SUCH_FILE : st::NO_MORE_FILES;
        complete_plain(event, iosb, s, 0);
        return s;
    }
    if (capture) messages::collect_files(batch, restart, f->fd);
    complete_plain(event, iosb, st::SUCCESS, used);
    return st::SUCCESS;
}

}  // namespace

NTSYS(NtQueryDirectoryFile) { return query_directory(c, false); }
NTSYS(NtQueryDirectoryFileEx) { return query_directory(c, true); }

static NTSTATUS notify_directory(Call& c, u32 cls) {
    NTSTATUS s;
    auto f = file_of(c.arg(0), s, nullptr, 1);
    if (!f) return s;
    if (!f->directory) return st::NOT_A_DIRECTORY;
    if (cls != 1 && cls != 2) return st::INVALID_INFO_CLASS;
    u64 iosb = c.arg(4), buf = c.arg(5);
    u32 len = c.arg32(6), filter = c.arg32(7);
    bool tree = c.flag(8);
    if (!filter || (filter & ~0x17fu) || !len || (buf & 3)) return st::INVALID_PARAMETER;
    auto& as = AddressSpace::get();
    if (!as.writable(iosb, 16) || !as.writable(buf, len)) return st::ACCESS_VIOLATION;
    std::shared_ptr<DirectoryWatch> watch;
    {
        std::lock_guard lk(f->mu);
        watch = f->directory_watch;
        if (!watch || watch->filter != filter || watch->tree != tree) {
            watch = std::make_shared<DirectoryWatch>(f->fd, filter, tree);
            if (watch->fd < 0) return errno_status(errno);
            f->directory_watch = watch;
        }
    }
    if (!file_is_sync(*f))
        return submit_pending(f, c.arg(1), c.arg(2), c.arg(3), iosb, buf, len, false, 0, cls, -1, watch);
    u32 used = 0;
    pollfd ready{watch->fd, POLLIN, 0};
    do {
        if (::poll(&ready, 1, -1) < 0) {
            if (errno == EINTR && !thread_terminating()) { s = st::PENDING; continue; }
            return errno_status(errno);
        }
        s = watch->collect(buf, len, cls, used);
    } while (s == st::PENDING);
    complete_io(f, c.arg(1), c.arg(2), c.arg(3), iosb, s, used, false);
    return s;
}

NTSYS(NtNotifyChangeDirectoryFile) { return notify_directory(c, 1); }
NTSYS(NtNotifyChangeDirectoryFileEx) { return notify_directory(c, c.arg32(9)); }

}  // namespace nt
