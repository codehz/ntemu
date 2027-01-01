#include "key_security.hpp"
#include "fs.hpp"
#include "instance.hpp"
#include <filesystem>

#include <dirent.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <vector>

#include "log.hpp"
#include "object.hpp"

namespace nt {

static std::string g_root;
static std::string g_installation, g_instance;
static constexpr const char16_t* kVolumePrefix = u"\\Device\\HarddiskVolume3";

NTSTATUS errno_status(int e) {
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

constexpr u32 FILE_ATTRIBUTE_READONLY = 0x1, FILE_ATTRIBUTE_DIRECTORY = 0x10, FILE_ATTRIBUTE_ARCHIVE = 0x20;

static u64 nt_time(const struct stat& sb) {
    return static_cast<u64>(sb.st_mtim.tv_sec) * 10000000ull + sb.st_mtim.tv_nsec / 100 +
           116444736000000000ull;
}

static u64 nt_time(const struct statx_timestamp& ts) {
    return static_cast<u64>(ts.tv_sec) * 10000000ull + static_cast<u64>(ts.tv_nsec) / 100 +
           116444736000000000ull;
}

u32 attributes_of(const struct stat& sb) {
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

void fs_init(const std::string& root) {
    char buf[4096];
    if (realpath(root.c_str(), buf)) g_root = buf;
    else g_root = root;
    while (!g_root.empty() && g_root.back() == '/') g_root.pop_back();
    if (auto* path = std::getenv("NTEMU_ROOT")) g_installation = path;
    if (auto* path = std::getenv("NTEMU_INSTANCE")) g_instance = path;
    LOG_INFO("[fs] root %s", g_root.c_str());
}

const std::string& fs_root() { return g_root; }

static char lower_ascii(char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }

static bool ieq_bytes(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (lower_ascii(a[i]) != lower_ascii(b[i])) return false;
    return true;
}

static int open_component_at(int dirfd, const std::string& name, bool confined) {
    open_how how{};
    how.flags = O_PATH | O_CLOEXEC;
    how.resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS;
    if (confined) how.resolve |= RESOLVE_NO_SYMLINKS;
    return static_cast<int>(::syscall(SYS_openat2, dirfd, name.c_str(), &how, sizeof(how)));
}

// A host path may name another instance, not just the one selected at boot.
// Check the layout at the directory itself, before exposing its children.
static bool instance_directory(int fd) {
    struct stat sb;
    return !::fstatat(fd, "installation", &sb, AT_SYMLINK_NOFOLLOW) && S_ISREG(sb.st_mode) &&
           !::fstatat(fd, "rootfs", &sb, AT_SYMLINK_NOFOLLOW) && S_ISDIR(sb.st_mode) &&
           !::fstatat(fd, "registry", &sb, AT_SYMLINK_NOFOLLOW) && S_ISDIR(sb.st_mode);
}

// Finds the entry of dirfd whose name matches comp case-insensitively and opens it.
static bool find_entry_at(int dirfd, const std::string& comp, std::string& real_name, int& out_fd, bool confined) {
    out_fd = open_component_at(dirfd, comp, confined);
    if (out_fd >= 0) {
        real_name = comp;
        return true;
    }
    int scanfd = ::openat(dirfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (scanfd < 0) return false;
    DIR* d = fdopendir(scanfd);
    if (!d) {
        ::close(scanfd);
        return false;
    }
    bool found = false;
    while (const dirent* e = readdir(d)) {
        if (std::strcmp(e->d_name, ".") == 0 || std::strcmp(e->d_name, "..") == 0) continue;
        if (ieq_bytes(e->d_name, comp)) {
            real_name = e->d_name;
            found = true;
            break;
        }
    }
    closedir(d);
    if (!found) return false;
    out_fd = open_component_at(dirfd, real_name, confined);
    return out_fd >= 0;
}

static bool starts_with_i(const std::u16string& s, const std::u16string& p) {
    return s.size() >= p.size() && upcase(s.substr(0, p.size())) == upcase(p);
}

static bool is_drive_path(const std::u16string& s) {
    return s.size() >= 2 && s[1] == u':' && ((s[0] >= u'A' && s[0] <= u'Z') || (s[0] >= u'a' && s[0] <= u'z'));
}

// Produces the DOS form (C:\...) plus a device name for paths outside the file namespace.
static bool normalize_to_dos(const std::u16string& in, std::u16string& dos, std::u16string& device) {
    std::u16string s = in;
    for (char16_t& c : s)
        if (c == u'/') c = u'\\';
    if (starts_with_i(s, u"\\??\\")) s = s.substr(4);
    else if (starts_with_i(s, u"\\\\?\\")) s = s.substr(4);
    else if (starts_with_i(s, u"\\\\.\\")) s = s.substr(4);
    if (s.size() == 3 && starts_with_i(s, u"NUL")) {
        device = u"NULL";
        return false;
    }
    if (s.size() == 17 && starts_with_i(s, u"MountPointManager")) {
        device = u"MOUNTPOINTMANAGER";
        return false;
    }
    // GLOBALROOT is a DOS object-manager link to the NT namespace root.
    if (starts_with_i(s, u"GLOBALROOT\\Device\\")) s.erase(0, 10);
    if (starts_with_i(s, u"\\SystemRoot")) {
        s = u"C:\\Windows" + s.substr(11);
    } else if (starts_with_i(s, u"\\Device\\HarddiskVolume")) {
        // Keep the host drive separate from the guest system volume.
        size_t p = 8;
        while (p < s.size() && s[p] != u'\\') ++p;
        bool host = upcase(s.substr(0, p)) == u"\\DEVICE\\HARDDISKVOLUME4";
        s = (host ? u"Z:" : u"C:") + s.substr(p);
    } else if (starts_with_i(s, u"\\Device\\")) {
        device = upcase(s.substr(8));
        return false;
    } else if (s.empty()) {
        return false;
    }
    if (is_drive_path(s)) {
        char16_t letter = static_cast<char16_t>(s[0] >= u'a' ? s[0] - u'a' + u'A' : s[0]);
        if (letter == u'C' || letter == u'Z') {
            dos = u"";
            dos += letter;
            dos += u':';
            dos += s.substr(2);
            return true;
        }
        return false;
    }
    if (!s.empty() && s[0] == u'\\') {
        // Windows object namespace directories are not file paths.
        static const char16_t* reserved[] = {u"\\KnownDlls", u"\\Registry", u"\\REGISTRY", u"\\BaseNamedObjects",
                                             u"\\KernelObjects", u"\\ObjectTypes", u"\\Sessions"};
        for (auto* r : reserved)
            if (starts_with_i(s, r)) return false;
        dos = u"C:" + s;
        return true;
    }
    // Relative DOS name: treat as relative to the Windows directory? Callers resolve via RootDirectory first.
    dos = u"C:\\" + s;
    return true;
}

static void split_components(const std::u16string& s, std::vector<std::u16string>& parts) {
    parts.clear();
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && s[i] == u'\\') ++i;
        size_t j = i;
        while (j < s.size() && s[j] != u'\\') ++j;
        if (j > i) parts.push_back(s.substr(i, j - i));
        i = j;
    }
}

static std::u16string join_dos(char16_t drive, const std::vector<std::u16string>& parts) {
    std::u16string out;
    out += drive;
    out += u":\\";
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i) out += u'\\';
        out += parts[i];
    }
    return out;
}

NTSTATUS resolve_nt_path(const std::u16string& nt_in, ResolvedPath& out) {
    out = {};
    std::u16string dos, device;
    if (!normalize_to_dos(nt_in, dos, device)) {
        if (!device.empty()) {
            out.device = device;
            return st::SUCCESS;
        }
        return st::OBJECT_PATH_NOT_FOUND;
    }
    char16_t drive = dos[0];
    std::u16string rest = dos.size() > 2 ? dos.substr(2) : u"\\";
    std::u16string stripped = rest;
    while (!stripped.empty() && stripped[0] == u'\\') stripped = stripped.substr(1);
    std::vector<std::u16string> raw_parts;
    split_components(stripped, raw_parts);
    // Normalise . and ..
    std::vector<std::u16string> parts;
    for (auto& p : raw_parts) {
        if (p == u".") continue;
        if (p == u"..") {
            if (!parts.empty()) parts.pop_back();
            continue;
        }
        parts.push_back(p);
    }

    if (drive == u'Z' && cm::package_process()) return st::ACCESS_DENIED;
    std::string base = drive == u'C' ? g_root : "/";
    if (base != "/" && base.empty()) return st::OBJECT_PATH_NOT_FOUND;
    std::string cur = base;
    bool ok = true;
    bool last_exists = false;
    bool last_is_dir = false;
    int cur_fd = ::open(base.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (cur_fd < 0) return st::OBJECT_PATH_NOT_FOUND;
    for (size_t i = 0; i < parts.size(); ++i) {
        std::string comp = narrow(parts[i]);
        std::string real;
        int child = -1;
        if (!find_entry_at(cur_fd, comp, real, child, drive == u'C')) {
            // A failed confined lookup must not turn a symlink into a new
            // file path that the host would subsequently follow unconfined.
            struct stat sb;
            const auto& name = real.empty() ? comp : real;
            if (!::fstatat(cur_fd, name.c_str(), &sb, AT_SYMLINK_NOFOLLOW) && S_ISLNK(sb.st_mode)) {
                ::close(cur_fd);
                return st::ACCESS_DENIED;
            }
            if (i + 1 == parts.size()) {
                // The final component may be a file being created.
                last_exists = false;
                if (i == 0) cur = (base == "/" ? "/" : base + "/") + comp;
                else cur = cur + "/" + comp;
                ok = true;  // parent exists
            } else {
                ok = false;
            }
            break;
        }
        if (drive == u'Z' && instance_directory(child)) {
            ::close(child);
            ::close(cur_fd);
            return st::ACCESS_DENIED;
        }
        cur += (cur == "/" ? "" : "/") + real;
        if (i + 1 == parts.size()) {
            last_exists = true;
            struct stat sb;
            if (::fstat(child, &sb) == 0) last_is_dir = S_ISDIR(sb.st_mode);
            ::close(child);
        } else {
            struct stat sb;
            bool isdir = ::fstat(child, &sb) == 0 && S_ISDIR(sb.st_mode);
            if (!isdir) {
                ::close(child);
                ok = false;
                break;
            }
            ::close(cur_fd);
            cur_fd = child;
        }
    }
    ::close(cur_fd);
    if (parts.empty()) {
        // The root directory itself.
        last_exists = true;
        last_is_dir = true;
        cur = base;
    }
    if (drive == u'Z' && ok) {
        // Z: is still a host drive, but not an alternate path to the
        // template or to the instance's registry and binding metadata.
        std::error_code ec;
        auto real = std::filesystem::weakly_canonical(cur, ec);
        if (ec || under_path(real, g_installation) || under_path(real, g_instance)) return st::ACCESS_DENIED;
    }
    out.host = cur;
    out.exists = last_exists;
    out.parent_exists = ok;
    out.is_dir = last_is_dir;
    out.dos = join_dos(drive, parts);
    return st::SUCCESS;
}

std::u16string dos_to_nt(const std::u16string& dos) {
    if (starts_with_i(dos, u"\\??\\") || starts_with_i(dos, u"\\\\?\\")) return dos;
    if (is_drive_path(dos)) return u"\\??\\" + dos;
    if (!dos.empty() && dos[0] == u'\\') return u"\\??\\C:" + dos;
    return u"\\??\\C:\\" + dos;
}

std::u16string host_filename(const std::string& name) {
    for (unsigned char c : name) {
        if (c < 128) continue;
        try {
            return std::filesystem::path(name).u16string();
        } catch (const std::filesystem::filesystem_error&) {
            break;
        }
    }
    return widen(name);
}

std::u16string host_to_dos(const std::string& host) {
    std::string trailing = host;
    while (trailing.size() > 1 && trailing.back() == '/') trailing.pop_back();
    std::u16string out;
    // Host launches from the template must execute the instance's copy.
    if (under_path(trailing, g_root) || under_path(trailing, g_installation)) {
        out = u"C:";
        auto& base = under_path(trailing, g_root) ? g_root : g_installation;
        out += host_filename(trailing.substr(base.size()));
    } else {
        out = u"Z:";
        out += host_filename(trailing);
    }
    for (char16_t& c : out)
        if (c == u'/') c = u'\\';
    return out;
}

std::u16string device_path(const std::u16string& nt) {
    std::u16string s = nt;
    if (starts_with_i(s, u"\\??\\")) s = s.substr(4);
    if (is_drive_path(s)) {
        char16_t letter = static_cast<char16_t>(s[0] >= u'a' ? s[0] - u'a' + u'A' : s[0]);
        if (letter == u'C') return kVolumePrefix + s.substr(2);
        if (letter == u'Z') return u"\\Device\\HarddiskVolume4" + s.substr(2);
    }
    return nt;
}

u32 handle_attributes(u64 attrs) { return attrs ? gp<ObjectAttributes>(attrs)->Attributes : 0; }

NTSTATUS namespace_path(u64 attrs, std::u16string& path) {
    path.clear();
    if (!attrs) return st::SUCCESS;
    const auto& oa = *gp<const ObjectAttributes>(attrs);
    if (oa.Length != sizeof(ObjectAttributes)) return st::INVALID_PARAMETER;
    std::u16string_view name;
    if (oa.ObjectName) {
        const auto us = *gp<const UnicodeString>(oa.ObjectName);
        if ((us.Length & 1) || us.Length > us.MaximumLength) return st::OBJECT_NAME_INVALID;
        if (us.Length && !us.Buffer) return st::ACCESS_VIOLATION;
        if (us.Length) name = {gp<const char16_t>(us.Buffer), us.Length / sizeof(char16_t)};
    }
    if (oa.RootDirectory) {
        auto root = handles().get(oa.RootDirectory);
        if (!root) return st::INVALID_HANDLE;
        if (root->type != ObjType::Directory) return st::OBJECT_TYPE_MISMATCH;
        if (name.starts_with(u'\\')) return st::OBJECT_PATH_SYNTAX_BAD;
        if (root->name.empty()) return st::OBJECT_PATH_NOT_FOUND;
        path = root->name;
        if (!name.empty() && path.back() != u'\\') path += u'\\';
    } else if (!name.empty() && !name.starts_with(u'\\')) {
        return st::OBJECT_PATH_SYNTAX_BAD;
    }
    if (path.size() + name.size() > 0x7fff) return st::NAME_TOO_LONG;
    path.append(name);
    return st::SUCCESS;
}

NTSTATUS object_path_with_root(u64 attrs, const std::u16string& root_prefix, std::u16string& out) {
    out.clear();
    if (!attrs) return st::SUCCESS;
    const auto* oa = gp<const ObjectAttributes>(attrs);
    std::u16string name = oa->ObjectName ? read_ustr(oa->ObjectName) : std::u16string();
    std::u16string prefix = root_prefix;
    if (!prefix.empty() && oa->RootDirectory) {
        // The caller resolved the root handle already; relative names join under it.
        if (!name.empty() && name[0] != u'\\' && !is_drive_path(name)) {
            if (prefix.back() != u'\\') prefix += u'\\';
            out = prefix + name;
            return st::SUCCESS;
        }
    }
    if (name.empty()) {
        if (!prefix.empty()) {
            out = prefix;
            return st::SUCCESS;
        }
        return st::OBJECT_NAME_INVALID;
    }
    out = name;
    return st::SUCCESS;
}

NTSTATUS object_path(u64 attrs, std::u16string& out) {
    out.clear();
    if (!attrs) return st::SUCCESS;  // NULL OBJECT_ATTRIBUTES: an unnamed object
    const auto* oa = gp<const ObjectAttributes>(attrs);
    std::u16string name = oa->ObjectName ? read_ustr(oa->ObjectName) : std::u16string();
    if (oa->RootDirectory) {
        auto o = handles().get(oa->RootDirectory);
        if (!o) return st::INVALID_HANDLE;
        std::u16string prefix;
        if (o->type == ObjType::File) {
            prefix = static_cast<const File*>(o.get())->nt_path;
        } else if (o->type == ObjType::Key) {
            // Only CM can resolve a relative name under a registry key.
            return st::OBJECT_TYPE_MISMATCH;
        } else if (!o->name.empty()) {
            prefix = o->name;
        }
        if (name.empty()) {
            out = prefix;
            return st::SUCCESS;
        }
        if (!is_drive_path(name) && !starts_with_i(name, u"\\??\\") && !starts_with_i(name, u"\\\\?\\")) {
            // Like the NT object manager: a relative name is appended to the root, even if it starts
            // with a backslash. This is how kernelbase opens \Connect under a ConDrv handle.
            if (!prefix.empty() && prefix.back() == u'\\') prefix.pop_back();
            if (!name.empty() && name[0] == u'\\') {
                out = prefix + name;
            } else {
                out = prefix + u"\\" + name;
            }
            return st::SUCCESS;
        }
    }
    if (name.empty()) return st::SUCCESS;  // empty name = unnamed object
    out = name;
    return st::SUCCESS;
}

}  // namespace nt
