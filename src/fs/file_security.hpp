#pragma once
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <span>
#include <string_view>
#include <sys/file.h>
#include <sys/xattr.h>
#include <unistd.h>
#include "key_security.hpp"
namespace nt::disk {
inline constexpr char security_attr[] = "user.ntemu.security";

inline NTSTATUS load(int fd, std::vector<u8>& sd, const cm::Subject& subject = {}) {
    sd.resize(512);
    ssize_t n = ::fgetxattr(fd, security_attr, sd.data(), sd.size());
    if (n < 0 && errno == ERANGE) {
        sd.resize(65536);
        n = ::fgetxattr(fd, security_attr, sd.data(), sd.size());
    }
    if (n < 0 && errno != ENODATA && errno != ENOTSUP) return st::ACCESS_DENIED;
    if (n <= 0) sd = cm::default_file_security(subject.service_account);
    else {
        sd.resize(n);
        if (!cm::valid_security(sd)) return cm::invalid_sd;
    }
    return st::SUCCESS;
}

inline NTSTATUS store(int fd, const std::vector<u8>& sd) {
    const auto& data = sd.empty() ? cm::default_file_security() : sd;
    if (!::fsetxattr(fd, security_attr, data.data(), data.size(), 0)) return st::SUCCESS;
    return errno == ENOTSUP ? st::NOT_SUPPORTED : st::ACCESS_DENIED;
}

inline NTSTATUS update(int fd, u32 info, const std::vector<u8>& supplied) {
    // Independent open description: duplicated handles otherwise share a flock owner.
    int lock = ::open(("/proc/self/fd/" + std::to_string(fd)).c_str(), O_RDONLY | O_CLOEXEC);
    if (lock < 0) return st::ACCESS_DENIED;
    std::vector<u8> sd;
    NTSTATUS s = ::flock(lock, LOCK_EX) ? st::ACCESS_DENIED : load(lock, sd);
    if (ok(s)) s = cm::set_security(sd, info, supplied);
    if (ok(s)) s = store(lock, sd);
    ::close(lock);
    return s;
}

inline NTSTATUS load_path(const std::string& path, std::vector<u8>& sd, bool directory = false,
                          const cm::Subject& subject = {}) {
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | (directory ? O_DIRECTORY : 0));
    if (fd < 0) return errno == ENOENT ? st::OBJECT_NAME_NOT_FOUND : st::ACCESS_DENIED;
    auto s = load(fd, sd, subject);
    ::close(fd);
    return s;
}

inline NTSTATUS parent_security(const std::string& path, std::vector<u8>& sd, const cm::Subject& subject = {}) {
    auto slash = path.rfind('/');
    return load_path(slash == std::string::npos ? "." : path.substr(0, slash ? slash : 1), sd, true, subject);
}

inline NTSTATUS check_path(const std::string& path, u32 desired, cm::Subject subject) {
    std::vector<u8> sd;
    auto s = load_path(path, sd, false, subject);
    u32 granted;
    return ok(s) ? cm::access_check(sd, desired, granted, subject, cm::file_mapping, cm::subject_sid(subject)) : s;
}

// The primary package, not an impersonated client, must be entitled to
// execute the image. Use the already-open fd to avoid a second path lookup.
inline NTSTATUS check_package_image(int fd, const std::u16string& nt_path, const cm::Subject& subject) {
    auto path = upcase(nt_path);
    if (!path.starts_with(u"\\??\\C:\\") && !path.starts_with(u"C:\\") &&
        !path.starts_with(u"\\DEVICE\\HARDDISKVOLUME3\\")) return st::ACCESS_DENIED;
    std::vector<u8> sd;
    auto s = load(fd, sd);
    if (!ok(s)) return s;
    u32 granted;
    return cm::access_check(sd, 0x1200a9, granted, subject, cm::file_mapping, cm::subject_sid(subject));
}

inline NTSTATUS check_image(int fd, const std::u16string& nt_path) {
    if (!cm::package_process()) return st::SUCCESS;
    return check_package_image(fd, nt_path, cm::primary_subject());
}
}  // namespace nt::disk
