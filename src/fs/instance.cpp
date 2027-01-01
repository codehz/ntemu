#include "instance.hpp"
#include "key_security.hpp"
#include "file_security.hpp"

#include <fcntl.h>
#include <linux/fs.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <stdexcept>

namespace nt {
namespace {
namespace fs = std::filesystem;

std::string env(const char* name) {
    const char* value = std::getenv(name);
    return value ? value : "";
}

std::string path_id(const std::string& path) {
    unsigned long long h = 1469598103934665603ull;
    for (unsigned char c : path) {
        h ^= c;
        h *= 1099511628211ull;
    }
    char id[17];
    std::snprintf(id, sizeof(id), "%016llx", h);
    return id;
}

fs::path default_instance(const fs::path& source) {
    fs::path state = env("XDG_STATE_HOME");
    if (!state.is_absolute()) {
        fs::path home = env("HOME");
        if (!home.is_absolute()) throw std::runtime_error("set NTEMU_INSTANCE or an absolute HOME");
        state = home / ".local/state";
    }
    return state / "ntemu/instances" / path_id(source);
}

struct File {
    int fd;
    ~File() { if (fd >= 0) ::close(fd); }
};

void copy_security(const fs::path& from, const fs::path& to, const File& src, const File& dst) {
    // Neither a reflink nor copy_file carries our NT security descriptor.
    // Do not copy unrelated host attributes or synthesize absent ACLs.
    ssize_t n = ::fgetxattr(src.fd, disk::security_attr, nullptr, 0);
    if (n >= 0) {
        if (n < 20 || n > 65536) throw std::runtime_error("invalid security descriptor: " + from.string());
        std::vector<u8> sd(n);
        if (::fgetxattr(src.fd, disk::security_attr, sd.data(), sd.size()) != n || !cm::valid_security(sd))
            throw std::runtime_error("invalid security descriptor: " + from.string());
        if (!ok(disk::store(dst.fd, sd))) throw std::runtime_error("cannot copy NT security: " + to.string());
    } else if (errno != ENODATA && errno != ENOTSUP) {
        throw std::system_error(errno, std::generic_category(), from);
    }
}

// Never hard-link or retain a host symlink: metadata, shared mappings and
// open handles must have the same isolation as an ordinary WriteFile.
void copy_regular(const fs::path& from, const fs::path& to) {
    File src{::open(from.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK)};
    if (src.fd < 0) throw std::system_error(errno, std::generic_category(), from);
    File dst{::open(to.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600)};
    if (dst.fd < 0) throw std::system_error(errno, std::generic_category(), to);
    if (::ioctl(dst.fd, FICLONE, src.fd))
        fs::copy_file(from, to, fs::copy_options::overwrite_existing);
    copy_security(from, to, src, dst);
    fs::permissions(to, fs::perms::owner_read | fs::perms::owner_write);
    fs::last_write_time(to, fs::last_write_time(from));
}

void snapshot(const fs::path& source, const fs::path& target, bool top = true) {
    fs::create_directory(target);
    {
        File src{::open(source.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY)};
        if (src.fd < 0) throw std::system_error(errno, std::generic_category(), source);
        File dst{::open(target.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY)};
        if (dst.fd < 0) throw std::system_error(errno, std::generic_category(), target);
        copy_security(source, target, src, dst);
    }
    for (const auto& entry : fs::directory_iterator(source)) {
        auto name = entry.path().filename();
        if (top && (name == ".ntemu" || name == "registry.db" || name == "registry.db-wal" ||
                    name == "registry.db-shm" || name == "registry.db-journal")) continue;
        auto dest = target / name;
        if (entry.is_regular_file()) copy_regular(entry.path(), dest);
        else if (entry.is_directory() && !entry.is_symlink()) snapshot(entry.path(), dest, false);
        else throw std::runtime_error("unsupported installation entry: " + entry.path().string());
    }
    fs::last_write_time(target, fs::last_write_time(source));
}

void initialize(const fs::path& source, const fs::path& dir) {
    // Serialize first use, including launchers racing with different templates.
    // A competing launcher must see either no instance or a verified login.
    fs::create_directories(dir.parent_path());
    File lock{::open(dir.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
    if (lock.fd < 0 || ::flock(lock.fd, LOCK_EX))
        throw std::system_error(errno, std::generic_category(), dir.parent_path());
    if (fs::exists(dir) && !fs::is_empty(dir)) return;
    if (!fs::is_regular_file(source / "Windows/System32/ntdll.dll"))
        throw std::runtime_error("missing Windows/System32/ntdll.dll under " + source.string());
    std::string temp = dir.parent_path() / ".ntemu-init-XXXXXX";
    if (!::mkdtemp(temp.data())) throw std::system_error(errno, std::generic_category(), temp);
    fs::path stage = temp;
    try {
        snapshot(source, stage / "rootfs");
        fs::create_directory(stage / "registry");
        std::ofstream marker(stage / "installation");
        marker << source.native();
        marker.close();
        if (!marker) throw std::runtime_error("cannot record installation in " + temp);
        provision_administrator(source, stage);
        fs::rename(stage, dir);
    } catch (...) {
        std::error_code ignored;
        fs::remove_all(stage, ignored);
        throw;
    }
}

fs::path outside(const fs::path& source, const fs::path& path) {
    auto result = fs::weakly_canonical(fs::absolute(path));
    if (result.filename().empty() && result != "/") result = result.parent_path();
    if (under_path(result, source))
        throw std::runtime_error("runtime path inside NTEMU_ROOT: " + result.string());
    return result;
}
}  // namespace

// Bind and connect relative to the same directory, even when its absolute
// path exceeds sun_path. Neither the runtime directory nor trust selects it.
sockaddr_un instance_address(int directory_fd) {
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    // The guest's thread-group leader may have exited before a worker
    // connects, in which case /proc/self/fd is no longer available.
    std::snprintf(addr.sun_path, sizeof(addr.sun_path), "/proc/thread-self/fd/%d/%s", directory_fd, server_socket);
    return addr;
}

bool prepare_instance(InstancePaths& paths, const std::string& installation,
                      const std::string& instance) try {
    std::string template_path = installation;
    if (template_path.empty() && !instance.empty()) {
        auto marker = fs::path(instance) / "installation";
        if (fs::is_regular_file(fs::symlink_status(marker))) {
            std::ifstream input(marker);
            template_path.assign(std::istreambuf_iterator<char>{input}, {});
            if (template_path.empty()) throw std::runtime_error("cannot read instance installation");
        }
    }
    auto source = fs::canonical(template_path.empty() ? "rootfs" : template_path);
    if (source == "/") throw std::runtime_error("NTEMU_ROOT cannot be /");
    fs::path dir = instance.empty() ? env("NTEMU_INSTANCE") : instance;
    if (dir.empty()) dir = default_instance(source);
    dir = outside(source, dir);
    if (dir == "/" || under_path(source, dir)) throw std::runtime_error("NTEMU_ROOT inside instance: " + dir.string());
    if (auto bundle = env("SSL_CERT_FILE"); !bundle.empty()) {
        auto path = fs::canonical(bundle);
        if (!fs::is_regular_file(path) || ::access(path.c_str(), R_OK))
            throw std::runtime_error("SSL_CERT_FILE must be a readable file");
        if (::setenv("SSL_CERT_FILE", path.c_str(), 1))
            throw std::system_error(errno, std::generic_category(), "setting SSL_CERT_FILE");
    }
    if (auto stats = env("NTEMU_SERVER_STATS"); !stats.empty()) outside(source, stats);
    paths.directory = dir;
    paths.root = dir / "rootfs";
    paths.registry = dir / "registry";
    auto marker = dir / "installation";
    if (!fs::exists(marker)) initialize(source, dir);
    if (!fs::is_regular_file(fs::symlink_status(marker)) || !fs::is_directory(fs::symlink_status(paths.root)) ||
        !fs::is_directory(fs::symlink_status(paths.registry)))
        throw std::runtime_error("invalid or incomplete instance: " + dir.string());
    if (fs::file_size(marker) != source.native().size())
        throw std::runtime_error("NTEMU_ROOT does not match instance " + dir.string());
    std::ifstream input(marker);
    std::string bound(std::istreambuf_iterator<char>{input}, {});
    if (bound != source.native()) throw std::runtime_error("NTEMU_ROOT does not match instance " + dir.string());
    const auto sid = dir / "account.sid";
    const auto key = dir / "login.key";
    paths.provisioning = !fs::exists(fs::symlink_status(sid)) &&
                         dir.filename().native().starts_with(".ntemu-init-") &&
                         fs::is_regular_file(fs::symlink_status(dir / "login.pending"));
    if (!fs::is_regular_file(fs::symlink_status(key)) || fs::file_size(key) != 32 ||
        (!paths.provisioning && (!fs::is_regular_file(fs::symlink_status(sid)) || fs::file_size(sid) != 28)))
        throw std::runtime_error("missing Administrator login data; restore the instance or choose a new --instance directory: " + dir.string());
    if (::setenv("NTEMU_ROOT", source.c_str(), 1) || ::setenv("NTEMU_INSTANCE", dir.c_str(), 1))
        throw std::system_error(errno, std::generic_category(), "setting instance environment");
    // Pin the validated account mapping before connecting to a running
    // server. Only the first, System-only setup boot can lack an account.
    if (!paths.provisioning && cm::profile_sid().size() != 28)
        throw std::runtime_error("invalid Administrator account SID: " + dir.string());
    return true;
} catch (const std::exception& e) {
    std::fprintf(stderr, "fatal: %s\n", e.what());
    return false;
}

}  // namespace nt
