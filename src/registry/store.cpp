#include "store.hpp"

#include <cerrno>
#include <filesystem>
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

namespace nt::cm {

Store::~Store() {
    if (fd_ >= 0) flush();
    release();
}

void Store::release() {
    if (fd_ >= 0) close(fd_);
    if (dir_ >= 0) close(dir_);
    dir_ = fd_ = -1;
}

NTSTATUS Store::open(const std::string& path, Bytes identity, const Restore& restore, const Match& match) {
    if (dir_ >= 0 || !restore) return st::INVALID_PARAMETER;
    std::error_code ec;
    std::filesystem::create_directories(path, ec);
    if (ec) return st::REGISTRY_IO_FAILED;
    dir_ = ::open(path.c_str(), O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    if (dir_ < 0) return st::REGISTRY_IO_FAILED;

    // Lock the stable directory inode, not the file replaced by checkpoint.
    if (flock(dir_, LOCK_EX | LOCK_NB)) {
        auto status = errno == EWOULDBLOCK ? st::SHARING_VIOLATION : st::REGISTRY_IO_FAILED;
        release();
        return status;
    }
    identity_.assign(identity.begin(), identity.end());
    failed_ = false;
    fd_ = openat(dir_, file, O_RDWR | O_APPEND | O_CLOEXEC | O_NOFOLLOW);
    NTSTATUS status = st::REGISTRY_IO_FAILED;
    if (fd_ >= 0) status = recover(restore, match);
    else if (errno == ENOENT) status = publish(0, {});
    if (status != st::SUCCESS) release();
    return status;
}

NTSTATUS Store::flush() {
    if (fd_ < 0 || failed_) return st::REGISTRY_IO_FAILED;
    if (!fsync(fd_)) return st::SUCCESS;
    failed_ = true;
    return st::REGISTRY_IO_FAILED;
}

}  // namespace nt::cm
