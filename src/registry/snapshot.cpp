#include "store.hpp"

#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <unistd.h>

namespace nt::cm {

NTSTATUS Store::checkpoint(Bytes snapshot) {
    if (flush() != st::SUCCESS) return st::REGISTRY_IO_FAILED;
    return publish(generation_ + 1, snapshot);
}

// Snapshot and its journal share an inode. One rename commits both, so a
// crash cannot pair a new snapshot with an old journal or vice versa.
NTSTATUS Store::publish(u64 generation, Bytes snapshot) {
    constexpr auto tmp = "registry.log.new";
    if (unlinkat(dir_, tmp, 0) && errno != ENOENT) return st::REGISTRY_IO_FAILED;
    int next = openat(dir_, tmp, O_CREAT | O_EXCL | O_RDWR | O_APPEND | O_CLOEXEC, 0600);
    if (next < 0) return st::REGISTRY_IO_FAILED;
    if (!record(next, generation, 0, identity_) ||
        (generation && !record(next, generation, 1, snapshot)) ||
        fsync(next) || renameat(dir_, tmp, dir_, file)) {
        close(next);
        unlinkat(dir_, tmp, 0);
        return st::REGISTRY_IO_FAILED;
    }
    if (fd_ >= 0) close(fd_);
    fd_ = next;
    generation_ = generation;
    journal_bytes_ = 0;
    if (fsync(dir_)) {
        failed_ = true;
        return st::REGISTRY_IO_FAILED;
    }
    return st::SUCCESS;
}

}  // namespace nt::cm
