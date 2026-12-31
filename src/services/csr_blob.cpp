#include "csr.hpp"
#include "kernel_client.hpp"
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

namespace nt {
// CSR inputs and replies can exceed the broker inline packet limit.
u64 csr_blob(std::span<const u8> bytes) {
    int fd = ::memfd_create("csr-data", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) return 0;
    u64 size = align_up(bytes.size(), kPage);
    SectionInfo section;
    if (!::ftruncate(fd, size) && ::pwrite(fd, bytes.data(), bytes.size(), 0) == ssize_t(bytes.size()) &&
        !::fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL))
        section = client().create_section({}, false, 0, true, SEC_COMMIT, PAGE_READONLY, size, {}, {}, fd);
    ::close(fd);
    return ok(section.status) ? section.objid : 0;
}
} // namespace nt
