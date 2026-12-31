#include "csr.hpp"
#include "boot.hpp"
#include "log.hpp"
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <cstring>

namespace nt {
using namespace csr_layout;

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif
namespace {

struct CsrShared {
    u8* host = nullptr;  // our writable alias
    u64 guest = 0;       // the server's address of the section
    u64 used = 0;

    u64 alloc(u64 n, u64 align = 8) {
        used = align_up(used, align);
        u64 at = used;
        used += n;
        if (used > kSharedSize) {
            logf("fatal: CSR shared section is full");
            _exit(70);
        }
        return at;
    }
    // Writes a counted UTF-16 string into the section and a UNICODE_STRING describing it at off.
    void ustr(u64 off, const std::u16string& s) {
        u64 bytes = s.size() * 2;
        u64 at = alloc(bytes + 2, 2);
        std::memcpy(host + at, s.data(), bytes);
        *reinterpret_cast<u16*>(host + off) = static_cast<u16>(bytes);
        *reinterpret_cast<u16*>(host + off + 2) = static_cast<u16>(bytes + 2);
        *reinterpret_cast<u64*>(host + off + 8) = guest + at;
    }
};

}  // namespace

int csr_create_section(const std::u16string& base_dir) {
    CsrShared ss;
    int fd = syscall(SYS_memfd_create, "csr-shared", MFD_CLOEXEC | MFD_NOEXEC_SEAL | MFD_ALLOW_SEALING);
    if (fd < 0 || ftruncate(fd, kSharedSize) != 0) {
        logf("fatal: cannot create the CSR shared section");
        _exit(70);
    }
    void* host = mmap(nullptr, kSharedSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (host == MAP_FAILED) {
        logf("fatal: cannot map the CSR shared section");
        _exit(70);
    }
    ss.host = static_cast<u8*>(host);
    ss.guest = kServerBase;

    // PVOID ReadOnlyStaticServerData[16], one per server dll; 1 is basesrv.
    u64 table = ss.alloc(16 * 8);

    // BASE_STATIC_SERVER_DATA.
    u64 base = ss.alloc(base_data::Size, 16);
    u8* b = ss.host + base;
    ss.ustr(base + base_data::Root, u"C:\\Windows");
    ss.ustr(base + base_data::System, u"C:\\Windows\\system32");
    ss.ustr(base + base_data::Objects, base_dir);
    *reinterpret_cast<u16*>(b + base_data::Major) = 10;
    *reinterpret_cast<u16*>(b + base_data::Minor) = 0;
    *reinterpret_cast<u16*>(b + base_data::Build) = static_cast<u16>(g_config.build);
    // INIFILE_MAPPING {FileNames, DefaultFileNameMapping, WinIniFileMapping}
    *reinterpret_cast<u64*>(b + base_data::IniMapping) = ss.guest + ss.alloc(0x20, 16);
    *reinterpret_cast<u32*>(b + base_data::Unknown9c8) = ~0u;
    // kernelbase relocates the block's string pointers by Self minus where the block says it is.
    *reinterpret_cast<u64*>(b + base_data::Self) = ss.guest + base;
    reinterpret_cast<u64*>(ss.host + table)[1] = ss.guest + base;

    if (munmap(host, kSharedSize) || fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL)) {
        logf("fatal: cannot seal CSR shared section");
        _exit(70);
    }
    return fd;
}
}  // namespace nt
