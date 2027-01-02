// Standalone, trusted native software drivers only. Not a sandbox.
#include "kernel.hpp"
#include "fs.hpp"
#include "log.hpp"
#include "wire/driver_io.hpp"
#include <cerrno>
#include <poll.h>
#include <sys/socket.h>
#include <asm/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <filesystem>

namespace nt::driver {
namespace {
struct Processor {
    u8 reserved[0x188];
    Kernel::Thread* current;
};
static_assert(offsetof(Processor, current) == 0x188);

int run(const char* path, bool probe, bool serve, bool demand) {
    // The manager services namespace calls even during DriverEntry.
    auto& k = kernel();
    auto& d = k.driver;
    std::u16string service;
    if (demand) {
        char16_t name[256];
        ssize_t n;
        do n = ::recv(k.manager, name, sizeof(name), MSG_TRUNC); while (n < 0 && errno == EINTR);
        require(n > 0 && n <= ssize_t(sizeof(name)) && !(n % 2), "invalid driver service name");
        service.assign(name, n / 2);
        const char* instance = std::getenv("NTEMU_INSTANCE");
        require(instance && *instance, "missing driver instance");
        auto log = std::getenv("NTEMU_LOG");
        g_verbose = log ? std::atoi(log) : 0;
        fs_init(std::string(instance) + "/rootfs");
        ResolvedPath file;
        auto status = resolve_nt_path(host_filename(path), file);
        if (ok(status) && !file.parent_exists) status = st::OBJECT_PATH_NOT_FOUND;
        if (ok(status) && !file.exists) status = st::OBJECT_NAME_NOT_FOUND;
        if (ok(status) && file.is_dir) status = st::FILE_IS_A_DIRECTORY;
        if (!ok(status)) {
            LOG_TRACE("[driver] cannot resolve %s: %08x", path, status);
            driver_io::send_result(3, {0, status, 0, 0});
            return 1;
        }
        k.image.load(file.host.c_str(), resolve);
    } else {
        service = std::filesystem::path(path).stem().u16string();
        k.image.load(path, resolve);
    }
    auto name = u"\\Driver\\" + service;
    auto key = std::u16string(driver_io::Services) + service;
    auto registry = unicode(key);
    d.name = unicode(name);
    d.type = 4;
    d.size = sizeof(d);
    d.start = k.image.base();
    d.image_size = k.image.size();
    d.init = reinterpret_cast<Initialize>(k.image.entry());
    Processor cpu{{}, &k.thread};
    unsigned long saved;
    require(!syscall(SYS_arch_prctl, ARCH_GET_GS, &saved) &&
            !syscall(SYS_arch_prctl, ARCH_SET_GS, &cpu), "cannot install kernel GS");
    auto status = d.init(&d, &registry);
    std::printf("DriverEntry %s status=%08x\n", narrow(name).c_str(), status);
    if (demand && (status != st::SUCCESS || !d.unload)) {
        driver_io::send_result(3, {0, ok(status) ? st::NOT_SUPPORTED : status, 0, 0});
        require(!syscall(SYS_arch_prctl, ARCH_SET_GS, saved), "cannot restore GS");
        return 1;
    }
    require(status == st::SUCCESS, "initialization failed");
    k.check_idle();
    for (auto* device = d.devices; device; device = device->next) device->flags &= ~0x80u;
    for (auto fn : d.major) if (fn) check_callback(reinterpret_cast<u64>(fn));
    if (probe || serve) {
        k.mode = 1;
        if (probe) probe_condrv();
        else if (k.publish_devices(3)) serve_files(3);
        k.mode = 0;
        // Explicit service unload still has a namespace manager. On Runtime
        // shutdown it has already retired all names and closed its endpoint.
        pollfd manager{k.manager, POLLRDHUP, 0};
        if (!demand || ::poll(&manager, 1, 0) != 0) k.manager = -1;
    }
    require(d.unload, "no driver unload routine");
    check_callback(reinterpret_cast<u64>(d.unload));
    d.unload(&d);
    k.check_unloaded();
    require(!syscall(SYS_arch_prctl, ARCH_SET_GS, saved), "cannot restore GS");
    // A clean unload is distinct from EOF or a failed consistency check.
    if (demand) driver_io::send_result(3, {});
    std::puts("DriverUnload: no outstanding devices, pool allocations or descriptors");
    return 0;
}
} // namespace
} // namespace nt::driver

int main(int argc, char** argv) try {
    bool probe = argc == 3 && std::string_view(argv[2]) == "--probe-condrv";
    bool demand = argc == 3 && std::string_view(argv[2]) == "--service";
    bool managed = demand || (argc == 3 && std::string_view(argv[2]) == "--managed");
    bool serve = managed || (argc == 3 && std::string_view(argv[2]) == "--serve");
    if (argc != 2 && !probe && !serve) {
        std::fprintf(stderr, "usage: ntemu-driver trusted-image.sys [--serve | --managed | --service | --probe-condrv]\n");
        return 2;
    }
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    if (managed) nt::driver::kernel().manager = 4;
    return nt::driver::run(argv[1], probe, serve, demand);
} catch (const std::exception& e) {
    std::fprintf(stderr, "%s\n", e.what());
    return 1;
}
