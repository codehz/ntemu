// Standalone, trusted native software drivers only. Not a sandbox.
#include "kernel.hpp"
#include "wire/driver_io.hpp"
#include <cerrno>
#include <sys/socket.h>
#include <asm/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <cstdio>
#include <filesystem>
#include <charconv>

namespace nt::driver {
namespace {
struct Processor {
    u8 reserved[0x188];
    Kernel::Thread* current;
};
static_assert(offsetof(Processor, current) == 0x188);

int run(const char* path, bool probe, bool serve, u64 host_pid, bool demand) {
    // The manager services namespace calls even during DriverEntry.
    auto& k = kernel();
    auto& d = k.driver;
    k.image.load(path, resolve);
    std::u16string service;
    if (demand) {
        char16_t name[256];
        ssize_t n;
        do n = ::recv(k.manager, name, sizeof(name), MSG_TRUNC); while (n < 0 && errno == EINTR);
        require(n > 0 && n <= ssize_t(sizeof(name)) && !(n % 2), "invalid driver service name");
        service.assign(name, n / 2);
    } else service = std::filesystem::path(path).stem().u16string();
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
        else if (k.publish_devices(3)) {
            if (host_pid) serve_condrv(host_pid);
            else serve_files(3);
        }
        k.mode = 0;
        k.manager = -1; // Runtime retires all names atomically at detach.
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
    nt::u64 pid = 0;
    if (argc == 4 && std::string_view(argv[2]) == "--serve-condrv") {
        auto end = argv[3] + std::strlen(argv[3]);
        auto [p, ec] = std::from_chars(argv[3], end, pid);
        if (p != end || ec != std::errc{}) pid = 0;
    }
    bool demand = argc == 3 && std::string_view(argv[2]) == "--service";
    bool managed = demand || (argc == 3 && std::string_view(argv[2]) == "--managed");
    bool serve = pid || managed || (argc == 3 && std::string_view(argv[2]) == "--serve");
    if (argc != 2 && !probe && !serve) {
        std::fprintf(stderr, "usage: ntemu-driver trusted-image.sys [--serve | --managed | --service | --probe-condrv | --serve-condrv PID]\n");
        return 2;
    }
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    if (managed) nt::driver::kernel().manager = 4;
    return nt::driver::run(argv[1], probe, serve, pid, demand);
} catch (const std::exception& e) {
    std::fprintf(stderr, "%s\n", e.what());
    return 1;
}
