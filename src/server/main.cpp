#include <fcntl.h>
#include <sys/prctl.h>
#include <unistd.h>
#include "activation.hpp"
#include "instance.hpp"
#include "log.hpp"
#include "fs.hpp"
#include "profile.hpp"
#include "server.hpp"

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <stdexcept>
#include <string>

int main(int argc, char** argv) try {
    std::signal(SIGPIPE, SIG_IGN);
    bool setup = false;
    int private_fd = -1;
    bool create = false;
    std::string instance, root, profile, display, log;
    for (int i = 1; i < argc; ++i) {
        std::string option = argv[i];
        if (option == "--instance" && i + 1 < argc) instance = argv[++i];
        else if (option == "--verify-account") setup = true;
        else if (option == "--create-only") create = true;
        else if (option == "--private-fd" && i + 1 < argc && std::string(argv[++i]) == "3") {
            private_fd = 3;
            if (::fcntl(3, F_SETFD, FD_CLOEXEC) || ::prctl(PR_SET_PDEATHSIG, SIGTERM)) return 70;
        }
        else if (option == "--root" && i + 1 < argc) root = argv[++i];
        else if (option == "--profile" && i + 1 < argc) profile = argv[++i];
        else if (option == "--log" && i + 1 < argc) log = argv[++i];
        else if (option == "--display" && i + 1 < argc) display = argv[++i];
        else throw std::runtime_error("usage: ntemu-runtime (--profile NAME | --instance DIR) [--root DIR] [--display BACKEND] [--log N]");
    }
    if ((!profile.empty() && !instance.empty()) || (profile.empty() && instance.empty() && private_fd < 0))
        throw std::runtime_error("select exactly one profile or instance");
    if (!profile.empty()) {
        auto config = nt::Profile::load(profile);
        config.apply();
        instance = config.directory;
    }
    if (!display.empty()) {
        if (display != "auto" && display != "wayland" && display != "x11" && display != "headless")
            throw std::runtime_error("invalid display backend");
        ::setenv("NTEMU_DISPLAY", display.c_str(), 1);
    }
    if (!log.empty()) {
        if (log.size() != 1 || log[0] < '0' || log[0] > '3') throw std::runtime_error("invalid log level");
        ::setenv("NTEMU_LOG", log.c_str(), 1);
    }
    int listener = setup || private_fd >= 0 ? -1 : nt::activation::take_listener();
    nt::InstancePaths paths;
    if (!nt::prepare_instance(paths, root, instance)) return 70;
    if (create) return 0;
    g_verbose = std::getenv("NTEMU_LOG") ? std::atoi(std::getenv("NTEMU_LOG")) : 0;
    nt::fs_init(paths.root);
    return nt::run_server(paths, profile, setup, listener, private_fd);
} catch (const std::exception& error) {
    std::fprintf(stderr, "ntemu-runtime: %s\n", error.what());
    return 70;
}
