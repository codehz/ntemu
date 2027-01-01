#include "instance.hpp"
#include "fs.hpp"
#include "server.hpp"

#include <csignal>
#include <cstdio>
#include <string>

int main(int argc, char** argv) {
    std::signal(SIGPIPE, SIG_IGN);
    bool setup = false;
    std::string instance, root;
    for (int i = 1; i < argc; ++i) {
        std::string option = argv[i];
        if (option == "--instance" && i + 1 < argc) instance = argv[++i];
        else if (option == "--verify-account") setup = true;
        else if (option == "--root" && i + 1 < argc) root = argv[++i];
        else {
            std::fprintf(stderr, "usage: ntemu-runtime --instance DIR [--root DIR]\n");
            return 2;
        }
    }
    using nt::fs_init;
    nt::InstancePaths paths;
    if (instance.empty() || !nt::prepare_instance(paths, root, instance)) return 70;
    fs_init(paths.root);
    return nt::run_server(paths, setup);
}
