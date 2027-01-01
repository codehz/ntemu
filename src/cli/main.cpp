#include "companion.hpp"

#include <cstdio>
#include <unistd.h>

int main(int argc, char** argv) {
    auto host = nt::companion("ntemu-host");
    execv(host.c_str(), argv);
    std::perror("ntemu-host");
    return 70;
}
