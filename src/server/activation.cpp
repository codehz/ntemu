#include "activation.hpp"

#ifdef NTEMU_SYSTEMD
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <systemd/sd-daemon.h>
#include <unistd.h>
#endif

namespace nt::activation {

int take_listener() {
#ifdef NTEMU_SYSTEMD
    char **names = nullptr;
    int count = sd_listen_fds_with_names(1, &names);
    if (count < 0)
        throw std::runtime_error(std::string("cannot read activation descriptors: ") + std::strerror(-count));
    if (!count) return -1;

    constexpr int fd = SD_LISTEN_FDS_START;
    bool valid = count == 1 && !std::strcmp(names[0], "control") &&
                 sd_is_socket_unix(fd, SOCK_SEQPACKET, 1, nullptr, 0) > 0;
    for (int i = 0; i < count; ++i) std::free(names[i]);
    std::free(names);
    if (!valid) {
        for (int i = 0; i < count; ++i) ::close(fd + i);
        throw std::runtime_error("expected one listening Unix SOCK_SEQPACKET socket named control");
    }
    return fd;
#else
    return -1;
#endif
}

void ready() {
#ifdef NTEMU_SYSTEMD
    sd_notify(0, "READY=1");
#endif
}

void stopping() {
#ifdef NTEMU_SYSTEMD
    sd_notify(0, "STOPPING=1");
#endif
}

} // namespace nt::activation
