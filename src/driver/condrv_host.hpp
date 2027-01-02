#pragma once
#include "wire/driver_io.hpp"
#include <list>
#include <poll.h>

namespace nt::driver {
class ConsoleChannels {
public:
    ConsoleChannels();
    ~ConsoleChannels();
    void attach(const driver_io::Work& work, driver_io::Fd runtime);
    void append(std::vector<pollfd>& fds) const;
    void dispatch(std::span<const pollfd> events);
private:
    struct Channel;
    std::list<Channel> channels_;
};
} // namespace nt::driver
