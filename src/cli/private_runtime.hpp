#pragma once

#include <sys/types.h>

#include <string>

namespace nt {

class PrivateRuntime {
public:
    PrivateRuntime() = default;
    PrivateRuntime(const PrivateRuntime&) = delete;
    PrivateRuntime& operator=(const PrivateRuntime&) = delete;
    ~PrivateRuntime();

    // Close the returned control socket before finish(). Create-only returns
    // zero instead of a descriptor. Both modes return -1 on failure.
    int start(const std::string& instance, const std::string& root, bool ephemeral, bool create_only);
    bool finish(bool cancel = false);

private:
    bool reap();
    pid_t child_ = -1;
    std::string temporary_;
};

}  // namespace nt
