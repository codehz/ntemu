#pragma once

#include <string>

#include "control.hpp"

namespace nt::server {

struct LaunchSpec {
    std::u16string image, cmdline, cwd;
    int log = 0;
    std::string overrides;  // NUL-terminated UTF-8 KEY=VALUE records, or empty.
};

bool parse_launch(const control::Packet& packet, LaunchSpec& out);

}  // namespace nt::server
