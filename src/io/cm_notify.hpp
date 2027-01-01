#pragma once

#include "object.hpp"

namespace nt {

// One device interface subscription per open. The guest device tree is
// static; the wait stays unsignalled until a device interface changes.
struct CmNotify : File {
    struct Filter {
        u32 size, flags, type, reserved;
        u8 data[400];
    } filter{};
    std::shared_ptr<Event> changed;
};

}  // namespace nt
