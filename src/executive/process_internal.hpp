#pragma once

#include "object.hpp"
#include "syscall.hpp"

namespace nt {

inline bool is_self_process(u64 h) {
    if (h == kCurrentProcess) return true;
    auto o = handles().get(h);
    return o && o.get() == &process();
}

}  // namespace nt
