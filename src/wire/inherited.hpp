#pragma once
#include <string>
#include "nt.hpp"

namespace nt {
struct InheritedHandle {
    u64 handle = 0, objid = 0;
    u32 access = 0, attributes = 0;
    u8 kind = 0;  // 0: server object, 1: console, 2: NUL
    u8 con_kind = 0;
    std::string console_sock;
};
}  // namespace nt
