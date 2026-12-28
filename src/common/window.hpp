#pragma once
#include <vector>
#include "nt.hpp"

namespace nt {

enum class WindowOp : u32 {
    Create, Lookup, Destroy, Children, Enumerate, Find, GetLong, SetLong,
    GetProp, SetProp, RemoveProp, SetText, SetParent, Position, Display, Input, Monitor, Ready
};

struct WindowInfo {
    u64 hwnd = 0, parent = 0, owner = 0, pid = 0, tid = 0, instance = 0, proc = 0, menu = 0, userdata = 0;
    u32 atom = 0, style = 0, exstyle = 0;
    i32 x = 0, y = 0, width = 0, height = 0;
    std::u16string class_name, title;
};

struct WindowRequest {
    WindowOp op;
    WindowInfo window{};
    u64 value = 0;
    i32 index = 0;
    u32 flags = 0;
    std::u16string name{};
};

struct WindowReply {
    u32 error = 0;
    WindowInfo window{};
    u64 value = 0;
    std::vector<u64> handles;
};

}  // namespace nt
