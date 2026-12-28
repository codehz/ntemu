#pragma once
#include <memory>
#include "nt.hpp"

namespace nt {
struct Surface {
    u64 hwnd;
    int width, height;
    u32* pixels;
    u64 generation;
    ~Surface();
};
std::shared_ptr<Surface> surface(u64 hwnd);
void present(const Surface&, int x, int y, int width, int height);
}  // namespace nt
