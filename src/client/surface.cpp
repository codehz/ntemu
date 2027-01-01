#include "surface.hpp"
#include "kernel_client.hpp"
#include <sys/mman.h>
#include <unistd.h>
#include <algorithm>

namespace nt {
int KernelClient::window_surface(u64 hwnd, u64& generation, i32& width, i32& height, i32 x, i32 y,
                                 SurfaceUpdate update, u64 cookie) {
    proto::BufOut out;
    out.w64(hwnd);
    out.w64(generation);
    out.wi32(x);
    out.wi32(y);
    out.wi32(width);
    out.wi32(height);
    if (update != SurfaceUpdate::Damage) {
        out.w32(static_cast<u32>(update));
        out.w64(cookie);
    }
    std::span<const u8> response;
    int fd = -1;
    call(proto::Op::Surface, out.b, response, -1, &fd);
    if (fd < 0) return -1;
    proto::BufIn in(response);
    generation = in.r64();
    width = in.ri32();
    height = in.ri32();
    if (!in.ok || !generation || width <= 0 || height <= 0) {
        close(fd);
        return -1;
    }
    return fd;
}

Surface::~Surface() { munmap(pixels, size_t(width) * height * 4); }

std::shared_ptr<Surface> surface(u64 hwnd) {
    u64 generation = 0;
    i32 width = 0, height = 0;
    int fd = client().window_surface(hwnd, generation, width, height);
    if (fd < 0) return {};
    auto pixels = mmap(nullptr, size_t(width) * height * 4, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (pixels == MAP_FAILED) return {};
    return std::shared_ptr<Surface>(new Surface{hwnd, width, height, static_cast<u32*>(pixels), generation});
}

void present(const Surface& s, int x, int y, int width, int height) {
    int right = std::min<i64>(s.width, i64(x) + width);
    int bottom = std::min<i64>(s.height, i64(y) + height);
    x = std::max(0, x);
    y = std::max(0, y);
    if (right <= x || bottom <= y) return;
    width = right - x;
    height = bottom - y;
    u64 generation = s.generation;
    client().window_surface(s.hwnd, generation, width, height, x, y);
}

void finish_surface(const Surface& s, SurfaceUpdate update, u64 cookie) {
    u64 generation = s.generation;
    int width = s.width, height = s.height;
    if (update == SurfaceUpdate::Frame) cookie = static_cast<u64>(s.frame_alpha);
    client().window_surface(s.hwnd, generation, width, height, 0, 0, update, cookie);
}
}  // namespace nt
