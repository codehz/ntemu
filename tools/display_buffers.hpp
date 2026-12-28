#pragma once

#include <algorithm>
#include <climits>
#include <cstring>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <wayland-client.h>

namespace nt {

struct DisplayBuffers {
    struct Damage {
        int left{}, top{}, right{}, bottom{};

        void add(Damage d) {
            if (right == 0) *this = d;
            else {
                left = std::min(left, d.left);
                top = std::min(top, d.top);
                right = std::max(right, d.right);
                bottom = std::max(bottom, d.bottom);
            }
        }
    };

    struct Mapping {
        u32* pixels{};
        size_t size{};
        dev_t device{};
        ino_t inode{};

        bool map(int fd, size_t bytes, int prot) {
            auto p = mmap(nullptr, bytes, prot, MAP_SHARED, fd, 0);
            if (p == MAP_FAILED) return false;
            clear();
            pixels = static_cast<u32*>(p);
            size = bytes;
            return true;
        }
        void clear() {
            if (pixels) munmap(pixels, size);
            pixels = nullptr;
        }
        ~Mapping() { clear(); }
    } source;

    struct Slot {
        Mapping storage;
        wl_buffer* buffer{};
        bool busy{};
        int width{}, height{};
        Damage stale;

        bool allocate(wl_shm* shm, int w, int h) {
            if (buffer && width == w && height == h) return true;
            int bytes = w * h * 4;
            int fd = memfd_create("ntemu-present", MFD_CLOEXEC);
            if (fd < 0) return false;
            bool ok = !ftruncate(fd, bytes) && storage.map(fd, bytes, PROT_WRITE);
            auto pool = ok ? wl_shm_create_pool(shm, fd, bytes) : nullptr;
            close(fd);
            if (!pool) return false;
            if (buffer) wl_buffer_destroy(buffer);
            buffer = wl_shm_pool_create_buffer(pool, 0, w, h, w * 4, WL_SHM_FORMAT_XRGB8888);
            wl_shm_pool_destroy(pool);
            if (!buffer) return false;
            static const wl_buffer_listener listener = {
                [](void* data, wl_buffer*) { static_cast<Slot*>(data)->busy = false; }
            };
            wl_buffer_add_listener(buffer, &listener, this);
            width = w;
            height = h;
            return true;
        }
        ~Slot() { if (buffer) wl_buffer_destroy(buffer); }
    } slots[2];

    int width{}, height{};
    int logical_width{}, logical_height{}, factor{};
    u32 source_dpi{};
    Damage pending;
    WindowRect caret{};
    u32 caret_mask{};

    void invalidate(Damage d) {
        pending.add(d);
        // Each image may have missed a different sequence of commits.
        for (auto& slot : slots) slot.stale.add(d);
    }

    void resize(int w, int h) {
        if (width == w && height == h) return;
        width = w;
        height = h;
        source.clear();
        // Old damage may extend beyond the new backing store, even if one
        // of the reusable slots happens to have the requested dimensions.
        pending = {};
        for (auto& slot : slots) slot.stale = {};
        factor = 0;
    }

    void update(const DisplayPacket& p, int fd) {
        if (p.width != width || p.height != height || p.x < 0 || p.y < 0 ||
            p.x >= width || p.y >= height || !p.wp || !p.lp) return;
        size_t bytes = size_t(width) * height * 4;
        struct stat info{};
        if (fstat(fd, &info) || info.st_size < 0 || size_t(info.st_size) < bytes) return;
        bool first = !source.pixels || source.device != info.st_dev || source.inode != info.st_ino;
        if (first) {
            if (!source.map(fd, bytes, PROT_READ)) return;
            source.device = info.st_dev;
            source.inode = info.st_ino;
        }
        source_dpi = p.render_dpi;
        caret = p.caret;
        caret_mask = p.caret_mask;
        if (first) invalidate({0, 0, width, height});
        else invalidate({p.x, p.y, p.x + int(std::min<u64>(p.wp, width - p.x)),
                         p.y + int(std::min<u64>(p.lp, height - p.y))});
    }

    bool commit(wl_shm* shm, wl_surface* surface, xdg_surface* shell, const DisplayScale& scale,
                const DisplayPacket& state) {
        // A scale change publishes Show before WM_DPICHANGED has resized
        // and painted the guest. Committing the old pixels with the new
        // divisor would feed a spurious logical resize back through xdg.
        if (source_dpi && state.render_dpi != source_dpi) return true;
        // The backing store is already rendered at render_dpi. With viewporter
        // attach it unchanged; only legacy integer buffer scaling needs a copy
        // at a different resolution (exactly divisible by the buffer scale).
        SurfaceUnits units(state);
        int lw = units.size(width), lh = units.size(height);
        int f = scale.viewport ? 1 : std::max(1, int((scale.current + 119) / 120));
        bool geometry = factor != f || logical_width != lw || logical_height != lh;
        if (geometry) invalidate({0, 0, width, height});
        if (!pending.right) return true;
        if (!scale.viewport && (lw > INT_MAX / f || lh > INT_MAX / f)) return false;
        int w = scale.viewport ? width : lw * f;
        int h = scale.viewport ? height : lh * f;
        if (int64_t(w) * h > INT_MAX / 4) return false;
        for (auto& slot : slots) {
            if (slot.busy) continue;
            if (slot.width != w || slot.height != h) slot.stale = {0, 0, width, height};
            if (!slot.allocate(shm, w, h)) return false;
            auto d = slot.stale;
            auto x_pixel = [&](int x) { return (int64_t(x) * w + width - 1) / width; };
            auto y_pixel = [&](int y) { return (int64_t(y) * h + height - 1) / height; };
            int left = x_pixel(d.left), right = x_pixel(d.right);
            for (int y = y_pixel(d.top); y < y_pixel(d.bottom); ++y) {
                auto dst = slot.storage.pixels + y * w;
                if (!source.pixels) {
                    std::fill(dst + left, dst + right, 0xf0f0f0);
                    continue;
                }
                auto src = source.pixels + (int64_t(y) * height / h) * width;
                if (w == width) memcpy(dst + left, src + left, (right - left) * 4);
                else for (int x = left; x < right; ++x) dst[x] = src[int64_t(x) * width / w];
                if (caret_mask && y >= y_pixel(caret.top) && y < y_pixel(caret.bottom))
                    for (int x = std::max<int>(left, x_pixel(caret.left)); x < std::min<int>(right, x_pixel(caret.right)); ++x)
                        dst[x] ^= caret_mask;
            }
            wl_surface_attach(surface, slot.buffer, 0, 0);
            if (geometry) {
                logical_width = lw;
                logical_height = lh;
                factor = f;
                if (scale.viewport) wp_viewport_set_destination(scale.viewport, lw, lh);
                else wl_surface_set_buffer_scale(surface, f);
                xdg_surface_set_window_geometry(shell, 0, 0, lw, lh);
            }
            // wl_surface v3 damage is logical. Round both boundaries outwards.
            int x = int64_t(pending.left) * lw / width;
            int y = int64_t(pending.top) * lh / height;
            int end_x = (int64_t(pending.right) * lw + width - 1) / width;
            int end_y = (int64_t(pending.bottom) * lh + height - 1) / height;
            wl_surface_damage(surface, x, y, end_x - x, end_y - y);
            wl_surface_commit(surface);
            slot.busy = true;
            slot.stale = pending = {};
            break;
        }
        return true;
    }
};

} // namespace nt
