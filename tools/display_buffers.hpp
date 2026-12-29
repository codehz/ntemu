#pragma once

#include "display_preview.hpp"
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
            if (!right) *this = d;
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
            if (pixels) munmap(pixels, size);
            pixels = static_cast<u32*>(p);
            size = bytes;
            return true;
        }
        ~Mapping() { if (pixels) munmap(pixels, size); }
    } source;

    struct Slot {
        Mapping storage;
        wl_shm_pool* pool{};
        wl_buffer* buffer{};
        bool busy{}, painted{}, argb{};
        int width{}, height{};
        Damage stale;

        // Only released slots reach here. Keep the pool across stride changes;
        // grow geometrically without truncating any compositor-owned mapping.
        bool allocate(wl_shm* shm, int w, int h, bool alpha) {
            size_t bytes = size_t(w) * h * 4;
            bool trim = storage.size > (16u << 20) && storage.size / 4 > bytes;
            if (!trim && buffer && width == w && height == h && argb == alpha) return true;
            if (trim || bytes > storage.size) {
                size_t capacity = std::min<size_t>(INT_MAX, bytes + bytes / 4);
                int fd = memfd_create("ntemu-present", MFD_CLOEXEC);
                if (fd < 0) return false;
                bool ok = !ftruncate(fd, capacity) && storage.map(fd, capacity, PROT_READ | PROT_WRITE);
                auto next = ok ? wl_shm_create_pool(shm, fd, capacity) : nullptr;
                close(fd);
                if (!next) return false;
                if (pool) wl_shm_pool_destroy(pool);
                pool = next;
            }
            if (buffer) wl_buffer_destroy(buffer);
            buffer = wl_shm_pool_create_buffer(pool, 0, w, h, w * 4,
                                               alpha ? WL_SHM_FORMAT_ARGB8888 : WL_SHM_FORMAT_XRGB8888);
            if (!buffer) return false;
            static const wl_buffer_listener listener = {
                [](void* data, wl_buffer*) { static_cast<Slot*>(data)->busy = false; }
            };
            wl_buffer_add_listener(buffer, &listener, this);
            width = w;
            height = h;
            argb = alpha;
            painted = false;
            return true;
        }
        ~Slot() {
            if (buffer) wl_buffer_destroy(buffer);
            if (pool) wl_shm_pool_destroy(pool);
        }
    } slots[3];

    // Pin the last guest image independently of wl_buffer.release. Two other
    // slots can alternate previews without sampling a previous stretch.
    Slot* front{};
    int front_dpi{};
    bool cpu_preview{};
    wl_callback* frame{};
    int width{}, height{};
    int logical_width{}, logical_height{}, factor{};
    u32 source_dpi{};
    u64 generation{};
    Damage pending;
    WindowRect caret{};
    u32 caret_mask{};
    int alpha_side{};

    ~DisplayBuffers() { if (frame) wl_callback_destroy(frame); }

    void update(const DisplayPacket& state, const DisplayPacket& p, int fd) {
        if (p.generation < generation) return;
        if (p.x < 0 || p.y < 0 || p.x >= p.width || p.y >= p.height || !p.wp || !p.lp) return;
        size_t bytes = size_t(p.width) * p.height * 4;
        struct stat info{};
        if (fstat(fd, &info) || info.st_size < 0 || size_t(info.st_size) < bytes) return;
        bool first = !source.pixels || p.generation != generation ||
                     source.device != info.st_dev || source.inode != info.st_ino ||
                     width != p.width || height != p.height || source_dpi != p.render_dpi;
        if (first) {
            if (!source.map(fd, bytes, PROT_READ)) return;
            source.device = info.st_dev;
            source.inode = info.st_ino;
            width = p.width;
            height = p.height;
            source_dpi = p.render_dpi;
            generation = p.generation;
            pending = {};
            for (auto& slot : slots) slot.stale = {};
        }
        alpha_side = caption_alpha_side(state, p);
        caret = p.caret;
        caret_mask = p.caret_mask;
        Damage d = first ? Damage{0, 0, width, height} :
            Damage{p.x, p.y, p.x + int(std::min<u64>(p.wp, width - p.x)),
                   p.y + int(std::min<u64>(p.lp, height - p.y))};
        pending.add(d);
        for (auto& slot : slots) slot.stale.add(d);
    }

    void paint(Slot& slot) {
        int w = slot.width, h = slot.height;
        auto d = slot.painted ? slot.stale : Damage{0, 0, width, height};
        auto x_pixel = [&](int x) { return (int64_t(x) * w + width - 1) / width; };
        auto y_pixel = [&](int y) { return (int64_t(y) * h + height - 1) / height; };
        int left = x_pixel(d.left), right = x_pixel(d.right);
        for (int y = y_pixel(d.top); y < y_pixel(d.bottom); ++y) {
            auto dst = slot.storage.pixels + y * w;
            int sy = int64_t(y) * height / h;
            auto src = source.pixels + sy * width;
            if (slot.argb && w == width && sy >= alpha_side) {
                for (int x = left; x < right; ++x) dst[x] = src[x] | 0xff000000u;
            } else if (slot.argb) {
                int side = sy < alpha_side ? alpha_side : 0;
                for (int x = left; x < right; ++x) {
                    int sx = w == width ? x : int64_t(x) * width / w;
                    dst[x] = sx < side || sx >= width-side ? src[sx] : src[sx] | 0xff000000u;
                }
            } else if (w == width) memcpy(dst + left, src + left, (right - left) * 4);
            else for (int x = left; x < right; ++x) dst[x] = src[int64_t(x) * width / w];
            if (caret_mask && y >= y_pixel(caret.top) && y < y_pixel(caret.bottom))
                for (int x = std::max<int>(left, x_pixel(caret.left)); x < std::min<int>(right, x_pixel(caret.right)); ++x)
                    dst[x] ^= caret_mask;
        }
        slot.painted = true;
        slot.stale = pending = {};
        front = &slot;
    }

    void pace(wl_surface* surface) {
        if (frame) return;
        frame = wl_surface_frame(surface);
        static const wl_callback_listener listener = {
            [](void* data, wl_callback* callback, u32) {
                static_cast<DisplayBuffers*>(data)->frame = nullptr;
                wl_callback_destroy(callback);
            }
        };
        wl_callback_add_listener(frame, &listener, this);
    }

    bool commit(wl_shm* shm, DisplayRole& role, const DisplayScale& scale) {
        auto& state = role.state;
        int lw = role.target_width, lh = role.target_height;
        int f = scale.viewport ? 1 : std::max(1, int((scale.current + 119) / 120));
        bool geometry = factor != f || logical_width != lw || logical_height != lh;
        SurfaceUnits units(state);
        // A Show is not a frame. A completed intermediate generation can
        // refresh the preview but must never move the destination backwards.
        bool ready = pending.right && source_dpi == state.render_dpi &&
                     width == state.width && height == state.height;
        bool exact = ready && units.size(width) == lw && units.size(height) == lh;
        if (!geometry && !ready) {
            if (role.awaiting_ack || role.properties) role.commit();
            return true;
        }
        // Never wait for an occluded surface to deliver a callback for a
        // completed paint, first map, or end-of-resize configure.
        if (!exact && front && frame && role.resizing) return true;

        int dpi = scale.viewport ? front_dpi : f * 96;
        // Store an intermediate paint at its native resolution. It need not
        // be attached: use it as the unscaled source of the next preview.
        bool refreshed = false;
        if (ready && !exact) {
            for (auto& slot : slots) {
                if (slot.busy || &slot == front) continue;
                if (!slot.allocate(shm, width, height, alpha_side != 0)) return false;
                paint(slot);
                front_dpi = int(source_dpi);
                if (scale.viewport) dpi = front_dpi;
                refreshed = true;
                break;
            }
            if (!refreshed) return true;
            ready = false;
        }
        int w = 1, h = 1;
        if (!scale.viewport) {
            if (lw > INT_MAX / f || lh > INT_MAX / f) return false;
            w = lw * f;
            h = lh * f;
        } else if (ready) {
            w = width;
            h = height;
        } else if (front) {
            w = std::max(1, density_edge(lw, 96, dpi));
            h = std::max(1, density_edge(lh, 96, dpi));
        }
        PreviewGrid grid{};
        bool attach = ready || !scale.viewport || !role.mapped;
        if (!ready && front) {
            grid = preview_grid(state, front->width, front->height, w, h, front_dpi);
            // A small target can cease to admit a partition. Don't stretch
            // an earlier CPU preview in place of the original guest frame.
            attach = !scale.viewport || grid.partitioned || cpu_preview || refreshed;
        }
        auto surface = role.surface;
        Damage damage{0, 0, lw, lh};
        if (attach) {
            if (w <= 0 || h <= 0 || int64_t(w) * h > INT_MAX / 4) return false;
            Slot* slot = nullptr;
            for (auto& candidate : slots) {
                if (candidate.busy || &candidate == front) continue;
                slot = &candidate;
                break;
            }
            if (!slot) {
                // Re-enter even when this was a content-only preview update.
                if (refreshed) factor = 0;
                return true;
            }
            if (!slot->allocate(shm, w, h, ready ? alpha_side != 0 : front && front->argb)) return false;
            if (ready) {
                if (!geometry && front && !cpu_preview) {
                    damage = {int(int64_t(pending.left) * lw / width), int(int64_t(pending.top) * lh / height),
                              int((int64_t(pending.right) * lw + width - 1) / width),
                              int((int64_t(pending.bottom) * lh + height - 1) / height)};
                }
                paint(*slot);
                front_dpi = scale.viewport ? int(source_dpi ? source_dpi : 96) : dpi;
            } else {
                slot->painted = false;
                if (front) preview_copy(grid, front->storage.pixels, slot->storage.pixels);
                else std::fill_n(slot->storage.pixels, w * h, 0xf0f0f0);
            }
            wl_surface_attach(surface, slot->buffer, 0, 0);
            slot->busy = true;
            cpu_preview = !ready && front;
        }
        if (geometry) {
            logical_width = lw;
            logical_height = lh;
            factor = f;
            if (scale.viewport) wp_viewport_set_destination(scale.viewport, lw, lh);
            else wl_surface_set_buffer_scale(surface, f);
            xdg_surface_set_window_geometry(role.shell, 0, 0, lw, lh);
        }
        wl_surface_damage(surface, damage.left, damage.top, damage.right - damage.left, damage.bottom - damage.top);
        if (!ready && front && role.resizing) pace(surface);
        role.commit();
        role.mapped = true;
        return true;
    }
};

} // namespace nt
