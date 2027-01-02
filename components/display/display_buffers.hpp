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

    struct Visual {
        FrameMode mode{};
        u32 style{}, exstyle{}, color{};
        int alpha_side{};
        WindowRole role{};
        bool square{};
        u32 opacity = 255, key = UINT32_MAX;
        bool operator==(const Visual&) const = default;
        bool composed() const { return mode == FrameMode::Composited; }
        bool needs_output() const { return composed() || opacity != 255 || key != UINT32_MAX; }
        void setup(FrameMask& mask, int w, int h, int dpi) const {
            DisplayPacket p{};
            p.frame_mode = mode;
            p.role = role;
            p.render_dpi = dpi;
            p.style = style;
            p.exstyle = exstyle;
            p.frame_color = color;
            mask.reset(p, w, h, dpi, square);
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
        Visual visual{};
        bool masked{};
        int mask_dpi{};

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
    Visual source_visual{}, presented{};
    int inset{};
    FrameMask mask;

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
        source_visual = {p.frame_mode, p.style, p.exstyle, p.frame_color,
                         p.frame_mode == FrameMode::Composited ? 0 : alpha_extent(state, p), p.role};
        caret = p.caret;
        caret_mask = p.caret_mask;
        Damage d = first ? Damage{0, 0, width, height} :
            Damage{p.x, p.y, p.x + int(std::min<u64>(p.wp, width - p.x)),
                   p.y + int(std::min<u64>(p.lp, height - p.y))};
        pending.add(d);
        for (auto& slot : slots) slot.stale.add(d);
    }

    int buffer_border() const {
        if (source_visual.role != WindowRole::Menu)
            return frame_metrics(source_visual.style, source_visual.exstyle, source_dpi).border;
        // Classic menus have a single device-pixel outline. UxTheme scales it.
        return source_visual.color ? frame_px(1, source_dpi) : 1;
    }

    Damage aligned(Damage d, int w, int h) const {
        int border = buffer_border();
        BufferAxis x{width, w, true, border}, y{height, h, true, border};
        return {x.edge(d.left), y.edge(d.top), x.edge(d.right), y.edge(d.bottom)};
    }

    void paint(Slot& slot, bool native) {
        int w = slot.width, h = slot.height;
        // The pinned snapshot is always unmasked, including caret inversion.
        int alpha_side = source_visual.alpha_side;
        auto d = slot.painted && !slot.masked && slot.visual == source_visual ?
                 slot.stale : Damage{0, 0, width, height};
        slot.visual = source_visual;
        slot.masked = false;
        int border = buffer_border();
        BufferAxis horizontal{width, w, native, border}, vertical{height, h, native, border};
        int left = horizontal.edge(d.left), right = horizontal.edge(d.right);
        int bottom = vertical.edge(d.bottom);
        int end = std::min(right, horizontal.direct());
        for (int y = vertical.edge(d.top); y < bottom; ++y) {
            auto dst = slot.storage.pixels + y * w;
            int sy = vertical.sample(y);
            auto src = source.pixels + sy * width;
            int side = sy < alpha_side ? alpha_side : 0;
            auto pixel = [&](int x) {
                return !slot.argb || x < side || x >= width-side ? src[x] : src[x] | 0xff000000u;
            };
            if (native || w == width) {
                if (!slot.argb) {
                    if (left < end) memcpy(dst + left, src + left, (end - left) * 4);
                } else if (!side) {
                    for (int x = left; x < end; ++x) dst[x] = src[x] | 0xff000000u;
                } else for (int x = left; x < end; ++x) dst[x] = pixel(x);
                for (int x = std::max(left, end); x < right; ++x) dst[x] = pixel(horizontal.sample(x));
            } else for (int x = left; x < right; ++x) dst[x] = pixel(horizontal.sample(x));
            if (caret_mask && y >= vertical.edge(caret.top) && y < vertical.edge(caret.bottom))
                for (int x = std::max(left, horizontal.edge(caret.left)); x < std::min(right, horizontal.edge(caret.right)); ++x)
                    dst[x] ^= caret_mask;
        }
        slot.painted = true;
        slot.stale = pending = {};
        front = &slot;
    }

    void compose(Slot& slot, const Visual& visual, int dpi, bool exact) {
        int w = slot.width, h = slot.height;
        // Exact frames can reuse undamaged *output* pixels. Never blend onto
        // them: restore each changed span from the pristine snapshot first.
        auto d = exact && slot.painted && slot.masked && slot.visual == visual &&
                 dpi == slot.mask_dpi ? aligned(slot.stale, w, h) : Damage{0, 0, w, h};
        visual.setup(mask, w, h, dpi);
        for (int y = d.top; y < d.bottom; ++y) {
            auto row = slot.storage.pixels + y * w;
            if (exact) memcpy(row + d.left, front->storage.pixels + y * w + d.left,
                              (d.right - d.left) * sizeof(u32));
            if (mask.enabled()) mask.apply(row, y, d.left, d.right - d.left);
            if (visual.opacity != 255 || visual.key != UINT32_MAX) {
                for (int x = d.left; x < d.right; ++x) {
                    auto pixel = row[x];
                    if (!front || !front->argb) pixel |= 0xff000000u;
                    row[x] = (pixel & 0xffffff) == visual.key ? 0 : fade_pixel(pixel, visual.opacity);
                }
            }
        }
        slot.visual = visual;
        slot.mask_dpi = dpi;
        slot.masked = true;
        slot.painted = exact;
        slot.stale = {};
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
        Visual visual = ready ? source_visual : front ? front->visual :
                        Visual{state.frame_mode, state.style, state.exstyle, 0, 0, state.role};
        // Show may change only the opacity. Reuse the pristine front even
        // without fresh guest damage; never multiply an earlier output again.
        if (state.layer_flags & 2) visual.opacity = state.alpha;
        if (state.layer_flags & 1) {
            auto key = state.color_key;
            visual.key = ((key & 255) << 16) | (key & 0xff00) | ((key >> 16) & 255);
        }
        if (visual.composed()) {
            visual.square = role.tiled || role.maximized;
            if (role.maximized) visual.style |= 0x01000000;
            else visual.style &= ~0x01000000u;
        }
        int m = role.inset();
        geometry |= inset != m || presented != visual || (ready && !front);
        auto changed = pending;
        bool exact = ready && units.size(width) == lw && units.size(height) == lh;
        if (!geometry && !ready) {
            if (role.awaiting_ack || role.properties) role.commit();
            return true;
        }
        // Never wait for an occluded surface to deliver a callback for a
        // completed paint, first map, or end-of-resize configure.
        if (!exact && front && frame && role.resizing) return true;

        int dpi = scale.viewport ? front_dpi : f * 96;
        bool native = scale.viewport || dpi == int(units.dpi);
        int nw = width, nh = height;
        if (exact && native) {
            nw = std::max(1, density_edge(lw, 96, units.dpi));
            nh = std::max(1, density_edge(lh, 96, units.dpi));
            if (int64_t(nw) * nh > INT_MAX / 4) return false;
            changed = aligned(changed, nw, nh);
        }
        // Store an intermediate paint at its native resolution. It need not
        // be attached: use it as the unscaled source of the next preview.
        bool refreshed = false;
        if (ready && (!exact || visual.needs_output())) {
            for (auto& slot : slots) {
                // A composited snapshot is never attached. Keep updating the
                // same slot so the other two retain their damage history.
                if (slot.busy || (visual.needs_output() && front && !front->busy && &slot != front) ||
                    (!visual.needs_output() && &slot == front)) continue;
                if (!slot.allocate(shm, nw, nh, visual.needs_output() || visual.alpha_side)) return false;
                paint(slot, true);
                front_dpi = int(units.dpi);
                if (scale.viewport) dpi = front_dpi;
                refreshed = true;
                break;
            }
            if (!refreshed) return true;
            ready = exact;
        }
        int w = 1, h = 1;
        if (!scale.viewport) {
            if (lw > INT_MAX / f || lh > INT_MAX / f) return false;
            w = lw * f;
            h = lh * f;
        } else if (ready) {
            w = nw;
            h = nh;
        } else if (front || visual.needs_output()) {
            if (!front) dpi = units.dpi;
            w = std::max(1, density_edge(lw, 96, dpi));
            h = std::max(1, density_edge(lh, 96, dpi));
        }
        PreviewGrid grid{};
        bool attach = ready || !scale.viewport || !role.mapped || visual.needs_output() || presented.needs_output();
        if (!ready && front) {
            grid = preview_grid(state, front->width, front->height, w, h, front_dpi);
            // A small target can cease to admit a partition. Don't stretch
            // an earlier CPU preview in place of the original guest frame.
            attach |= grid.partitioned || cpu_preview || refreshed;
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
            if (!slot->allocate(shm, w, h, visual.needs_output() || visual.alpha_side)) return false;
            if (ready) {
                if (!geometry && !cpu_preview) {
                    damage = {int(int64_t(changed.left) * lw / nw), int(int64_t(changed.top) * lh / nh),
                              int((int64_t(changed.right) * lw + nw - 1) / nw),
                              int((int64_t(changed.bottom) * lh + nh - 1) / nh)};
                }
                if (!visual.needs_output()) {
                    paint(*slot, native);
                    front_dpi = scale.viewport ? int(units.dpi) : dpi;
                } else if (w != front->width || h != front->height) {
                    grid = preview_grid(state, front->width, front->height, w, h, front_dpi);
                    grid.partitioned = false;
                    preview_copy(grid, front->storage.pixels, slot->storage.pixels);
                }
            } else {
                slot->painted = false;
                if (front) preview_copy(grid, front->storage.pixels, slot->storage.pixels);
                else std::fill_n(slot->storage.pixels, w * h, 0xfff0f0f0);
            }
            if (visual.needs_output()) {
                compose(*slot, visual, dpi, ready && w == front->width && h == front->height);
            }
            presented = visual;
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
            inset = m;
            if (role.shell) xdg_surface_set_window_geometry(role.shell, m, 0, lw - 2 * m, lh - m);
        }
        wl_surface_damage(surface, damage.left, damage.top, damage.right - damage.left, damage.bottom - damage.top);
        if (!ready && front && role.resizing) pace(surface);
        role.commit();
        role.mapped = true;
        return true;
    }
};

} // namespace nt
