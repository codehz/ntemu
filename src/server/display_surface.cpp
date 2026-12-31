#include "server_internal.hpp"
#include "frame_geometry.hpp"
#include "surface.hpp"

namespace nt::server {
namespace {
bool visible_on(const WindowStore& windows, u64 hwnd, u64 root) {
    for (auto w = windows.get(hwnd); w && (w->style & 0x10000000); w = windows.get(w->parent)) {
        if (w->hwnd == root) return true;
    }
    return false;
}
}

// Register before consuming damage, in the same queue request. The DC may
// have been acquired before a configure or a reparent; never validate a
// newer surface with that DC. Empty nested paints still own a barrier.
bool Presentation::begin_paint(NtSession& s, const WindowInfo& w, const PostedMessage& request,
                               bool damage, u64& cookie, bool& full) {
    auto root = &w;
    while (root && root->parent) root = s.windows.get(root->parent);
    auto it = views.find(request.wparam);
    if (!root || root->hwnd != request.wparam || it == views.end()) return false;
    auto& v = it->second;
    if (v.fd < 0 || v.generation != request.lparam) return false;
    if (v.resizing && visible_on(s.windows, w.hwnd, root->hwnd)) {
        cookie = next_generation++;
        v.paints.emplace(cookie, View::Paint{w.hwnd, damage});
        // A previous ValidateRect may have removed part or all of the
        // initial invalidation. The first real repaint needs a full base.
        full = damage && w.hwnd == root->hwnd && !v.client_ready;
    }
    return true;
}

// Called before applying the latest coalesced configure. Validation, child
// destruction and hiding can remove the last blocker without any DC flush.
void Presentation::collect_resize(Server& srv, NtSession& s, const WindowInfo& w, View& v) {
    std::erase_if(v.paints, [&](const auto& item) {
        return !visible_on(s.windows, item.second.hwnd, w.hwnd);
    });
    if (v.fd < 0 || !v.paints.empty() || !v.client_ready || !v.frame_ready || !v.painted ||
        s.windows.dirty_tree(*s.user_table, w.hwnd)) return;
    v.resizing = false;
    if (!v.mapped) return;
    DisplayPacket p{};
    p.kind = DisplayPacket::Pixels;
    p.hwnd = w.hwnd;
    p.width = p.wp = v.width;
    p.height = p.lp = v.height;
    send(srv, p);
}

void Presentation::surface(Server& srv, NtSession& s, Conn& conn, BufIn& in) {
    auto hwnd = in.r64(), generation = in.r64();
    auto x = in.ri32(), y = in.ri32(), width = in.ri32(), height = in.ri32();
    auto update = SurfaceUpdate::Damage;
    u64 cookie = 0;
    if (in.at != in.n) {
        update = static_cast<SurfaceUpdate>(in.r32());
        cookie = in.r64();
        if (!generation || update > SurfaceUpdate::Layered) return srv.reply_status(conn, 87);
    }
    auto w = s.windows.get(hwnd);
    if (!in.ok || in.at != in.n || !w || !s.windows.on_desktop(hwnd, conn.thread->desktop) ||
        w->pid != conn.pid || w->width <= 0 || w->height <= 0 || u64(w->width) * w->height > (1ull << 26))
        return srv.reply_status(conn, 87);
    auto& v = views[hwnd];
    if (generation) {
        // Reject stale DC flushes after resize or handle reuse.
        if (v.generation != generation || v.fd < 0 || x < 0 || y < 0 || width <= 0 || height <= 0 ||
            width > v.width - x || height > v.height - y) return srv.reply_status(conn, 87);
        if (update == SurfaceUpdate::End || update == SurfaceUpdate::EndEmpty || update == SurfaceUpdate::Abort) {
            auto paint = v.paints.find(cookie);
            if (paint == v.paints.end()) return srv.reply_status(conn, 87);
            auto [id, damage] = paint->second;
            v.paints.erase(paint);
            if (damage && update == SurfaceUpdate::Abort) {
                // A failed BeginPaint or a deleted paint DC is not a frame.
                // Restore the consumed region without losing newer damage.
                if (auto target = s.windows.get(id)) {
                    auto f = frame_insets(*target);
                    post(s, id, 15, std::max(0, target->width - f.left - f.right),
                         std::max(0, target->height - f.top - f.bottom));
                }
            } else if (damage) {
                if (update == SurfaceUpdate::End) v.painted = true;
                if (id == hwnd) v.client_ready = true;
            }
            return srv.reply_status(conn, 0);
        }
        if (update == SurfaceUpdate::Layered) {
            if (!(w->exstyle & 0x80000) || w->layer_flags || width != v.width || height != v.height)
                return srv.reply_status(conn, 87);
            // UpdateLayeredWindow supplies the entire frame, not a WM_PAINT
            // transaction. It also makes a pending drag image projectable.
            v.resizing = false;
            v.layered_alpha = true;
            if (!v.mapped && v.ready && v.visible) {
                this->update(srv, s, *w, v);
                return srv.reply_status(conn, 0);
            }
        }
        if (update == SurfaceUpdate::Menu) {
            if (v.role != WindowRole::Menu || width != v.width || height != v.height)
                return srv.reply_status(conn, 87);
            v.frame_color = cookie ? 0xff000000u | u32(cookie) : 0;
            v.frame_style = w->style;
            v.frame_exstyle = w->exstyle;
        }
        // Only a completed, unclipped nonclient paint changes the format.
        // Hover, caret and ordinary client updates inherit this generation's
        // outline even if a newer Show has already changed the target size.
        if (update == SurfaceUpdate::Frame && cookie) {
            auto alpha = static_cast<FrameAlpha>(cookie);
            v.caption_alpha = alpha == FrameAlpha::Corners;
            v.frame_style = w->style;
            v.frame_exstyle = w->exstyle;
            bool active = alpha == FrameAlpha::CompositedActive;
            v.painted_mode = active || alpha == FrameAlpha::CompositedInactive ?
                             window_frame(*w, s.user_table->frame_mode()) : FrameMode::Basic;
            v.frame_color = 0x66757575; // uDWM OVERLAPPED_BORDER_COLOR
            if (active && s.frame_accent && s.accent != UINT32_MAX)
                v.frame_color = 0xff000000u | ((s.accent & 255) << 16) | (s.accent & 0xff00) | ((s.accent >> 16) & 255);
        }
        if (v.resizing) {
            auto f = frame_insets(*w);
            if (update == SurfaceUpdate::Frame) {
                v.frame_ready = true;
                if (v.width <= f.left + f.right || v.height <= f.top + f.bottom)
                    v.client_ready = v.painted = true;
            } else {
                // A custom GetDC painter may ValidateRect instead of using
                // BeginPaint. Only a covering client update is a candidate;
                // the queue still has to drain before it becomes visible.
                if (x <= f.left && y <= f.top && x + width >= v.width - f.right &&
                    y + height >= v.height - f.bottom) {
                    v.painted = true;
                    if (v.paints.empty()) v.client_ready = true;
                }
                if (width == v.width && height == v.height && v.paints.empty()) v.frame_ready = true;
            }
            return srv.reply_status(conn, 0);
        }
        if (v.mapped) {
            DisplayPacket p{};
            p.kind = DisplayPacket::Pixels;
            p.hwnd = hwnd;
            p.width = v.width;
            p.height = v.height;
            p.x = x;
            p.y = y;
            p.wp = width;
            p.lp = height;
            send(srv, p);
        }
        return srv.reply_status(conn, 0);
    }
    if (v.fd < 0 || v.width != w->width || v.height != w->height) {
        int fd = memfd_create("ntemu-window", MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL);
        if (fd < 0 || ftruncate(fd, off_t(w->width) * w->height * 4) ||
            fcntl(fd, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL)) {
            if (fd >= 0) close(fd);
            return srv.reply_status(conn, 8);
        }
        if (v.fd >= 0) close(v.fd);
        v.fd = fd;
        v.width = w->width;
        v.height = w->height;
        v.generation = next_generation++;
        v.caption_alpha = false;
        v.layered_alpha = false;
        v.painted_mode = FrameMode::Classic;
        v.frame_style = v.frame_exstyle = v.frame_color = 0;
    }
    BufOut out;
    out.w64(v.generation);
    out.wi32(v.width);
    out.wi32(v.height);
    srv.reply(conn, out, v.fd);
}
}  // namespace nt::server
