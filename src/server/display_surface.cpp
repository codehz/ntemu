#include "server_internal.hpp"

namespace nt::server {
void Presentation::surface(Server& srv, NtSession& s, Conn& conn, BufIn& in) {
    auto hwnd = in.r64(), generation = in.r64();
    auto x = in.ri32(), y = in.ri32(), width = in.ri32(), height = in.ri32();
    auto w = s.windows.get(hwnd);
    if (!in.ok || in.at != in.n || !w || !s.windows.on_desktop(hwnd, conn.thread->desktop) ||
        w->pid != conn.pid || w->width <= 0 || w->height <= 0 || u64(w->width) * w->height > (1ull << 26))
        return srv.reply_status(conn, 87);
    auto& v = views[hwnd];
    if (generation) {
        // Reject stale DC flushes after resize or handle reuse.
        if (v.generation != generation || v.fd < 0 || x < 0 || y < 0 || width <= 0 || height <= 0 ||
            width > v.width - x || height > v.height - y) return srv.reply_status(conn, 87);
        if (v.mapped) {
            // A resize starts with nonclient paint on an empty backing store.
            // Wait for the invalidated client and its children, not a wall clock.
            if (v.resizing) {
                if (s.user_table->dirty(hwnd)) return srv.reply_status(conn, 0);
                WindowRequest children{WindowOp::Enumerate};
                children.window.parent = hwnd;
                children.flags = 1;
                auto descendants = s.windows.request(children, *s.user_table, conn.pid, conn.tid, conn.thread->desktop);
                for (auto id : descendants.handles) {
                    auto child = s.windows.get(id);
                    if (child && child->tid == w->tid && (child->style & 0x10000000) && s.user_table->dirty(id))
                        return srv.reply_status(conn, 0);
                }
                v.resizing = false;
                x = y = 0;
                width = v.width;
                height = v.height;
            }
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
    }
    BufOut out;
    out.w64(v.generation);
    out.wi32(v.width);
    out.wi32(v.height);
    srv.reply(conn, out, v.fd);
}
}  // namespace nt::server
