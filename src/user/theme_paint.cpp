#include "theme_paint.hpp"
#include "boot.hpp"
#include "csr.hpp"
#include "abi/user_shared.hpp"
#include "frame_geometry.hpp"
#include "gdi/menu_gdi.hpp"
#include "image.hpp"
#include "log.hpp"
#include "menu.hpp"
#include "vm.hpp"
#include <algorithm>

namespace nt {
namespace {
u64 module(std::u16string_view suffix) {
    auto& vm = AddressSpace::get();
    for (const auto& section : vm.sections()) {
        if (section->image && upcase(section->nt_path).ends_with(suffix) &&
            vm.section_at(section->mapped_base) == section) return section->mapped_base;
    }
    return 0;
}

// Win11 x64 UAH messages carry the public DRAWITEMSTRUCT/MEASUREITEMSTRUCT
// followed by UAHMENU and UAHMENUITEM. The four columns are check, bitmap,
// text and shortcut. Their maxima are shared by all items of one popup.
struct Menu {
    u64 handle, dc;
    u32 flags, pad;
};
struct Metrics {
    u32 index;
    struct { int width, height; } size[4];
    int columns[4];
    u32 flags;
};
struct Measure {
    u32 type, control, id, width, height, pad;
    u64 data;
    Menu menu;
    Metrics item;
};
struct Draw {
    u32 type, control, id, action, state, pad;
    u64 hwnd, dc;
    WindowRect rect;
    u64 data;
    Menu menu;
    Metrics item;
};
static_assert(offsetof(Measure, item) == 0x38 && offsetof(Draw, item) == 0x58);
static_assert(offsetof(Metrics, columns) == 0x24 && sizeof(Metrics) == 0x38);

enum Message : u32 { Destroy = 0x90, Background, DrawItem, Init, MeasureItem, NcPaint };

struct Paint {
    WindowInfo owner, popup;
    Menu menu;
    std::vector<MenuRow> rows;
    std::vector<Metrics> metrics;
    int columns[4]{};
    WindowCompletion done;
    u32 saved;
};
using Job = std::shared_ptr<Paint>;

u64 finish(Call& c, const Job& job, bool painted) {
    if (job->saved) end_menu_dc(job->menu.dc, job->saved);
    else release_menu_dc(job->menu.dc);
    return job->done(c, painted);
}

// Keep the packet on the calling thread's guest stack. Never expose a host
// pointer or retain a pointer to a mutable menu entry across application code.
template<typename Packet, typename Completion>
u64 send(Call& c, const Job& job, const WindowInfo& target, Message message, const Packet& packet, Completion next) {
    u64 rsp = c.rsp(), ptr = align_down(rsp - sizeof(Packet), 16);
    if (rsp < sizeof(Packet) || !AddressSpace::get().writable(ptr, sizeof(Packet))) return finish(c, job, false);
    *gp<Packet>(ptr) = packet;
    c.reg(REG_RSP) = ptr;
    return call_window_proc(c, target, message, 0, ptr, [=](Call& call, u64 result) {
        call.reg(REG_RSP) = rsp;
        auto view = user_view();
        if (!view || view->windows[u16(job->owner.hwnd)].handle != job->owner.hwnd ||
            (job->popup.hwnd && view->windows[u16(job->popup.hwnd)].handle != job->popup.hwnd) ||
            !valid_menu(job->menu.handle) ||
            !AddressSpace::get().readable(ptr, sizeof(Packet))) return finish(call, job, false);
        return next(call, result, *gp<Packet>(ptr));
    });
}

u64 draw(Call& c, const Job& job, u32 index) {
    if (index == job->rows.size()) {
        if (!job->popup.hwnd) return finish(c, job, true);
        return call_window_proc(c, job->popup, Destroy, 0, 0, [job](Call& call, u64) { return finish(call, job, true); });
    }
    auto& row = job->rows[index];
    Draw packet{1, 0, row.id, 1, row.state, 0, job->menu.handle, job->menu.dc, row.rect,
                row.data, job->menu, job->metrics[index]};
    std::copy_n(job->columns, 4, packet.item.columns);
    return send(c, job, job->owner, DrawItem, packet, [job, index](Call& call, u64, const Draw&) {
        return draw(call, job, index + 1);
    });
}

u64 background(Call& c, const Job& job) {
    if (job->popup.hwnd) {
        release_menu_dc(job->menu.dc);
        job->menu.dc = acquire_menu_dc(job->popup.hwnd, false, job->owner.dpi);
        if (!job->menu.dc) return finish(c, job, false);
    }
    return send(c, job, job->popup.hwnd ? job->popup : job->owner, Background, job->menu,
                [job](Call& call, u64, const Menu&) { return draw(call, job, 0); });
}

u64 measure(Call& c, const Job& job, u32 index) {
    if (index == job->rows.size()) {
        if (!job->popup.hwnd) return background(c, job);
        return send(c, job, job->popup, NcPaint, job->menu, [job](Call& call, u64, const Menu&) {
            return background(call, job);
        });
    }
    Measure packet{1, 0, job->rows[index].id, 0, 0, 0, job->rows[index].data, job->menu, {}};
    packet.item.index = index;
    return send(c, job, job->owner, MeasureItem, packet, [job, index](Call& call, u64, const Measure& reply) {
        LOG_TRACE("[menu] UAH measure index=%u size=%ux%u columns=%d,%d,%d,%d", index, reply.width, reply.height,
                  reply.item.size[0].width, reply.item.size[1].width, reply.item.size[2].width, reply.item.size[3].width);
        auto& m = job->metrics[index];
        m.index = index;
        for (int i = 0; i < 4; ++i) {
            if (u32(reply.item.size[i].width) > 65535 || u32(reply.item.size[i].height) > 65535)
                return finish(call, job, false);
            m.size[i] = reply.item.size[i];
            job->columns[i] = std::max(job->columns[i], m.size[i].width);
        }
        return measure(call, job, index + 1);
    });
}
} // namespace

u64 theme_module() { return module(u"\\UXTHEME.DLL"); }

bool theme_available() {
    auto shared = user_view();
    return shared && (shared->flags & 0x10);
}

FrameMode frame_visual(const WindowInfo& w) {
    return window_frame(w, user_view()->frame_mode);
}

u64 paint_menu_theme(Call& c, const WindowInfo& owner, const std::shared_ptr<Surface>& s, u64 menu,
                     std::vector<MenuRow> rows, WindowCompletion done, FrameClip clip, u32 dc) {
    if (!theme_available() || !theme_module()) return done(c, 0);
    auto job = std::make_shared<Paint>();
    job->owner = owner;
    bool popup = owner.hwnd != s->hwnd;
    if (popup) {
        // USER32!DefWindowProcW forwards to NTDLL; pe_export skips forwarders.
        auto proc = pe_export(g_ntdll.base, "NtdllDefWindowProc_W");
        if (!proc) return done(c, 0);
        job->popup.hwnd = s->hwnd;
        job->popup.pid = owner.pid;
        job->popup.tid = owner.tid;
        job->popup.dpi = owner.dpi;
        job->popup.dpi_context = owner.dpi_context;
        job->popup.proc = proc;
    }
    if (dc) {
        job->saved = begin_menu_dc(dc, owner.dpi);
        if (!job->saved) return done(c, 0);
    } else dc = acquire_menu_dc(s->hwnd, true, owner.dpi);
    if (!dc) return done(c, 0);
    if (clip) clip_dc(dc, clip);
    job->menu = {menu, dc, popup, 0};
    job->done = std::move(done);
    job->metrics.resize(rows.size());
    job->rows = std::move(rows);
    return send(c, job, job->owner, Init, job->menu, [job](Call& next, u64 result, const Menu&) {
        LOG_TRACE("[menu] UAH init menu=%lx popup=%u result=%lx", job->menu.handle, job->menu.flags, result);
        return result ? measure(next, job, 0) : finish(next, job, false);
    });
}
} // namespace nt
