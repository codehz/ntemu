#include "theme_paint.hpp"
#include "boot.hpp"
#include "user/user_view.hpp"
#include "abi/user_shared.hpp"
#include "frame_geometry.hpp"
#include "gdi/menu_gdi.hpp"
#include "image.hpp"
#include "log.hpp"
#include "menu.hpp"
#include "menu_layout.hpp"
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
// text and shortcut. Their maxima are shared within one popup column.
struct Menu {
    u64 handle, dc;
    u32 flags, pad;
};
struct Metrics {
    u32 index;
    MenuRow::Size size[4];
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

enum Message : u32 { OwnerDraw = 0x2b, OwnerMeasure, Destroy = 0x90, Background, DrawItem, Init, MeasureItem, NcPaint };

struct Paint {
    WindowInfo owner, popup;
    Menu menu;
    MenuMeasuredLayout layout;
    std::shared_ptr<MenuLayout> measuring;
    WindowRect bounds;
    MenuPaintState state;
    WindowCompletion done;
    u32 saved;
    bool themed;
};
using Job = std::shared_ptr<Paint>;

u64 finish(Call& c, const Job& job, bool painted) {
    if (job->saved) end_menu_dc(job->menu.dc, job->saved);
    else if (job->menu.dc) release_menu_dc(job->menu.dc);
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
    return call_window_proc(c, target, message, 0, ptr, [=](Call& call, u64 result) mutable {
        call.reg(REG_RSP) = rsp;
        auto view = user_view();
        if (menu_cancelled()) return finish(call, job, false);
        if (!view || view->windows[u16(job->owner.hwnd)].handle != job->owner.hwnd ||
            (job->popup.hwnd && view->windows[u16(job->popup.hwnd)].handle != job->popup.hwnd) ||
            !valid_menu(job->menu.handle) || view->menus[u16(job->menu.handle)].count !=
                (job->measuring ? job->measuring : job->layout)->rows.size() ||
            !AddressSpace::get().readable(ptr, sizeof(Packet))) return finish(call, job, false);
        if constexpr (!std::is_same_v<Packet, Menu>) {
            const auto& m = view->menus[u16(job->menu.handle)];
            auto items = reinterpret_cast<const UserMenuItem*>(reinterpret_cast<const u8*>(view) + m.items);
            auto& current = items[packet.item.index];
            if (current.id != packet.id || current.data != packet.data) return finish(call, job, false);
        }
        return next(call, result, *gp<Packet>(ptr));
    });
}

u64 complete(Call& c, const Job& job, bool success) {
    if (!job->themed || !job->popup.hwnd) return finish(c, job, success);
    return call_window_proc(c, job->popup, Destroy, 0, 0, [job, success](Call& call, u64) {
        return finish(call, job, success);
    });
}

u64 draw(Call& c, const Job& job, u32 index) {
    const auto& bounds = job->bounds;
    const auto& rows = job->layout->rows;
    int scroll = job->state.scroll;
    if (!index && job->popup.hwnd && bounds.bottom - bounds.top < job->layout->height)
        clip_dc(job->menu.dc, bounds.left, bounds.top, bounds.right, bounds.bottom);
    // An overflowing bar item does not hide later lines.
    while (index < rows.size() && (rows[index].rect.left >= bounds.right - bounds.left ||
           rows[index].rect.bottom <= scroll || rows[index].rect.top >= scroll + bounds.bottom - bounds.top ||
           (!job->themed && !rows[index].custom))) ++index;
    if (index == rows.size()) return complete(c, job, true);
    const auto& row = rows[index];
    auto r = row.rect;
    WindowRect rect{bounds.left + r.left, bounds.top + r.top - scroll,
                    std::min(bounds.left + r.right, bounds.right), bounds.top + r.bottom - scroll};
    // ODS_INACTIVE affects the bar's ink for this paint only, not the cached
    // item state or the command's availability (ODS_DISABLED).
    u32 state = row.state | (job->state.selected == int(index) ? 1 : 0) |
                (job->state.active ? 0 : 0x80) | (job->state.cues ? 0 : 0x100);
    Draw packet{1, 0, row.id, 1, state, 0, job->menu.handle, job->menu.dc, rect, row.data, job->menu, {}};
    packet.item.index = index;
    std::copy_n(row.size, 4, packet.item.size);
    std::copy_n(rows[row.first].columns, 4, packet.item.columns);
    auto decorate = [job, index, packet](Call& next) {
        if (!job->themed) return draw(next, job, index + 1);
        return send(next, job, job->owner, DrawItem, packet, [job, index](Call& call, u64, const Draw&) {
            return draw(call, job, index + 1);
        });
    };
    if (!row.custom) return decorate(c);
    // UxTheme composites the pixels already drawn by the application.
    return send(c, job, job->owner, OwnerDraw, packet, [decorate](Call& next, u64, const Draw&) {
        return decorate(next);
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

u64 measure(Call& c, const Job& job, u32 index);

u64 measure_item(Call& c, const Job& job, u32 index, Measure packet) {
    if (!job->themed) return measure(c, job, index + 1);
    return send(c, job, job->owner, MeasureItem, packet, [job, index](Call& call, u64, const Measure& reply) {
        LOG_TRACE("[menu] UAH measure index=%u size=%ux%u columns=%d,%d,%d,%d", index, reply.width, reply.height,
                  reply.item.size[0].width, reply.item.size[1].width, reply.item.size[2].width, reply.item.size[3].width);
        auto& layout = *job->measuring;
        auto& row = layout.rows[index];
        if (!reply.height || reply.height > 65535 || reply.width > 65535 || (!job->popup.hwnd && !reply.width))
            return complete(call, job, false);
        row.width = reply.width;
        row.height = reply.height;
        for (int i = 0; i < 4; ++i) {
            if (u32(reply.item.size[i].width) > 65535 || u32(reply.item.size[i].height) > 65535)
                return complete(call, job, false);
            row.size[i] = reply.item.size[i];
            if (job->popup.hwnd) {
                auto& maximum = layout.rows[row.first].columns[i];
                maximum = std::max(maximum, row.size[i].width);
                row.width += maximum;
            }
        }
        if (job->popup.hwnd) {
            // win32k adds the running column maxima to itemWidth and
            // reserves two average menu characters outside those columns.
            row.width += 2 * message_char_width(job->owner.dpi);
        }
        return measure(call, job, index + 1);
    });
}

u64 measure(Call& c, const Job& job, u32 index) {
    auto& layout = *job->measuring;
    while (!job->themed && index < layout.rows.size() && !layout.rows[index].custom) ++index;
    if (index == layout.rows.size()) return complete(c, job, true);
    auto& row = layout.rows[index];
    Measure packet{1, 0, row.id, 0, 0, 0, row.data, job->menu, {}};
    std::copy_n(layout.rows[row.first].columns, 4, packet.item.columns);
    packet.item.index = index;
    if (!row.custom) return measure_item(c, job, index, packet);
    packet.height = menu_item_height(job->owner.dpi);
    return send(c, job, job->owner, OwnerMeasure, packet, [job, index, packet](Call& next, u64, const Measure& out) mutable {
        if (out.width > 65535 || out.height > 65535) return complete(next, job, false);
        auto& r = job->measuring->rows[index];
        r.width = packet.width = out.width;
        r.height = packet.height = out.height;
        return measure_item(next, job, index, packet);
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

static u64 begin(Call& c, const Job& job, const WindowInfo& owner, u64 hwnd, u64 menu,
                 WindowCompletion done, FrameClip clip, u32 dc) {
    if (owner.tid != t_self->tid || !valid_menu(menu)) return done(c, 0);
    if (job->measuring) job->themed = theme_available() && theme_module();
    else if (job->themed && (!theme_available() || !theme_module())) return done(c, 0);
    job->owner = owner;
    bool popup = owner.hwnd != hwnd;
    if (popup) job->popup.hwnd = hwnd;
    if (popup && job->themed) {
        // USER32!DefWindowProcW forwards to NTDLL; pe_export skips forwarders.
        auto proc = pe_export(g_ntdll.base, "NtdllDefWindowProc_W");
        if (!proc) return done(c, 0);
        job->popup.pid = owner.pid;
        job->popup.tid = owner.tid;
        job->popup.dpi = owner.dpi;
        job->popup.dpi_context = owner.dpi_context;
        job->popup.proc = proc;
    }
    if (dc) {
        job->saved = begin_menu_dc(dc, owner.dpi);
        if (!job->saved) return done(c, 0);
    } else if (job->themed || !job->measuring) dc = acquire_menu_dc(hwnd, !popup || job->themed, owner.dpi);
    if (!dc && (job->themed || !job->measuring)) return done(c, 0);
    if (clip) clip_dc(dc, clip);
    u32 style = user_view()->menus[u16(menu)].flags & menu_style_mask;
    job->menu = {menu, dc, style | u32(popup), 0};
    job->done = std::move(done);
    if (!job->themed) return job->measuring ? measure(c, job, 0) : draw(c, job, 0);
    return send(c, job, job->owner, Init, job->menu, [job](Call& next, u64 result, const Menu&) {
        LOG_TRACE("[menu] UAH init menu=%lx popup=%u result=%lx", job->menu.handle, job->menu.flags, result);
        if (!result && (!job->measuring || !job->measuring->custom)) return finish(next, job, false);
        if (job->measuring) {
            job->measuring->themed = job->themed = result != 0;
            return measure(next, job, 0);
        }
        if (!job->popup.hwnd) return background(next, job);
        return send(next, job, job->popup, NcPaint, job->menu, [job](Call& call, u64, const Menu&) {
            return background(call, job);
        });
    });
}

u64 measure_menu_theme(Call& c, const WindowInfo& owner, u64 hwnd, u64 menu, std::vector<MenuRow> rows,
                       MenuLayoutCompletion done) {
    auto job = std::make_shared<Paint>();
    auto layout = job->measuring = std::make_shared<MenuLayout>();
    layout->rows = std::move(rows);
    layout->custom = std::ranges::any_of(layout->rows, &MenuRow::custom);
    return begin(c, job, owner, hwnd, menu, [layout, done = std::move(done)](Call& next, u64 ok) {
        return done(next, ok ? layout : nullptr);
    }, {}, 0);
}

u64 paint_menu_items(Call& c, const WindowInfo& owner, const std::shared_ptr<Surface>& s, u64 menu,
                     MenuMeasuredLayout layout, bool themed, WindowRect bounds, MenuPaintState state,
                     WindowCompletion done, FrameClip clip, u32 dc) {
    if (menu_cancelled() || (!themed && !layout->custom)) return done(c, 1);
    auto job = std::make_shared<Paint>();
    job->themed = themed;
    job->layout = std::move(layout);
    job->bounds = bounds;
    job->state = state;
    return begin(c, job, owner, s->hwnd, menu, std::move(done), clip, dc);
}
} // namespace nt
