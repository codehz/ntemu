#include "user_table.hpp"

#include <algorithm>
#include <cmath>
#include <unordered_set>
#include <cstdlib>
#include <cstring>
#include "system_colors.hpp"
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include "cursor.hpp"
#include <unistd.h>

#include "log.hpp"
#include "class_atoms.hpp"
#include "window.hpp"
#include "frame_geometry.hpp"

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif

namespace nt::server {
namespace {
constexpr u64 window_offset(u32 index) {
    return offsetof(UserShared, windows) + index * sizeof(UserWindow);
}

constexpr u32 server_proc = 0x40000;

void init_metrics(UserShared& view, u16 dpi) {
    auto& sm = view.metrics;
    // USER32!GetSystemMetricsForDpi: row zero is the primary DPI, rows
    // 1..17 cover 96..480 in steps of 24. Each row has 30 signed ints.
    static_assert(std::size(dpi_metrics) == std::size(view.scaled_metrics[0]));
    view.primary_dpi = dpi;
    view.message_logfont = message_font(dpi);
    for (u32 row = 0; row < dpi_rows; ++row) {
        auto& values = view.scaled_metrics[row];
        u32 scale = row_dpi(row, dpi);
        for (u32 i = 0; i < std::size(values); ++i) {
            auto metric = dpi_metrics[i];
            values[i] = metric.scale(scale);
            if (!row) sm[metric.index] = values[i];
        }
        // Keep all plateaus ready: read-only guest mappings cannot fill them.
        // Scale the measured 96-DPI zh-CN cells, not the bitmap stock font.
        auto px = [scale](u32 n) { return i32((n*scale + 48)/96); };
        view.dpi_info[row] = {row > 1, px(1), stock_font_handle(message_font_slot + row), px(7), px(17),
                              stock_font_handle(13 + 1),px(8),px(16),scaled_system_metric(scale),0};
    }
    sm[5] = sm[6] = 1; // border
    sm[7] = sm[8] = fixed_frame;
    sm[19] = sm[81] = 1; // mouse present, same display format
    sm[34] = sm[28];
    sm[35] = sm[29];
    sm[36] = sm[37] = sm[68] = sm[69] = 4; // double-click and drag distances
    sm[43] = 3; // mouse buttons
    sm[45] = sm[46] = client_edge;
    sm[83] = sm[84] = focus_border;
    sm[47] = sm[57] = 160;
    sm[48] = sm[58] = sm[4] + 2 * sm[8];
}

[[noreturn]] void mapping_failed() {
    logf("fatal: cannot initialize USER shared memory");
    _exit(70);
}
}  // namespace

void UserTable::set_colors(ColorMode mode, bool system_dark, u32 accent) {
    const auto& colors = mode == ColorMode::Dark ? dark_colors :
                         mode == ColorMode::HighContrast ? contrast_colors : default_colors;
    std::copy_n(colors, std::size(view_->colors), view_->colors);
    view_->theme_accent = mode == ColorMode::HighContrast ? UINT32_MAX : accent;
    if (accent != UINT32_MAX && mode != ColorMode::HighContrast) {
        auto& palette = view_->colors;
        palette[13] = palette[29] = accent; // COLOR_HIGHLIGHT, COLOR_MENUHILIGHT
        // Select black or white ink using relative sRGB luminance.
        auto linear = [](u32 component) {
            double v = (component & 255) / 255.;
            return v <= .04045 ? v / 12.92 : std::pow((v + .055) / 1.055, 2.4);
        };
        double l = .2126 * linear(accent) + .7152 * linear(accent >> 8) + .0722 * linear(accent >> 16);
        palette[14] = l > .179 ? 0 : 0xffffff;
    }
    if (!view_->color_generation || view_->color_mode != mode) ++view_->color_generation;
    view_->color_mode = mode;
    view_->system_dark = system_dark;
}

UserTable::UserTable() {
    int writable = memfd_create("user-shared", MFD_CLOEXEC | MFD_NOEXEC_SEAL | MFD_ALLOW_SEALING);
    if (writable < 0 || ftruncate(writable, sizeof(UserShared))) mapping_failed();
    void* host = mmap(nullptr, sizeof(UserShared), PROT_READ | PROT_WRITE, MAP_SHARED, writable, 0);
    if (host == MAP_FAILED) mapping_failed();
    if (fcntl(writable, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_FUTURE_WRITE | F_SEAL_SEAL))
        mapping_failed();
    auto path = "/proc/self/fd/" + std::to_string(writable);
    fd_ = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd_ < 0) mapping_failed();
    close(writable);
    view_ = static_cast<UserShared*>(host);
    view_->handle_count = UserShared::capacity;
    view_->property_serial = 1;
    // Win11 USER32!LookupIconIdFromDirectoryEx reads the display depth
    // directly from SERVERINFO when choosing among equal-sized images.
    view_->display_depth = 32;
    view_->display_planes = 1;
    view_->display_bits_pixel = 32;
    view_->language_id = 0x0804;
    view_->ui_preferences = 0x8000000c; // Win11 zh-CN default desktop
    view_->control_timer_delay = 2000;
    view_->control_timer_interval = 500;
    view_->wheel_lines = view_->wheel_chars = 3;
    // LoadImage currently caches shared icons by resource ID, not size.
    view_->default_small_icon = view_->default_large_icon = system_icon(3, 32512);
    view_->caret_width = default_caret_width;
    view_->edit_left = view_->edit_right = 3; // EDIT character overhang allowances
    // USER32 repeats scroll commands at one eighth of the double-click time.
    view_->double_click_time = 500;
    // USER32!GetSysColor and GetSysColorBrush index parallel SERVERINFO arrays.
    const char* mode = std::getenv("NTEMU_COLOR_MODE");
    bool dark = mode && !std::strcmp(mode, "dark");
    bool contrast = mode && !std::strcmp(mode, "high-contrast");
    set_colors(contrast ? ColorMode::HighContrast : dark ? ColorMode::Dark : ColorMode::Default, dark);
    for (u64 i = 0; i < std::size(view_->colors); ++i) view_->color_brushes[i] = 0x900020 + i;
    // USER32 compares the actual handle before deciding whether to draw a track edge.
    view_->gray_brush = gray_pattern_brush;
    // SERVERINFO bits 1 and 2 enable DBCS and IME. Bit 3 is SM_MIDEASTENABLED,
    // which makes COMCTL32 stop status panes short of the sizing grip.
    view_->flags |= 0x6;
    for (auto& entry : class_atoms) view_->class_atoms[entry.index] = entry.atom;
    // Win11 USER32 builds its MessageBox template from SERVERINFO.
    // The default language uses the inline caption; explicit languages
    // load the corresponding USER32 string resource (800 + index).
    constexpr UserShared::Button buttons[] = {
        {u"确定", 1, 800}, {u"取消", 2, 801}, {u"中止(&A)", 3, 802},
        {u"重试(&R)", 4, 803}, {u"忽略(&I)", 5, 804}, {u"是(&Y)", 6, 805},
        {u"否(&N)", 7, 806}, {u"关闭(&C)", 8, 807}, {u"帮助(&H)", 9, 808},
        {u"重试(&T)", 10, 809}, {u"继续(&C)", 11, 810},
    };
    static_assert(sizeof(buttons) == sizeof(view_->buttons));
    std::copy_n(buttons, std::size(buttons), view_->buttons);
    // Let USER32's native control workers dispatch system messages below WM_USER.
    std::memset(view_->control_messages, 0xff, sizeof(view_->control_messages));
    // IsWindowVisible walks +0x30 until a desktop fnid, even for top-level
    // windows. GWLP_HWNDPARENT substitutes +0x40 for a desktop parent.
    auto& desktop = view_->windows[0];
    desktop.self = window_offset(0);
    desktop.fnid = 0x29d;
    desktop.style = 0x10000000; // WS_VISIBLE
    auto& messages = view_->windows[UserShared::capacity];
    messages.self = window_offset(UserShared::capacity);
    messages.handle = ~2ull; // HWND_MESSAGE
    messages.parent = desktop.self;
    // Messages handled by the win32k side of DefWindowProc.
    for (u32 msg : {0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x14, 0x1f, 0x20, 0x55, 0x7b, 0x7f, 0x80, 0x81, 0x83, 0x84, 0x85, 0x86, 0xa1, 0xa3,
                    0xa5, 0x100, 0x101, 0x104, 0x105, 0x106, 0x112, 0x132, 0x133, 0x134, 0x135, 0x136,
                    0x137, 0x138, 0x205, 0x20a, 0x20e})
        view_->def_messages[msg / 8] |= 1u << (msg % 8);
    // CharToOemA translates in place; ANSI and OEM are both CP936.
    for (unsigned i = 0; i < 256; ++i) view_->ansi_to_oem[i] = static_cast<u8>(i);
    set_monitor(0, 0, 0, 1920, 1080, 96);
}

// Publish a primary-first snapshot. USER32 follows section-relative links
// directly from SHAREDINFO, without a syscall even for MonitorFromRect.
void UserTable::set_monitor(u32 index, i32 x, i32 y, i32 width, i32 height, u32 dpi) {
    auto& d = view_->display;
    if (index >= UserShared::monitor_limit || index > d.count) return;
    u32 slot = UserShared::first_monitor + index;
    auto& m = view_->monitors[index];
    auto& entry = view_->entries[slot];
    m.handle = 0x10000u | slot;
    m.self = offsetof(UserShared, monitors) + index * sizeof(m);
    m.next = 0;
    m.flags = 1;
    m.work = m.bounds = {x, y, static_cast<i32>(static_cast<u32>(x) + width),
                         static_cast<i32>(static_cast<u32>(y) + height)};
    m.dpi = static_cast<u16>(dpi);
    m.system_dpi = view_->monitors[0].dpi;
    entry.offset = m.self;
    __atomic_store_n(&entry.state, 0x10000u | UserShared::monitor_type, __ATOMIC_RELEASE);
    if (!index) {
        for (u32 i = 1; i < d.count; ++i)
            __atomic_store_n(&view_->entries[slot + i].state, 0, __ATOMIC_RELEASE);
        d.first = d.primary = m.self;
        d.bounds = m.bounds;
        view_->metrics[0] = width;
        view_->metrics[1] = height;
        init_metrics(*view_, m.dpi);
        ++view_->dpi_serial;
    } else {
        view_->monitors[index - 1].next = m.self;
        d.bounds.left = std::min(d.bounds.left, x);
        d.bounds.top = std::min(d.bounds.top, y);
        d.bounds.right = std::max(d.bounds.right, m.bounds.right);
        d.bounds.bottom = std::max(d.bounds.bottom, m.bounds.bottom);
    }
    view_->windows[0].window = view_->windows[0].client = d.bounds;
    view_->metrics[80] = index + 1;
    __atomic_store_n(&d.count, index + 1, __ATOMIC_RELEASE);
}

void UserTable::set_dpi(u64 hwnd, u32 dpi, u32 monitor) {
    auto at = offset(hwnd, UserShared::window_type);
    if (!at) return;
    auto& w = window_at(at);
    w.dpi = w.effective_dpi = static_cast<u16>(dpi);
    w.monitor = view_->monitors[monitor < view_->display.count ? monitor : 0].handle;
    view_->foreign[static_cast<u16>(hwnd)].monitor = w.monitor;
    view_->foreign[static_cast<u16>(hwnd)].dpi = w.dpi;
    view_->foreign[static_cast<u16>(hwnd)].effective_dpi = w.dpi;
}

UserTable::~UserTable() {
    munmap(view_, sizeof(UserShared));
    close(fd_);
}

u32 UserTable::allocate() {
    if (!free_ && next_ == UserShared::first_monitor) return 0;
    u32 index = free_ ? free_ : next_++;
    auto& entry = view_->entries[index];
    if (free_) free_ = static_cast<u16>(entry.offset);
    // IsMenu masks bit 31 and treats 0x7fff as a wildcard. Never issue either
    // a wildcard or a generation-zero handle.
    u32 generation = (entry.state >> 16) + 1;
    if (generation == 0x7fff) generation = 1;
    return (generation << 16) | index;
}

u64 UserTable::offset(u64 handle, u32 type) const {
    auto& entry = view_->entries[static_cast<u16>(handle)];
    if (handle > 0xffffffffu || entry.state != ((handle & 0xffff0000u) | type)) return 0;
    return entry.offset;
}

u32 UserTable::create_event_hook(u64 tid) {
    u32 handle = allocate();
    if (!handle) return 0;
    auto& entry = view_->entries[u16(handle)];
    entry.owner = tid;
    entry.offset = 0; // No client-mapped object or callback address.
    __atomic_store_n(&entry.state, (handle & 0xffff0000u) | UserShared::event_hook_type, __ATOMIC_RELEASE);
    return handle;
}

u32 UserTable::create_cursor(u64 pid) {
    u32 handle = allocate();
    if (!handle) return 0;
    u16 index = u16(handle);
    auto& entry = view_->entries[index];
    view_->private_cursors[index] = handle;
    entry.owner = pid;
    entry.offset = offsetof(UserShared, private_cursors) + index * sizeof(u64);
    __atomic_store_n(&entry.state, (handle & 0xffff0000u) | UserShared::cursor_type, __ATOMIC_RELEASE);
    return handle;
}

CursorBitmap::~CursorBitmap() { if (fd >= 0) close(fd); }

bool UserTable::publish_cursor(u64 pid, u64 handle, const std::shared_ptr<CursorBitmap>& image) {
    if (!offset(handle, UserShared::cursor_type) || view_->entries[u16(handle)].owner != pid ||
        view_->private_cursors[u16(handle)] != handle || cursors_.contains(handle) || animations_.contains(handle)) return false;
    if (image->width > cursor_max_side || image->height > cursor_max_side ||
        image->x >= image->width || image->y >= image->height) return false;
    constexpr int required = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW;
    int seals = fcntl(image->fd, F_GET_SEALS);
    struct stat st{};
    if (seals < 0 || (seals & required) != required || fstat(image->fd, &st) < 0 ||
        st.st_size != off_t(image->width * image->height * 4)) return false;
    image->serial = next_cursor_++;
    cursors_.emplace(handle, image);
    return true;
}

bool UserTable::publish_animation(u64 pid, u64 handle, CursorSequence sequence) {
    if (!offset(handle, UserShared::cursor_type) || view_->entries[u16(handle)].owner != pid ||
        view_->private_cursors[u16(handle)] != handle || cursors_.contains(handle) || animations_.contains(handle)) return false;
    std::unordered_set<u64> seen;
    for (auto frame : sequence.frames) {
        auto image = cursor_bitmap(frame);
        if (!image || image->owned_frame || view_->entries[u16(frame)].owner != pid || !seen.insert(frame).second)
            return false;
    }
    auto animation = std::make_shared<CursorAnimation>();
    animation->steps.reserve(sequence.steps.size());
    u64 end = 0;
    for (auto step : sequence.steps) {
        if (step.frame >= sequence.frames.size()) return false;
        if (!step.jiffies) continue;
        end += step.jiffies;
        animation->steps.push_back({end, cursor_bitmap(sequence.frames[step.frame])});
    }
    if (!end) return false;
    // Transfer ownership only after the complete timeline has validated.
    for (auto frame : sequence.frames) cursors_.at(frame)->owned_frame = true;
    animation->frames = std::move(sequence.frames);
    animation->serial = next_cursor_++;
    animations_.emplace(handle, std::move(animation));
    return true;
}

bool UserTable::destroy_cursor(u64 pid, u64 handle) {
    if (!offset(handle, UserShared::cursor_type)) return false;
    u16 index = u16(handle);
    auto owner = view_->entries[index].owner;
    if (!owner) return true; // Stock images stay cached for the session.
    if (owner != pid) return false;
    if (auto image = cursor_bitmap(handle); image && image->owned_frame) return false;
    if (auto animation = cursor_animation(handle)) {
        for (auto frame : animation->frames) release(u16(frame));
    }
    release(index);
    return true;
}

u32 UserTable::create_menu(u64 pid, bool popup) {
    u32 handle = allocate();
    if (!handle) return 0;
    u16 index = static_cast<u16>(handle);
    auto& entry = view_->entries[index];
    auto& menu = view_->menus[index];
    menu.handle = handle;
    menu.self = offsetof(UserShared, menus) + index * sizeof(UserMenu);
    menu.flags = popup ? 1 : 0; // MNF_POPUP
    entry.owner = pid;
    entry.offset = offsetof(UserShared, menus) + index * sizeof(UserMenu);
    __atomic_store_n(&entry.state, (handle & 0xffff0000u) | UserShared::menu_type, __ATOMIC_RELEASE);
    return handle;
}

UserWindow& UserTable::window_at(u64 offset) {
    return view_->windows[(offset - window_offset(0)) / sizeof(UserWindow)];
}

// The foreign WND is a second entry point into the same list. Keep its
// outgoing links in sync, but link only primary WNDs into the tree.
void UserTable::set_link(UserWindow& w, u64 UserWindow::*field, u64 value) {
    w.*field = value;
    if (w.handle && w.handle != ~2ull) view_->foreign[static_cast<u16>(w.handle)].*field = value;
}

void UserTable::unlink_window(UserWindow& w) {
    if (w.previous) set_link(window_at(w.previous), &UserWindow::next, w.next);
    else set_link(window_at(w.parent), &UserWindow::child, w.next);
    if (w.next) set_link(window_at(w.next), &UserWindow::previous, w.previous);
}

UserWindow::Rect UserTable::screen_rect(u64 hwnd) {
    return window_at(offset(hwnd, UserShared::window_type)).window;
}

void UserTable::reorder_window(u64 hwnd, u64 previous) {
    auto& w = window_at(offset(hwnd, UserShared::window_type));
    auto prev = offset(previous, UserShared::window_type);
    if (prev == w.previous) return;
    unlink_window(w);
    auto& anchor = window_at(prev ? prev : w.parent);
    auto field = prev ? &UserWindow::next : &UserWindow::child;
    set_link(w, &UserWindow::previous, prev);
    set_link(w, &UserWindow::next, anchor.*field);
    if (w.next) set_link(window_at(w.next), &UserWindow::previous, w.self);
    set_link(anchor, field, w.self);
}

void UserTable::populate(UserWindow& w, const WindowInfo& info) {
    u16 index = static_cast<u16>(w.handle);
    u64 parent = info.parent == ~2ull ? window_offset(UserShared::capacity)
                                     : offset(info.parent, UserShared::window_type);
    if (!parent) parent = window_offset(0);
    if (parent != w.parent) {
        if (w.parent) unlink_window(w);
        auto& p = window_at(parent);
        w.parent = parent;
        w.previous = 0;
        w.next = p.child;
        if (w.next) set_link(window_at(w.next), &UserWindow::previous, w.self);
        set_link(p, &UserWindow::child, w.self);
    }
    w.owner = offset(info.owner, UserShared::window_type);
    w.style = info.style;
    w.exstyle = info.exstyle;
    // USER32 reads this handle directly for GetWindowRgn and GetWindowRgnBox.
    w.shape = info.shaped ? (0x80000000u | info.hwnd) : 0;
    w.instance = info.instance;
    if (w.fnid == 0x2a1 || w.fnid == 0x2a8) {
        // Button and Static paint from tagWND.strName, not WM_GETTEXT.
        auto& caption = view_->captions[index];
        auto count = info.title.copy(caption, std::size(caption) - 1);
        caption[count] = 0;
        w.title = offsetof(UserShared, captions) + index * sizeof(caption);
        w.title_capacity = sizeof(caption);
        w.title_bytes = count * sizeof(char16_t);
    }
    w.userdata = info.userdata;
    w.proc = info.proc;
    w.state = (w.state & 0x10000) | (info.proc ? 0 : server_proc);
    // USER32's window scrollbar callback tests tagWND.state, not style.
    if (w.style & vertical_scroll) w.state |= 2;
    if (w.style & horizontal_scroll) w.state |= 4;
    if ((w.state & 6) && !w.scroll) set_scroll(info.hwnd, 0, {0, 100, 0, 0});
    w.id = info.menu;
    w.menu = (info.style & 0xc0000000u) == 0x40000000u ? 0 : offset(info.menu, UserShared::menu_type);
    const auto& origin = window_at(parent).client;
    const auto frame = frame_insets(info);
    const u32 x = u32(origin.left) + info.x, y = u32(origin.top) + info.y;
    w.window = {i32(x), i32(y), i32(x + info.width), i32(y + info.height)};
    const u32 cx = x + frame.left, cy = y + frame.top;
    w.client = {i32(cx), i32(cy), i32(cx + std::max(0, info.width - frame.left - frame.right)),
                i32(cy + std::max(0, info.height - frame.top - frame.bottom))};

    auto& foreign = view_->foreign[index];
    foreign.parent = w.parent;
    foreign.previous = w.previous;
    foreign.next = w.next;
    foreign.owner = w.owner;
    foreign.style = w.style;
    foreign.exstyle = w.exstyle;
    foreign.instance = w.instance;
    foreign.userdata = w.userdata;
    foreign.id = w.id;
    foreign.menu = w.menu;
    foreign.window = w.window;
    foreign.client = w.client;
}

u32 UserTable::create_window(const WindowInfo& info, u32 extra, u64 client_extra) {
    if (!info.pid || !info.tid || info.pid > 0xffffffffu || info.tid > 0xffffffffu) return 0;
    u32 handle = allocate();
    if (!handle) return 0;
    u16 index = static_cast<u16>(handle);
    auto& entry = view_->entries[index];
    auto& w = view_->windows[index];
    w.handle = handle;
    w.self = window_offset(index);
    w.pid = static_cast<u32>(info.pid);
    w.tid = static_cast<u32>(info.tid);
    w.band = 1;
    w.dpi = w.effective_dpi = static_cast<u16>(info.dpi);
    w.monitor = view_->monitors[0].handle;
    w.dpi_context = info.dpi_context;
    w.extra = client_extra ? window_extra_size(extra) : extra;
    w.fnid = static_cast<u16>(info.fnid);
    w.cls = offsetof(UserShared, classes) + index * sizeof(UserWindowClass);
    auto& foreign = view_->foreign[index];
    foreign = w;
    foreign.self = offsetof(UserShared, foreign) + index * sizeof(UserWindow);
    foreign.state = server_proc;
    // USER32 activates this process-local handle on same-thread sends.
    w.activation_context = info.activation_context;
    w.client_extra = client_extra;
    auto& cls = view_->classes[index];
    cls.atom = static_cast<u16>(info.atom);
    cls.window_extra = info.window_extra;
    cls.class_extra = std::min<u32>(info.class_extra, sizeof(cls.class_data));
    cls.small_icon = info.class_small_icon;
    cls.background = info.class_background;
    cls.menu_name = info.class_menu;
    cls.fnid = w.fnid;
    cls.style = info.class_style;
    cls.module = info.class_instance;
    cls.proc = info.proc;
    populate(w, info);
    // GetWindowThreadProcessId compares this with GetCurrentThreadId. It
    // deliberately differs from TEB.Win32ThreadInfo so SendMessage and
    // extra-byte reads use NtUserMessageCall, not client-only pointers.
    entry.owner = info.tid;
    entry.offset = w.self;
    // Only the owning process may resolve a WND directly. Foreign callers
    // must still go through NtUserMapDesktopObject for the server-proc view.
    entry.desktop = info.pid;
    __atomic_store_n(&entry.state, (handle & 0xffff0000u) | UserShared::window_type, __ATOMIC_RELEASE);
    return handle;
}

u32 UserTable::get_call_proc(const WindowInfo& window) {
    auto& head = callproc_heads_[window.hwnd];
    for (u16 i = head; i; i = view_->callprocs[i].next) {
        auto& saved = view_->callprocs[i];
        if (saved.proc == window.proc) return 0xffff0000u | i;
    }
    auto handle = allocate();
    if (!handle) return 0;
    u16 index = u16(handle);
    auto& entry = view_->entries[index];
    view_->callprocs[index] = {handle, window.hwnd, window.proc, head};
    head = index;
    entry.owner = window.tid;
    entry.desktop = window.pid;
    entry.offset = offsetof(UserShared, callprocs) + index * sizeof(UserCallProc);
    __atomic_store_n(&entry.state, (handle & 0xffff0000u) | UserShared::callproc_type, __ATOMIC_RELEASE);
    return 0xffff0000u | index;
}

u64 UserTable::resolve_call_proc(u64 hwnd, u16 index) const {
    auto& saved = view_->callprocs[index];
    return saved.hwnd == hwnd && offset(saved.handle, UserShared::callproc_type) ? saved.proc : 0;
}

void UserTable::update_window(const WindowInfo& info) {
    auto at = offset(info.hwnd, UserShared::window_type);
    if (at && window_at(at).pid == info.pid) populate(window_at(at), info);
}

bool UserTable::destroy_window(u64 pid, u64 hwnd) {
    auto at = offset(hwnd, UserShared::window_type);
    if (!at || window_at(at).pid != pid) return false;
    release(static_cast<u16>(hwnd));
    return true;
}

void UserTable::release(u16 index) {
    auto& entry = view_->entries[index];
    auto type = entry.state & 0xff;
    __atomic_store_n(&entry.state, entry.state & 0xffff0000u, __ATOMIC_SEQ_CST);
    entry.owner = 0;
    entry.desktop = 0;
    entry.offset = free_;
    free_ = index;
    if (type == UserShared::window_type) {
        auto head = callproc_heads_.extract(view_->windows[index].handle);
        if (head) {
            for (u16 i = head.mapped(); i;) {
                auto next = view_->callprocs[i].next;
                release(i);
                i = next;
            }
        }
        if (view_->foreground == view_->windows[index].handle) set_foreground(0);
        // WindowStore tears down children and owned windows first.
        unlink_window(view_->windows[index]);
        view_->windows[index] = {};
        view_->foreign[index] = {};
        view_->classes[index] = {};
    } else if (type == UserShared::callproc_type) {
        view_->callprocs[index] = {};
    } else if (type == UserShared::cursor_type) {
        cursors_.erase(view_->private_cursors[index]);
        animations_.erase(view_->private_cursors[index]);
        view_->private_cursors[index] = 0;
    } else if (type == UserShared::menu_type) {
        menu_parents_.erase(view_->menus[index].handle);
        auto items = view_->menus[index].items;
        if (items) used_blocks_[(items - offsetof(UserShared, menu_blocks)) / sizeof(MenuBlock)] = false;
        view_->menus[index] = {};
    }
}

bool UserTable::destroy_menu(u64 pid, u64 handle) {
    u16 index = static_cast<u16>(handle);
    auto& entry = view_->entries[index];
    if (entry.owner != pid || !offset(handle, UserShared::menu_type)) return false;
    auto& m = view_->menus[index];
    if (menu_parents_.contains(handle)) return false;
    auto items = reinterpret_cast<UserMenuItem*>(reinterpret_cast<u8*>(view_) + m.items);
    for (u32 i = 0; i < m.count; ++i) {
        if (!items[i].submenu) continue;
        auto sub = reinterpret_cast<UserMenu*>(reinterpret_cast<u8*>(view_) + items[i].submenu);
        menu_parents_.erase(sub->handle);
        destroy_menu(pid, sub->handle);
    }
    release(index);
    return true;
}

void UserTable::release_process(u64 pid) {
    for (u32 i = 1; i < next_; ++i) {
        auto& entry = view_->entries[i];
        auto type = entry.state & 0xff;
        if (type == UserShared::window_type) {
            if (view_->windows[i].pid == pid) release(static_cast<u16>(i));
        } else if ((type == UserShared::menu_type || type == UserShared::cursor_type) && entry.owner == pid) {
            release(static_cast<u16>(i));
        }
    }
}

}  // namespace nt::server
