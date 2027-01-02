#pragma once
#include "display.hpp"
#include "server_state.hpp"
#include <deque>
#include "host_supervisor.hpp"

namespace nt::server {
struct Server;
struct Presentation;
struct SessionUser {
    Server& srv;
    NtSession& s;
    Presentation& display;
    WindowReply request(Conn&, const WindowRequest&);
    void scale(const WindowInfo&, u32 dpi, u32 monitor, bool reproject);
};

struct Presentation {
    int socket = -1;
    ~Presentation();
    bool await_output(Server&, NtSession&, Conn&);
    friend struct SessionUser;
    void surface(Server&, NtSession&, Conn&, BufIn&);
    bool begin_paint(NtSession&, const WindowInfo&, const PostedMessage&, bool damage, u64& cookie, bool& full);
    void dispatch(Server&, NtSession&, u32 events);
    void collect(Server&, NtSession&, Clock::time_point& wake);
    void stamp_cursor(const NtSession&, PostedMessage&) const;
    void record_pointer_target(const PostedMessage& msg);

private:
    WindowReply host_request(Server&, NtSession&, Conn&, const WindowRequest&);
    void remove_view(Server&, NtSession&, u64 hwnd);
    static bool projectable(Server&, NtSession&, const WindowInfo&);
    struct Geometry {
        i32 x, y, width, height;
        bool move;
    };
    struct View {
        bool ready = false, visible = false, mapped = false;
        u64 projection = 0, revision = 0;
        u64 tid = 0, generation = 0;
        u64 saved_focus = 0;
        u64 menu_parent = 0; // Host anchor, not necessarily the notification HWND.
        bool saved_active = false;
        int fd = -1;
        i32 width = 0, height = 0;
        u32 render_dpi = 96;
        bool resizing = false, maximized = false, minimized = false;
        bool caption_alpha = false, layered_alpha = false;
        WindowRole role{};
        FrameMode requested{}, painted_mode{};
        u32 frame_style{}, frame_exstyle{}, frame_color{};
        struct Paint { u64 hwnd; bool damage; };
        std::map<u64, Paint> paints;
        bool client_ready = false, frame_ready = false, painted = false;
        Geometry latest{};
        Clock::time_point resize_deadline{};
        ~View() { if (fd >= 0) ::close(fd); }
    };
    std::map<u64, View> views;
    void collect_resize(Server&, NtSession&, const WindowInfo&, View&);
    std::map<u64, DisplayPacket> outputs;
    std::map<u64, u64> output_for;
    std::map<int, u64> output_waiters; // connection fd -> serial
    u64 focus = 0, capture = 0, capture_surface = 0, active = 0;
    bool capture_menu_bar = false;
    bool ole_capture = false;
    struct { u64 target; i32 x, y; } drag_hit{};
    i32 cursor_x = 0, cursor_y = 0;
    u32 cursor_dpi = 96;
    bool cursor_outside = false; // Wayland leave has no global coordinates.
    struct PointerTarget {
        u64 hwnd = 0;
        bool nonclient = false;
        bool operator==(const PointerTarget&) const = default;
    } pointer, leave_target;
    int cursor_hit = 0;
    bool cursor_override = false;
    struct CursorProjection {
        u64 projection = 0;
        u32 shape = 32512;
        bool override_edges = false;
        u64 bitmap = 0;
        u32 render_dpi = 0;
        bool operator==(const CursorProjection&) const = default;
    } shown_cursor;
    Clock::time_point cursor_deadline = Clock::time_point::max();
    void update_cursor(Server&, NtSession&);
    void check_leave(NtSession&);
    void point_at(Server&, NtSession&, u64 hwnd, int hit);
    WindowReply track_mouse(NtSession&, Conn&, const WindowRequest&);
    struct Click {
        u64 hwnd;
        u32 message, button, tick;
        i32 hit, x, y;
    } click{};
    u8 keys[256]{};
    struct Caret {
        u64 hwnd;
        i32 width, height, x = 0, y = 0, hidden = 1;
        u32 mask;
        Clock::time_point epoch;
    };
    std::map<u64, Caret> carets;
    u32 blink_ms = 530;
    u64 caret_view = 0;
    WindowRect caret_rect{};
    u32 caret_mask = 0;
    WindowReply caret(NtSession&, Conn&, const WindowRequest&);
    void collect_caret(Server&, NtSession&, Clock::time_point&);
    std::weak_ptr<Thread> clipboard_thread;
    u64 clipboard_window = 0, clipboard_owner = 0;
    u32 clipboard_sequence = 0;
    struct ClipData {
        u32 format, serial;
        std::u16string bytes;
        bool rendering = false;
    };
    std::vector<ClipData> clipboard;
    bool clip_connected = false, clip_exported = false;
    bool clip_dirty = false, clip_pending = false, clip_shared = false;
    u64 clip_revision = 0;
    std::u16string clip_buffer;
    void collect_clipboard(Server&);
    void host_clipboard(const DisplayPacket&);
    WindowReply clip(NtSession&, Conn&, const WindowRequest&);
    u64 next_generation = 1;
    HostSupervisor host;
    Clock::time_point retry{};
    struct PendingPacket {
        DisplayPacket packet;
        std::shared_ptr<const CursorBitmap> bitmap;
    };
    std::deque<PendingPacket> pending;
    void start(Server&);
    void disconnect(Server&);
    void flush(Server&);
    void send(Server&, DisplayPacket, std::shared_ptr<const CursorBitmap> bitmap = {});
    void update(Server&, NtSession&, const WindowInfo&, View&, bool from_host = false);
    void configure(Server&, NtSession&, const WindowInfo&, View&, Geometry, u32 style);
    void post(NtSession&, u64 hwnd, u32 message, u64 wp = 0, u64 lp = 0);
    WindowReply input(Server&, NtSession&, Conn&, const WindowRequest&);
    void set_active(NtSession&, u64 hwnd);
    void change_capture(Server&, NtSession&, u64 next);
    void cancel_menu(Server&, NtSession&, u64 owner);
    void reconcile_input(Server&, NtSession&, Conn&, u64 hwnd, bool was_disabled);
    WindowReply monitor(NtSession&, const WindowRequest&);
    void event(Server&, NtSession&, const DisplayPacket&);
    void lost(Server&, NtSession&, u64 hwnd);
};
}  // namespace nt::server
