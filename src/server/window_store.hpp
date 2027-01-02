#pragma once
#include <list>
#include <map>
#include <memory>
#include "window.hpp"
#include "atom_table.hpp"

namespace nt {
struct Object;

namespace server {
class UserTable;

struct WindowChanges {
    struct Target { u64 hwnd, tid; };
    std::vector<Target> destroyed, cancel_paint;
    bool created = false, position = false, style = false, parent = false, visibility = false;
    bool appearance = false, stack = false, was_disabled = false;
    WindowInfo exposed{}; // Old child bounds only, never title or region data.
};

class WindowStore {
public:
    AtomTable atoms;
    WindowReply request(const WindowRequest&, UserTable&, u64 pid, u64 tid,
                        const std::shared_ptr<Object>& desktop, WindowChanges* changes = nullptr);
    void release_thread(UserTable&, u64 tid);
    bool owns_windows(u64 tid) const;
    const WindowInfo* get(u64 hwnd) const;
    void set_drop_target(u64 hwnd, bool registered);
    const WindowInfo* drop_target(u64 hwnd) const;
    u64 queue_drop(u64 hwnd, std::u16string uris);
    std::vector<u64> set_dpi(UserTable&, u64 hwnd, u32 dpi, u32 monitor);
    bool paints_before(u64 hwnd, u64 other) const;
    u64 paint_root(const WindowInfo& w) const;
    bool on_desktop(u64 hwnd, const std::shared_ptr<Object>& desktop) const;
    bool dirty_tree(const UserTable&, u64 hwnd) const;
    void refresh_menu_rows(UserTable&, u64 menu);
    WindowPlacement placement(const WindowInfo& w) const;

private:
    using Order = std::list<u64>;
    struct Node {
        WindowInfo info;
        struct Placement {
            i32 x, y, width, height;
            u32 dpi;
            i32 min_x = -1, min_y = -1, max_x = -1, max_y = -1;
            bool restore_maximized = false;

            void remember(const WindowInfo& w);
            void update(const WindowInfo& w, u32 old_style, const WindowPlacement* requested);
            WindowPlacement snapshot(const WindowInfo& w) const;
        } placement{};
        std::shared_ptr<Object> desktop;
        Order children, owned;
        Order::iterator position, owner_position;
        std::map<u32, u64> properties;
        std::vector<u8> extra;
        bool registered_drop_target = false;
        std::map<u64, std::u16string> drops;
    };
    std::map<u64, Node> nodes_;
    u64 next_drop_ = 0;
    Order roots_, messages_;
    Order& siblings(u64 parent);
    void update_descendants(UserTable&, const Node&, WindowChanges* hiding = nullptr);
    void destroy(UserTable&, u64 hwnd, WindowChanges* changes = nullptr);
};

}  // namespace server
}  // namespace nt
