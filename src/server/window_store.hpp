#pragma once
#include <list>
#include <map>
#include <memory>
#include "window.hpp"

namespace nt {
struct Object;

namespace server {
class UserTable;

class WindowStore {
public:
    WindowReply request(const WindowRequest&, UserTable&, u64 pid, u64 tid,
                        const std::shared_ptr<Object>& desktop);
    void release_thread(UserTable&, u64 tid);
    bool owns_windows(u64 tid) const;

private:
    using Order = std::list<u64>;
    struct Node {
        WindowInfo info;
        std::shared_ptr<Object> desktop;
        Order children, owned;
        Order::iterator position, owner_position;
        std::map<u32, u64> properties;
        std::vector<u8> extra;
    };
    std::map<u64, Node> nodes_;
    std::map<std::u16string, u32> atoms_;
    Order roots_, messages_;
    Order& siblings(u64 parent);
    void destroy(UserTable&, u64 hwnd);
};

}  // namespace server
}  // namespace nt
