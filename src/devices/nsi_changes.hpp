#pragma once
#include "nt.hpp"
#include <array>
#include <map>
#include <set>
#include <vector>

namespace nt {
struct NsiTable {
    std::array<u32, 6> module;
    u32 table;
    auto operator<=>(const NsiTable&) const = default;
};
static_assert(sizeof(NsiTable) == 28);

namespace server {
struct Server;
// One route socket per kernel. The last close of a registration's pipe
// removes it even when the Windows worker exits without deregistering.
class NsiChanges {
    using Keys = std::set<std::vector<u8>>;
    struct Subscription {
        u64 listener;
        NsiTable table;
        auto operator<=>(const Subscription&) const = default;
    };
    struct Snapshot { u32 count = 0; Keys keys; };
    std::map<Subscription, Snapshot> snapshots;
    std::map<int, Subscription> watches;
    int routes = -1;
    static bool snapshot(const NsiTable& table, Keys& keys);
public:
    NTSTATUS subscribe(Server& server, u64 listener, const NsiTable& table, int& fd);
    bool dispatch(Server& server, int fd);
};
}
}
