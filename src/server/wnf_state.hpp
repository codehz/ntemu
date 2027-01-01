#pragma once

#include "nt.hpp"
#include <map>
#include <vector>

namespace nt::server {

struct WnfState {
    struct Subscription {
        u64 id = 0;
        u32 mask = 0, acknowledged = 0, delivered = 0;
        bool in_flight = false;
        int event = -1;
        ~Subscription();
        bool pending(u32 stamp) const { return (mask & 1) && !in_flight && acknowledged != stamp; }
        void signal(u32 stamp) const;
    };
    struct Name {
        u64 owner = 0;
        bool projected = false;
        u32 maximum = 0, stamp = 0;
        std::vector<u8> security, data;
        std::map<u64, Subscription> subscribers; // pid -> one coalescing delivery slot
    };
    u32 next = 1;
    std::map<u64, Name> names;
    void detach(u64 pid);
};

} // namespace nt::server
