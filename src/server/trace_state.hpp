#pragma once

#include "etw.hpp"
#include <deque>
#include <map>

namespace nt::server {

struct TraceState {
    struct Provider { u64 owner; u32 registration; etw::Guid guid; };
    struct Inbox {
        int event = -1;
        std::deque<etw::Enable> pending;
        ~Inbox();
    };
    struct Session {
        u64 owner;
        etw::Guid guid;
        std::u16string name;
        std::map<etw::Guid, etw::Enable> enabled;
        int consumer = -1;
        u32 clock, buffer_kb, minimum, maximum, mode, flush;
    };
    u64 next_provider = 1;
    std::map<u64, Provider> providers;
    std::map<u64, Inbox> inboxes;
    void stop(u32 id);
    void update(const etw::Guid& guid);
    etw::Enable settings(const Provider& provider) const;
    ~TraceState();
    std::map<u32, Session> sessions;
    void detach(u64 pid);
};

} // namespace nt::server
