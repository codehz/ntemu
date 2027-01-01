#pragma once

#include "etw.hpp"
#include "object.hpp"
#include <deque>
#include <map>

namespace nt::server {

struct TraceState {
    struct Provider { u64 owner; u32 registration; etw::Guid guid; };
    struct Inbox {
        // Keep the registered event alive independently of the guest handle slot.
        std::shared_ptr<Event> event;
        std::deque<etw::Enable> pending;
    };
    struct Session {
        u64 owner;
        etw::Guid guid;
        std::u16string name;
        std::map<etw::Guid, etw::Enable> enabled;
        int consumer = -1;
        u32 clock, buffer_kb, minimum, maximum, mode, flush;
        // Startup events arrive before SCM starts the real-time reader.
        std::vector<std::vector<u8>> pending;
        size_t pending_bytes = 0;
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
