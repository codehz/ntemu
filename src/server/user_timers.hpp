#pragma once
#include <algorithm>
#include <chrono>
#include <vector>

#include "protocol.hpp"

namespace nt::server {

class UserTimers {
    using Clock = std::chrono::steady_clock;
    using Time = Clock::time_point;

    struct Timer {
        PostedMessage msg;
        std::chrono::milliseconds period;
        Time deadline;
        bool due;
        bool peeked = false;
    };
    std::vector<Timer> timers;
    u64 next_id = 1;

    auto find(u32 message, u64 hwnd, u64 id) {
        return std::find_if(timers.begin(), timers.end(), [&](const Timer& t) {
            return t.msg.message == message && t.msg.hwnd == hwnd && t.msg.wparam == id;
        });
    }

public:
    u64 set(u32 message, u64 hwnd, u64 id, u32 ms, u64 proc) {
        auto it = find(message, hwnd, id);
        if (it == timers.end()) {
            if (timers.size() >= 10000) return 0;
            // Thread IDs are caller-supplied only when replacing a live timer.
            if (!hwnd) {
                do { id = next_id++; } while (!id || find(message, 0, id) != timers.end());
            }
            timers.emplace_back();
            it = timers.end() - 1;
        }
        const auto period = std::chrono::milliseconds(std::clamp(ms, 10u, 0x7fffffffu));
        *it = {{message, 0, id, proc, hwnd}, period, Clock::now() + period, false};
        // A window can use ID zero, but SetTimer must still report success.
        return id ? id : 1;
    }

    bool kill(u32 message, u64 hwnd, u64 id) {
        auto it = find(message, hwnd, id);
        if (it == timers.end()) return false;
        timers.erase(it);
        return true;
    }

    void destroy(u64 hwnd) {
        std::erase_if(timers, [hwnd](const Timer& t) { return t.msg.hwnd == hwnd; });
    }

    void expire(Time now, Time& next_wake, const auto& notify) {
        for (auto& t : timers) {
            if (t.due) continue;
            if (t.deadline > now) {
                next_wake = std::min(next_wake, t.deadline);
                continue;
            }
            t.due = true;
            t.msg.time = static_cast<u32>(std::chrono::duration_cast<std::chrono::milliseconds>(
                now.time_since_epoch()).count());
            notify(t.msg.message);
        }
    }

    bool ready() const {
        return std::any_of(timers.begin(), timers.end(), [](const Timer& t) { return t.due; });
    }

    bool take(const QueueRequest& r, PostedMessage& msg, const auto& accepts, const auto& stamp) {
        Timer* oldest = nullptr;
        for (auto& t : timers) {
            if (!t.due || !accepts(t.msg)) continue;
            if (!oldest || t.deadline < oldest->deadline) oldest = &t;
        }
        if (!oldest) return false;
        // WM_TIMER is synthesized on demand. PM_NOREMOVE must freeze its
        // screen point just like its timestamp until this tick is removed.
        if (!oldest->peeked) stamp(oldest->msg);
        oldest->peeked = r.op == QueueOp::Peek && !(r.flags & 1);
        msg = oldest->msg;
        // Keep one stable notification across peeks, never replay missed ticks.
        if (!oldest->peeked) {
            oldest->due = false;
            oldest->deadline = Clock::now() + oldest->period;
        }
        return true;
    }
};

}  // namespace nt::server
