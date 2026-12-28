#pragma once
#include <algorithm>
#include <chrono>
#include <vector>

#include "protocol.hpp"

namespace nt::server {

class UserTimers {
    using Clock = std::chrono::steady_clock;
    using Time = Clock::time_point;
    static constexpr u32 wm_timer = 0x113, qs_timer = 0x10;

    struct Timer {
        PostedMessage msg;
        std::chrono::milliseconds period;
        Time deadline;
        bool due;
    };
    std::vector<Timer> timers;
    u64 next_id = 1;

    auto find(u64 hwnd, u64 id) {
        return std::find_if(timers.begin(), timers.end(), [&](const Timer& t) {
            return t.msg.hwnd == hwnd && t.msg.wparam == id;
        });
    }

public:
    u64 set(u64 hwnd, u64 id, u32 ms, u64 proc) {
        auto it = find(hwnd, id);
        if (it == timers.end()) {
            if (timers.size() >= 10000) return 0;
            // Thread IDs are caller-supplied only when replacing a live timer.
            if (!hwnd) {
                do { id = next_id++; } while (!id || find(0, id) != timers.end());
            }
            timers.emplace_back();
            it = timers.end() - 1;
        }
        const auto period = std::chrono::milliseconds(std::clamp(ms, 10u, 0x7fffffffu));
        *it = {{wm_timer, 0, id, proc, hwnd}, period, Clock::now() + period, false};
        // A window can use ID zero, but SetTimer must still report success.
        return id ? id : 1;
    }

    bool kill(u64 hwnd, u64 id) {
        auto it = find(hwnd, id);
        if (it == timers.end()) return false;
        timers.erase(it);
        return true;
    }

    void destroy(u64 hwnd) {
        std::erase_if(timers, [hwnd](const Timer& t) { return t.msg.hwnd == hwnd; });
    }

    bool expire(Time now, Time& next_wake) {
        bool changed = false;
        for (auto& t : timers) {
            if (t.due) continue;
            if (t.deadline > now) {
                next_wake = std::min(next_wake, t.deadline);
                continue;
            }
            t.due = true;
            t.msg.time = static_cast<u32>(std::chrono::duration_cast<std::chrono::milliseconds>(
                now.time_since_epoch()).count());
            changed = true;
        }
        return changed;
    }

    bool ready() const {
        return std::any_of(timers.begin(), timers.end(), [](const Timer& t) { return t.due; });
    }

    bool take(const QueueRequest& r, PostedMessage& msg) {
        const auto categories = r.flags >> 16;
        if (categories && !(categories & qs_timer)) return false;
        if ((r.first || r.last) && (wm_timer < r.first || wm_timer > r.last)) return false;
        Timer* oldest = nullptr;
        for (auto& t : timers) {
            if (!t.due) continue;
            const auto hwnd = r.msg.hwnd;
            if (hwnd && (hwnd == UINT64_MAX ? t.msg.hwnd != 0 : t.msg.hwnd != hwnd)) continue;
            if (!oldest || t.deadline < oldest->deadline) oldest = &t;
        }
        if (!oldest) return false;
        msg = oldest->msg;
        // Keep one stable notification across peeks, never replay missed ticks.
        if (r.op == QueueOp::Get || (r.flags & 1)) {
            oldest->due = false;
            oldest->deadline = Clock::now() + oldest->period;
        }
        return true;
    }
};

}  // namespace nt::server
