#pragma once
#include "display.hpp"
#include <cerrno>
#include <cstring>
#include <deque>
#include <map>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace nt {
// Frame serials identify immutable bitmaps. Reuse native cursor resources
// across loops, but retain only the selected animation and bound large sets.
template<class Frame> struct CursorFrames {
    CursorFrames() = default;
    CursorFrames(const CursorFrames&) = delete;
    CursorFrames& operator=(const CursorFrames&) = delete;
    Frame still;
    Frame* current = &still;
    std::map<u64, Frame> frames;
    u64 animation{};
    size_t pixels{};

    void clear() {
        current = &still;
        still.clear();
        frames.clear();
        animation = pixels = 0;
    }

    template<class Host> bool select(Host* host, const DisplayPacket& p, int fd) {
        if (animation != p.lp) clear();
        auto count = size_t(p.width) * p.height;
        if (p.lp && !frames.contains(p.wp) && (frames.size() >= 128 || pixels + count > 4 * 1024 * 1024)) clear();
        animation = p.lp;
        if (!animation) return still.load(host, p, fd);
        auto [it, inserted] = frames.try_emplace(p.wp);
        if (inserted) pixels += count;
        if (!it->second.load(host, p, fd)) return false;
        current = &it->second;
        return true;
    }
};

inline constexpr int channel = 3;
inline std::deque<DisplayPacket> outgoing;
inline bool flush_events() {
    while (!outgoing.empty()) {
        auto n = send(channel, &outgoing.front(), sizeof(DisplayPacket), MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EAGAIN) break;
        if (n != sizeof(DisplayPacket)) return false;
        outgoing.pop_front();
    }
    return true;
}
template<class F> bool receive_packet(F handle) {
        DisplayPacket p{};
        iovec io{&p, sizeof(p)};
        alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))];
        msghdr msg{};
        msg.msg_iov = &io;
        msg.msg_iovlen = 1;
        msg.msg_control = control;
        msg.msg_controllen = sizeof(control);
        auto n = recvmsg(channel, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        if (n < 0) return errno == EINTR || errno == EAGAIN;
        int fd = -1;
        bool valid = n == sizeof(p) && !(msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC));
        for (auto c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
            if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) continue;
            auto fds = reinterpret_cast<int*>(CMSG_DATA(c));
            size_t count = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
            for (size_t i = 0; i < count; ++i) {
                if (fd == -1) fd = fds[i];
                else { close(fds[i]); valid = false; }
            }
        }
        bool bitmap = p.kind == DisplayPacket::Cursor && (p.flags & DisplayPacket::BitmapCursor);
        valid = valid && ((fd >= 0) == (p.kind == DisplayPacket::Pixels || bitmap));
    if (valid && p.kind == DisplayPacket::Clipboard && !p.hwnd) handle(p, fd);
    else if (valid && p.hwnd && p.hwnd != p.owner) {
        p.title[sizeof(p.title) - 1] = p.app[sizeof(p.app) - 1] = 0;
        handle(p, fd);
    }
    if (fd >= 0) close(fd);
    return valid;
}
} // namespace nt
