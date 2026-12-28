#include "server_internal.hpp"
#include <algorithm>

namespace nt::server {
WindowReply Presentation::clip(NtSession& session, Conn& conn, const WindowRequest& req) {
    WindowReply r;
    auto thread = clipboard_thread.lock();
    if (thread && thread->exited) thread.reset();
    auto hwnd = req.window.hwnd;
    auto it = std::find_if(clipboard.begin(), clipboard.end(), [&](const ClipData& d) {
        return d.format == req.value;
    });
    switch (req.index) {
    case ClipOpen:
        if (hwnd && !session.windows.on_desktop(hwnd, conn.thread->desktop)) r.error = 1400;
        else if (thread && (thread != conn.thread || hwnd != clipboard_window)) r.error = 5;
        else {
            clipboard_thread = conn.thread;
            clipboard_window = hwnd;
            r.value = 1;
        }
        return r;
    case ClipWindow: r.value = thread ? clipboard_window : 0; return r;
    case ClipOwner: r.value = session.windows.get(clipboard_owner) ? clipboard_owner : 0; return r;
    case ClipSequence: r.value = clipboard_sequence; return r;
    case ClipAvailable: r.value = it != clipboard.end(); return r;
    case ClipCount: r.value = clipboard.size(); return r;
    }
    if (thread != conn.thread) {
        r.error = 1418;
        return r;
    }
    r.value = 1;
    switch (req.index) {
    case ClipClose: clipboard_thread.reset(); break;
    case ClipEmpty:
        clipboard.clear();
        clipboard_owner = clipboard_window;
        ++clipboard_sequence;
        break;
    case ClipEnum:
        if (!req.value) it = clipboard.begin();
        else if (it != clipboard.end()) ++it;
        r.value = it == clipboard.end() ? 0 : it->format;
        break;
    case ClipSet:
        if (!req.value || req.window.title.empty()) r.error = 87;
        else {
            ClipData data{u32(req.value), ++clipboard_sequence, req.window.title};
            if (it != clipboard.end()) *it = std::move(data);
            else clipboard.push_back(std::move(data));
        }
        break;
    case ClipGet:
        if (it == clipboard.end()) r.value = 0;
        else {
            r.value = it->serial;
            r.window.title = it->bytes;
        }
        break;
    default: r.error = 87;
    }
    return r;
}
}  // namespace nt::server
