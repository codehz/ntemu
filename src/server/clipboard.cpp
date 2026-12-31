#include "server_internal.hpp"
#include <algorithm>

namespace nt::server {
namespace {
constexpr u32 ansi_text = 1, oem_text = 7, unicode_text = 13;
}

void Presentation::host_clipboard(const DisplayPacket& p) {
    if (p.flags == 1) {
        clip_connected = clipboard_enabled(p.message == 1);
        // Restore a lost guest selection, never claim a host import or
        // overwrite a new external owner after display reconnection.
        if (clip_connected && clip_exported && !p.owner) clip_dirty = true;
        return;
    }
    if (!clip_connected || p.revision != clip_revision || clip_dirty) return;
    clip_pending = clipboard_receive(p, clip_buffer);
}

// Commit at close (including an abandoned open). A guest write wins over
// conversions started before publication; reads never trigger publication.
void Presentation::collect_clipboard(Server& srv) {
    if (!clip_connected || (!clip_dirty && !clip_pending)) return;
    if (auto thread = clipboard_thread.lock(); thread && !thread->exited) return;
    clip_pending = false;
    if (clip_dirty) {
        clip_dirty = false;
        std::u16string_view text;
        for (auto& d : clipboard) {
            if (d.format != unicode_text) continue;
            auto end = d.bytes.find(u'\0');
            if (end < clipboard_limit) text = {d.bytes.data(), end + 1};
            break;
        }
        clip_shared = !text.empty();
        clip_exported = clip_shared;
        clipboard_send(text, ++clip_revision, [&](const DisplayPacket& p) {
            if (pending.size() >= 1024) return disconnect(srv);
            if (socket >= 0) pending.push_back({p, {}});
        });
        if (socket >= 0) flush(srv);
        return;
    }
    clip_exported = false;
    if (clip_buffer.empty() && !clip_shared) return;
    if (!clipboard_owner && clipboard.size() == 1 && clipboard.front().format == unicode_text &&
        clipboard.front().bytes == clip_buffer) return;
    clipboard_owner = 0;
    clipboard.clear();
    ++clipboard_sequence;
    clip_shared = !clip_buffer.empty();
    if (clip_shared) clipboard.push_back({unicode_text, clipboard_sequence, std::move(clip_buffer)});
}

WindowReply Presentation::clip(NtSession& session, Conn& conn, const WindowRequest& req) {
    WindowReply r;
    auto thread = clipboard_thread.lock();
    if (thread && thread->exited) thread.reset();
    // Empty payloads advertise delayed formats. They expire with their owner;
    // already rendered payloads remain available after the owner exits.
    if (clipboard_owner && !session.windows.get(clipboard_owner)) {
        clipboard_owner = 0;
        if (std::erase_if(clipboard, [](const ClipData& d) { return d.bytes.empty(); }))
            ++clipboard_sequence;
    }
    auto hwnd = req.window.hwnd;
    auto find = [&](u32 format) {
        return std::find_if(clipboard.begin(), clipboard.end(), [&](const ClipData& d) {
            return d.format == format;
        });
    };
    switch (req.index) {
    case ClipOpen:
        if (!thread) for (auto& data : clipboard) data.rendering = false;
        if (hwnd && !session.windows.on_desktop(hwnd, conn.thread->desktop)) r.error = 1400;
        else if (thread && (thread != conn.thread || hwnd != clipboard_window)) r.error = 5;
        else {
            clipboard_thread = conn.thread;
            clipboard_window = hwnd;
            r.value = 1;
        }
        return r;
    case ClipWindow: r.value = thread ? clipboard_window : 0; return r;
    case ClipOwner: r.value = clipboard_owner; return r;
    case ClipSequence: r.value = clipboard_sequence; return r;
    case ClipAvailable:
        r.value = find(req.value) != clipboard.end() ||
                  ((req.value == ansi_text || req.value == oem_text) && find(unicode_text) != clipboard.end());
        return r;
    case ClipCount:
        r.value = clipboard.size();
        if (find(unicode_text) != clipboard.end()) {
            r.value += find(ansi_text) == clipboard.end();
            r.value += find(oem_text) == clipboard.end();
        }
        return r;
    }
    // WM_RENDERFORMAT runs on the owner thread while a reader holds the open.
    bool rendering = false;
    if (thread && req.index == ClipSet && !req.window.title.empty() && clipboard_owner) {
        auto it = find(req.value);
        rendering = it != clipboard.end() && it->rendering &&
                    session.windows.get(clipboard_owner)->tid == conn.tid;
    }
    if (thread != conn.thread && !rendering) {
        r.error = 1418;
        return r;
    }
    r.value = 1;
    switch (req.index) {
    case ClipClose: clipboard_thread.reset(); break;
    case ClipEmpty:
        r.window.hwnd = clipboard_owner;
        clipboard.clear();
        clipboard_owner = clipboard_window;
        clip_dirty = true;
        ++clipboard_sequence;
        break;
    case ClipEnum: {
        // Append virtual formats after all explicit ones, without publishing them.
        bool next = !req.value;
        for (const auto& data : clipboard) {
            if (next) { r.value = data.format; return r; }
            next = data.format == req.value;
        }
        if (find(unicode_text) != clipboard.end()) {
            for (u32 format : {ansi_text, oem_text}) {
                if (find(format) != clipboard.end()) continue;
                if (next) { r.value = format; return r; }
                next = format == req.value;
            }
        }
        r.value = 0;
        break;
    }
    case ClipSet:
        if (!req.value || req.value > 0xffff || (req.window.title.empty() && !clipboard_owner)) r.error = 87;
        else {
            clip_dirty = true;
            ClipData data{u32(req.value), ++clipboard_sequence, req.window.title};
            auto it = find(req.value);
            if (it != clipboard.end()) *it = std::move(data);
            else clipboard.push_back(std::move(data));
        }
        break;
    case ClipGet: {
        auto it = find(req.value);
        if (it == clipboard.end() && (req.value == ansi_text || req.value == oem_text))
            it = find(unicode_text);
        if (it == clipboard.end()) r.value = 0;
        else if (it->bytes.empty()) {
            if (it->rendering) { r.value = 0; return r; }
            it->rendering = true;
            r.window.hwnd = clipboard_owner;
            r.value = u64(it->format) << 32;
        } else {
            // Return the source format above the serial so the reader can use its own NLS tables.
            r.value = (u64(it->format) << 32) | it->serial;
            r.window.title = it->bytes;
        }
        break;
    }
    default: r.error = 87;
    }
    return r;
}
}  // namespace nt::server
