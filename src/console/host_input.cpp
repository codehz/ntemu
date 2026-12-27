#include "host_internal.hpp"
#include <unistd.h>
#include <cstring>
#include <poll.h>

namespace nt::console_host {

// ---- terminal input ------------------------------------------------------------------------

bool tty_ready(int timeout_ms) {
    State& st = state();
    if (!st.in_tty) return false;
    pollfd p{st.in_fd, POLLIN, 0};
    return ::poll(&p, 1, timeout_ms) > 0;
}

bool fill_bytes(State& st, bool wait) {
    if (!wait && !tty_ready(0)) return false;
    char buf[256];
    for (;;) {
        ssize_t n = ::read(st.in_fd, buf, sizeof(buf));
        if (n > 0) {
            st.pending_bytes.append(buf, static_cast<size_t>(n));
            return true;
        }
        if (n < 0 && errno == EINTR) continue;
        return false;
    }
}

void push_key(State& st, u16 vk, char16_t ch, u32 state, u16 scan = 0) {
    st.keys.push_back(KeyEvent{vk, scan, ch, state, true});
    st.keys.push_back(KeyEvent{vk, scan, ch, state, false});
}

void parse_keys(State& st) {
    std::string& b = st.pending_bytes;
    size_t i = 0;
    while (i < b.size()) {
        u8 ch = static_cast<u8>(b[i]);
        if (ch == 0x1B) {
            if (i + 1 >= b.size()) {
                if (tty_ready(20)) {
                    fill_bytes(st, true);
                    continue;
                }
                push_key(st, 0x1B, 0x1B, 0);
                ++i;
                continue;
            }
            if (b[i + 1] == '[' || b[i + 1] == 'O') {
                size_t j = i + 2;
                while (j < b.size() && !(static_cast<u8>(b[j]) >= 0x40 && static_cast<u8>(b[j]) <= 0x7E)) ++j;
                if (j >= b.size()) break;
                std::string seq = b.substr(i + 2, j - i - 2);
                char fin = b[j];
                u16 vk = 0;
                switch (fin) {
                    case 'A': vk = 0x26; break;
                    case 'B': vk = 0x28; break;
                    case 'C': vk = 0x27; break;
                    case 'D': vk = 0x25; break;
                    case 'H': vk = 0x24; break;
                    case 'F': vk = 0x23; break;
                    case 'P': vk = 0x70; break;
                    case 'Q': vk = 0x71; break;
                    case 'R': vk = 0x72; break;
                    case 'S': vk = 0x73; break;
                    case '~': {
                        int n = std::atoi(seq.c_str());
                        static const struct { int n; u16 vk; } map[] = {
                            {1, 0x24}, {2, 0x2D}, {3, 0x2E}, {4, 0x23}, {5, 0x21}, {6, 0x22},
                            {15, 0x74}, {17, 0x75}, {18, 0x76}, {19, 0x77}, {20, 0x78}, {21, 0x79},
                            {23, 0x7A}, {24, 0x7B}};
                        for (auto& m : map) if (m.n == n) vk = m.vk;
                        break;
                    }
                }
                if (vk) push_key(st, vk, 0, ENHANCED_KEY);
                i = j + 1;
                continue;
            }
            push_key(st, 0x1B, 0x1B, 0);
            ++i;
            continue;
        }
        if (ch == '\r' || ch == '\n') { push_key(st, 0x0D, u'\r', 0); ++i; continue; }
        if (ch == 0x7F || ch == 0x08) { push_key(st, 0x08, u'\b', 0); ++i; continue; }
        if (ch == '\t') { push_key(st, 0x09, u'\t', 0); ++i; continue; }
        if (ch < 0x20) {
            push_key(st, static_cast<u16>('A' + ch - 1), static_cast<char16_t>(ch), LEFT_CTRL_PRESSED);
            ++i;
            continue;
        }
        size_t n = 1;
        if (ch >= 0xF0) n = 4;
        else if (ch >= 0xE0) n = 3;
        else if (ch >= 0xC0) n = 2;
        if (i + n > b.size()) break;
        std::u16string u = bytes_to_utf16(65001, b.substr(i, n));
        for (char16_t uc : u) {
            u16 vk = 0;
            u32 state = 0;
            if (uc >= u'a' && uc <= u'z') vk = static_cast<u16>(uc - 32);
            else if (uc >= u'A' && uc <= u'Z') { vk = uc; state = SHIFT_PRESSED; }
            else if (uc >= u'0' && uc <= u'9') vk = uc;
            else if (uc == u' ') vk = 0x20;
            else if (uc >= 0x3000) vk = 0;
            push_key(st, vk, uc, state);
        }
        i += n;
    }
    b.erase(0, i);
}

bool input_ready(State& st, bool wait, int timeout_ms) {
    if (!st.pending_bytes.empty()) {
        parse_keys(st);
        if (!st.keys.empty()) return true;
    }
    if (!st.in_tty) return false;
    if (!wait) {
        if (!tty_ready(0)) return false;
    } else if (!tty_ready(timeout_ms)) return false;
    if (!fill_bytes(st, true)) return false;
    parse_keys(st);
    return !st.keys.empty();
}

// Keeps ReadConsole's line-editing state across calls in the same console host.
std::u16string read_console_line(State& st, u32 cap_bytes, bool unicode) {
    if (!st.pending_line.empty() || !st.keys.empty()) {
        // A previously read line or queued input events take precedence.
    }
    std::u16string line;
    bool echo = (st.in_mode & ENABLE_ECHO_INPUT) != 0;
    bool processed = (st.in_mode & ENABLE_PROCESSED_INPUT) != 0;
    for (;;) {
        int c = -2;
        if (!st.keys.empty()) {
            KeyEvent k = st.keys.front();
            st.keys.pop_front();
            if (!k.down) continue;
            if (k.ch == u'\r' || k.vk == 0x0D) c = '\r';
            else if (k.ch == u'\b' || k.vk == 0x08) c = '\b';
            else if (k.ch) c = k.ch;
            else continue;
        } else if (!st.pending_bytes.empty()) {
            parse_keys(st);
            continue;
        } else {
            if (!fill_bytes(st, true)) return line;
            parse_keys(st);
            continue;
        }
        if (c == '\r' || c == '\n') {
            if (echo) {
                st.cx = 0;
                st.cy = std::min(st.h - 1, st.cy);
                newline(st);
                flush_paint(st);
            }
            if (line.empty() && unicode) {
                // no-op
            }
            return line;
        }
        if (c == '\b' || c == 0x7f) {
            if (!line.empty()) {
                line.pop_back();
                if (echo) {
                    if (st.cx > 0) --st.cx;
                    st.at(st.cx, st.cy) = Cell{u' ', st.attr};
                    st.mark(st.cy, st.cy);
                    flush_paint(st);
                }
            }
            continue;
        }
        if (c == 3 && processed) {
            // Ctrl+C: abandon the line and return an empty line.
            if (echo) write_text(st, u"^C\r\n");
            return u"";
        }
        char16_t uc = static_cast<char16_t>(c);
        if (c == 27) continue;
        line += uc;
        if (echo) write_text(st, std::u16string(1, uc));
    }
    (void)cap_bytes;
}

void read_console_raw(State& st, std::u16string& out, u32 cap) {
    out.clear();
    while (out.size() < cap) {
        int c = -1;
        if (!st.keys.empty()) {
            KeyEvent k = st.keys.front();
            st.keys.pop_front();
            if (!k.down) continue;
            if (k.ch) c = k.ch;
            else continue;
        } else if (!st.pending_bytes.empty()) {
            parse_keys(st);
            continue;
        } else {
            if (!fill_bytes(st, true)) break;
            parse_keys(st);
            continue;
        }
        out += static_cast<char16_t>(c);
        if (st.in_mode & ENABLE_ECHO_INPUT) write_text(st, std::u16string(1, static_cast<char16_t>(c)));
        break;
    }
}

}  // namespace nt::console_host
