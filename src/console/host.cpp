// The console host: owns the virtual screen, input queue and Windows console APIs,
// and mirrors the screen to a Linux terminal with ANSI/VT sequences.
#include "console.hpp"

#include <fcntl.h>
#include <iconv.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "conproto.hpp"
#include "log.hpp"
#include "protocol.hpp"

namespace nt {
namespace {

constexpr u32 ENABLE_PROCESSED_INPUT = 0x1, ENABLE_LINE_INPUT = 0x2, ENABLE_ECHO_INPUT = 0x4;
constexpr u32 ENABLE_PROCESSED_OUTPUT = 0x1, ENABLE_WRAP_AT_EOL_OUTPUT = 0x2,
              ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x4;
constexpr u32 LEFT_CTRL_PRESSED = 0x8, SHIFT_PRESSED = 0x10, ENHANCED_KEY = 0x100;

struct Cell {
    char16_t ch = u' ';
    u16 attr = 7;
};

struct KeyEvent {
    u16 vk = 0, scan = 0;
    char16_t ch = 0;
    u32 state = 0;
    bool down = true;
};

struct State {
    std::mutex mu;
    int in_fd = 0, out_fd = 1;
    bool in_tty = false, out_tty = false;
    bool saved_ok = false;
    termios saved{};
    bool raw_set = false;
    u32 in_cp = 936, out_cp = 936;
    u32 in_mode = ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT;
    u32 out_mode = ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT;
    int w = 80, h = 25, cx = 0, cy = 0;
    u16 attr = 7;
    bool cursor_visible = true;
    u32 cursor_size = 25;
    std::u16string title = u"NtEmu";
    std::vector<Cell> grid;
    std::deque<KeyEvent> keys;
    std::string pending_bytes;
    std::string out_partial;
    std::u16string pending_line;
    int dirty_y0 = 0, dirty_y1 = -1;

    Cell& at(int x, int y) { return grid[static_cast<size_t>(y) * w + x]; }
    const Cell& at(int x, int y) const { return grid[static_cast<size_t>(y) * w + x]; }
    void mark(int y0, int y1) {
        if (dirty_y1 < dirty_y0) { dirty_y0 = y0; dirty_y1 = y1; }
        else { dirty_y0 = std::min(dirty_y0, y0); dirty_y1 = std::max(dirty_y1, y1); }
    }
    void mark_all() { mark(0, h - 1); }
};

State& state() {
    static State s;
    return s;
}

// ---- encoding ------------------------------------------------------------------------------

std::string conv_between(const char* from, const char* to, const std::string& in) {
    if (in.empty()) return {};
    iconv_t cd = iconv_open(to, from);
    if (cd == reinterpret_cast<iconv_t>(-1)) return {};
    std::string out;
    out.resize(in.size() * 4 + 16);
    char* src = const_cast<char*>(in.data());
    size_t src_left = in.size();
    char* dst = out.data();
    size_t dst_left = out.size();
    size_t r = iconv(cd, &src, &src_left, &dst, &dst_left);
    if (r == static_cast<size_t>(-1)) {
        // Convert as much as possible, replacing invalid input with '?'.
        dst_left = 0;
    }
    iconv_close(cd);
    if (r == static_cast<size_t>(-1)) return {};
    out.resize(out.size() - dst_left);
    return out;
}

u32 win_cp_name(u32 cp) {
    switch (cp) {
        case 936: return 936;  // CP936 is also GBK in glibc
        case 950: return 950;
        case 932: return 932;
        case 949: return 949;
        case 437: return 437;
        case 1252: return 1252;
        case 65001: return 65001;
        default: return cp;
    }
}

std::u16string bytes_to_utf16(u32 cp, const std::string& in) {
    if (in.empty()) return {};
    if (cp == 65001) {
        std::u16string out;
        for (size_t i = 0; i < in.size();) {
            u8 c = static_cast<u8>(in[i++]);
            u32 v = c;
            int need = 0;
            if (c >= 0xF0) { v = c & 7; need = 3; }
            else if (c >= 0xE0) { v = c & 15; need = 2; }
            else if (c >= 0xC0) { v = c & 31; need = 1; }
            for (int k = 0; k < need && i < in.size(); ++k) v = (v << 6) | (static_cast<u8>(in[i++]) & 63);
            if (v >= 0x10000) {
                v -= 0x10000;
                out += static_cast<char16_t>(0xD800 + (v >> 10));
                out += static_cast<char16_t>(0xDC00 + (v & 0x3FF));
            } else out += static_cast<char16_t>(v);
        }
        return out;
    }
    if (cp == 1200) return std::u16string(reinterpret_cast<const char16_t*>(in.data()), in.size() / 2);
    char from[32];
    std::snprintf(from, sizeof(from), "CP%u", win_cp_name(cp));
    std::string utf8 = conv_between(from, "UTF-8", in);
    if (!utf8.empty() || in.empty()) {
        std::u16string out;
        for (size_t i = 0; i < utf8.size();) {
            u8 byte = static_cast<u8>(utf8[i++]);
            u32 v = byte;
            int need = 0;
            if (byte >= 0xF0) { v = byte & 7; need = 3; }
            else if (byte >= 0xE0) { v = byte & 15; need = 2; }
            else if (byte >= 0xC0) { v = byte & 31; need = 1; }
            for (int k = 0; k < need && i < utf8.size(); ++k) v = (v << 6) | (static_cast<u8>(utf8[i++]) & 63);
            if (v >= 0x10000) {
                v -= 0x10000;
                out += static_cast<char16_t>(0xD800 + (v >> 10));
                out += static_cast<char16_t>(0xDC00 + (v & 0x3FF));
            } else out += static_cast<char16_t>(v);
        }
        return out;
    }
    std::u16string out;
    for (u8 c : in) out += c < 0x80 ? static_cast<char16_t>(c) : static_cast<char16_t>('?');
    return out;
}

std::string utf16_to_bytes(u32 cp, const std::u16string& in) {
    if (in.empty()) return {};
    if (cp == 1200)
        return std::string(reinterpret_cast<const char*>(in.data()), in.size() * 2);
    std::string utf8;
    for (size_t i = 0; i < in.size(); ++i) {
        u32 v = in[i];
        if (v >= 0xD800 && v <= 0xDBFF && i + 1 < in.size() && in[i + 1] >= 0xDC00 && in[i + 1] <= 0xDFFF)
            v = 0x10000 + ((v - 0xD800) << 10) + (in[++i] - 0xDC00);
        if (v < 0x80) utf8.push_back(static_cast<char>(v));
        else if (v < 0x800) {
            utf8.push_back(static_cast<char>(0xC0 | (v >> 6)));
            utf8.push_back(static_cast<char>(0x80 | (v & 63)));
        } else if (v < 0x10000) {
            utf8.push_back(static_cast<char>(0xE0 | (v >> 12)));
            utf8.push_back(static_cast<char>(0x80 | ((v >> 6) & 63)));
            utf8.push_back(static_cast<char>(0x80 | (v & 63)));
        } else {
            utf8.push_back(static_cast<char>(0xF0 | (v >> 18)));
            utf8.push_back(static_cast<char>(0x80 | ((v >> 12) & 63)));
            utf8.push_back(static_cast<char>(0x80 | ((v >> 6) & 63)));
            utf8.push_back(static_cast<char>(0x80 | (v & 63)));
        }
    }
    if (cp == 65001 || cp == 0) return utf8;
    char to[32];
    std::snprintf(to, sizeof(to), "CP%u", win_cp_name(cp));
    std::string conv = conv_between("UTF-8", to, utf8);
    if (!conv.empty()) return conv;
    std::string out;
    for (char16_t c : in) out.push_back(c < 0x80 ? static_cast<char>(c) : '?');
    return out;
}

int char_width(char16_t ch) {
    if (ch >= 0x1100 && (ch <= 0x115F || ch == 0x2329 || ch == 0x232A ||
                         (ch >= 0x2E80 && ch <= 0xA4CF && ch != 0x303F) ||
                         (ch >= 0xAC00 && ch <= 0xD7A3) || (ch >= 0xF900 && ch <= 0xFAFF) ||
                         (ch >= 0xFE30 && ch <= 0xFE4F) || (ch >= 0xFF00 && ch <= 0xFF60) ||
                         (ch >= 0xFFE0 && ch <= 0xFFE6)))
        return 2;
    return 1;
}

// ---- terminal output -----------------------------------------------------------------------

void emit_raw(const std::string& s) {
    State& st = state();
    if (!st.out_tty) return;
    size_t off = 0;
    while (off < s.size()) {
        ssize_t n = ::write(st.out_fd, s.data() + off, s.size() - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return;
        off += static_cast<size_t>(n);
    }
}

std::string ansi_attr(u16 a) {
    auto swap3 = [](int v) { return ((v & 4) ? 1 : 0) | (v & 2) | ((v & 1) ? 4 : 0); };
    int fg = a & 0xF, bg = (a >> 4) & 0xF;
    char b[48];
    std::snprintf(b, sizeof(b), "\x1b[0;%d;%dm", (fg & 8 ? 90 : 30) + swap3(fg), (bg & 8 ? 100 : 40) + swap3(bg));
    return b;
}

std::string cup(int x, int y) {
    char b[32];
    std::snprintf(b, sizeof(b), "\x1b[%d;%dH", y + 1, x + 1);
    return b;
}

void scroll_up(State& st) {
    if (st.h <= 1) {
        for (int x = 0; x < st.w; ++x) st.at(x, 0) = Cell{u' ', st.attr};
    } else {
        std::memmove(st.grid.data(), st.grid.data() + st.w, sizeof(Cell) * static_cast<size_t>(st.w) * (st.h - 1));
        for (int x = 0; x < st.w; ++x) st.at(x, st.h - 1) = Cell{u' ', st.attr};
    }
    st.mark_all();
}

void clear_row(State& st, int y, int x0, int x1) {
    x0 = std::max(0, x0);
    x1 = std::min(st.w - 1, x1);
    for (int x = x0; x <= x1; ++x) st.at(x, y) = Cell{u' ', st.attr};
    st.mark(y, y);
}

void paint_rows(State& st, int y0, int y1) {
    if (!st.out_tty) {
        st.dirty_y1 = -1;
        return;
    }
    y0 = std::max(0, y0);
    y1 = std::min(st.h - 1, y1);
    std::string s;
    u16 emitted = 7;
    auto sgr = [&](u16 a) {
        if (a == emitted) return;
        if (a == 7) s += "\x1b[0m";
        else s += ansi_attr(a);
        emitted = a;
    };
    for (int y = y0; y <= y1; ++y) {
        s += cup(0, y);
        int end = st.w;
        u16 tail = st.at(st.w - 1, y).attr;
        while (end > 0) {
            const Cell& c = st.at(end - 1, y);
            if (c.ch == u' ' && c.attr == tail) --end;
            else break;
        }
        for (int x = 0; x < end; ++x) {
            const Cell& c = st.at(x, y);
            if (c.ch == 0) continue;
            sgr(c.attr);
            s += utf16_to_bytes(65001, std::u16string(1, c.ch < 0x20 ? u' ' : c.ch));
        }
        if (end < st.w) {
            sgr(tail);
            s += "\x1b[K";
        }
    }
    sgr(7);
    s += cup(st.cx, st.cy);
    if (st.cursor_visible) s += "\x1b[?25h";
    else s += "\x1b[?25l";
    emit_raw(s);
    st.dirty_y1 = -1;
}

void flush_paint(State& st) {
    if (st.dirty_y1 < st.dirty_y0) return;
    int y0 = st.dirty_y0, y1 = st.dirty_y1;
    st.dirty_y1 = -1;
    paint_rows(st, y0, y1);
}

void newline(State& st) {
    st.cx = 0;
    if (++st.cy >= st.h) {
        st.cy = st.h - 1;
        scroll_up(st);
    }
}

u16 ansi_to_win_attr(u16 cur, const std::vector<int>& params) {
    u16 a = cur;
    for (size_t i = 0; i < params.size(); ++i) {
        int p = params[i];
        if (p == 0) a = 7;
        else if (p == 1) a |= 8;
        else if (p == 22) a &= ~8;
        else if (p == 39) a = (a & 0xF0) | 7;
        else if (p == 49) a = (a & 0x0F) | 0x70;
        else if (p >= 30 && p <= 37) {
            static const int swap3[8] = {0, 4, 2, 6, 1, 5, 3, 7};
            a = (a & 0xF8) | static_cast<u16>(swap3[p - 30]);
        } else if (p >= 90 && p <= 97) {
            static const int swap3[8] = {0, 4, 2, 6, 1, 5, 3, 7};
            a = (a & 0xF0) | 8 | static_cast<u16>(swap3[p - 90]);
        } else if (p >= 40 && p <= 47) {
            static const int swap3[8] = {0, 4, 2, 6, 1, 5, 3, 7};
            a = (a & 0x8F) | static_cast<u16>(swap3[p - 40] << 4);
        } else if (p >= 100 && p <= 107) {
            static const int swap3[8] = {0, 4, 2, 6, 1, 5, 3, 7};
            a = (a & 0x0F) | 0x80 | static_cast<u16>(swap3[p - 100] << 4);
        }
    }
    return a;
}

// Applies one VT sequence starting at text[i] == ESC. Returns the index after it.
size_t apply_vt(State& st, const std::u16string& text, size_t i) {
    if (i + 1 >= text.size()) return i + 1;
    char16_t c = text[i + 1];
    if (c == u'[') {
        size_t j = i + 2;
        bool priv = false;
        if (j < text.size() && (text[j] == u'?' || text[j] == u'>')) {
            priv = text[j] == u'?';
            ++j;
        }
        size_t pstart = j;
        while (j < text.size() && !(text[j] >= u'@' && text[j] <= u'~')) ++j;
        if (j >= text.size()) return j;
        std::u16string raw = text.substr(pstart, j - pstart);
        char fin = static_cast<char>(text[j]);
        std::vector<int> params;
        int cur = 0;
        bool any = false;
        for (char16_t ch : raw) {
            if (ch >= u'0' && ch <= u'9') { cur = cur * 10 + (ch - u'0'); any = true; }
            else if (ch == u';') { params.push_back(any ? cur : 0); cur = 0; any = false; }
        }
        if (any) params.push_back(cur);
        if (params.empty()) params.push_back(0);
        auto p0 = [&](int def) { return params[0] > 0 ? params[0] : def; };
        if (priv) {
            if (fin == 'h' || fin == 'l') {
                // cursor visibility
                if (params[0] == 25) {
                    st.cursor_visible = fin == 'h';
                    emit_raw(fin == 'h' ? "\x1b[?25h" : "\x1b[?25l");
                }
            }
            return j + 1;
        }
        switch (fin) {
            case 'H':
            case 'f': {
                int row = params.size() > 0 ? p0(1) : 1;
                int col = params.size() > 1 && params[1] > 0 ? params[1] : 1;
                st.cx = std::clamp(col - 1, 0, st.w - 1);
                st.cy = std::clamp(row - 1, 0, st.h - 1);
                break;
            }
            case 'A': st.cy = std::max(0, st.cy - p0(1)); break;
            case 'B': st.cy = std::min(st.h - 1, st.cy + p0(1)); break;
            case 'C': st.cx = std::min(st.w - 1, st.cx + p0(1)); break;
            case 'D': st.cx = std::max(0, st.cx - p0(1)); break;
            case 'G': st.cx = std::clamp(p0(1) - 1, 0, st.w - 1); break;
            case 'd': st.cy = std::clamp(p0(1) - 1, 0, st.h - 1); break;
            case 'J': {
                int mode = params.empty() ? 0 : params[0];
                if (mode == 2 || mode == 3) {
                    for (auto& cell : st.grid) cell = Cell{u' ', st.attr};
                    st.mark_all();
                } else if (mode == 0) {
                    clear_row(st, st.cy, st.cx, st.w - 1);
                    for (int y = st.cy + 1; y < st.h; ++y) clear_row(st, y, 0, st.w - 1);
                } else if (mode == 1) {
                    for (int y = 0; y < st.cy; ++y) clear_row(st, y, 0, st.w - 1);
                    clear_row(st, st.cy, 0, st.cx);
                }
                break;
            }
            case 'K': {
                int mode = params.empty() ? 0 : params[0];
                if (mode == 0) clear_row(st, st.cy, st.cx, st.w - 1);
                else if (mode == 1) clear_row(st, st.cy, 0, st.cx);
                else if (mode == 2) clear_row(st, st.cy, 0, st.w - 1);
                break;
            }
            case 'm':
                st.attr = ansi_to_win_attr(st.attr, params);
                break;
            case 's':
                // save cursor in a simple two-slot static (single console session)
                break;
            default:
                break;
        }
        return j + 1;
    }
    if (c == u']') {
        size_t j = i + 2;
        while (j < text.size() && text[j] != 7 && !(text[j] == 0x1B && j + 1 < text.size() && text[j + 1] == u'\\')) ++j;
        std::u16string osc = text.substr(i + 2, j - (i + 2));
        if (osc.rfind(u"0;", 0) == 0) {
            st.title = osc.substr(2);
            emit_raw("\x1b]0;" + utf16_to_bytes(65001, st.title) + "\x07");
        }
        if (j < text.size() && text[j] == 0x1B) ++j;
        return std::min(j + 1, text.size());
    }
    return i + 1;
}

void write_text(State& st, const std::u16string& text) {
    bool vt = (st.out_mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0;
    bool processed = (st.out_mode & ENABLE_PROCESSED_OUTPUT) != 0;
    bool wrap = (st.out_mode & ENABLE_WRAP_AT_EOL_OUTPUT) != 0;
    for (size_t i = 0; i < text.size(); ++i) {
        char16_t ch = text[i];
        if (vt && ch == 0x1B) {
            i = apply_vt(st, text, i) - 1;
            continue;
        }
        if (processed && ch < 0x20) {
            switch (ch) {
                case u'\r': st.cx = 0; break;
                case u'\n': newline(st); break;
                case u'\b': if (st.cx > 0) --st.cx; break;
                case u'\t': {
                    int n = 8 - (st.cx % 8);
                    for (int k = 0; k < n && st.cx < st.w; ++k) {
                        st.at(st.cx, st.cy) = Cell{u' ', st.attr};
                        ++st.cx;
                    }
                    st.mark(st.cy, st.cy);
                    break;
                }
                case 7: break;  // BEL
                default: break;
            }
            continue;
        }
        int width = char_width(ch);
        if (st.cx + width > st.w) {
            if (wrap) newline(st);
            else st.cx = std::max(0, st.w - width);
        }
        st.at(st.cx, st.cy) = Cell{ch, st.attr};
        if (width == 2 && st.cx + 1 < st.w) st.at(st.cx + 1, st.cy) = Cell{0, st.attr};
        st.mark(st.cy, st.cy);
        st.cx += width;
        if (st.cx >= st.w) {
            if (wrap) newline(st);
            else st.cx = st.w - 1;
        }
    }
    flush_paint(st);
}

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

bool input_ready(State& st, bool wait, int timeout_ms = 100) {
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

// ---- console API dispatch ------------------------------------------------------------------

struct Msg {
    u32 con = 0, api = 0;
    std::string desc;
    std::vector<std::string> inputs;
    std::vector<u32> out_sizes;

    u16 get16(size_t off) const {
        u16 v = 0;
        if (off + 2 <= desc.size()) std::memcpy(&v, desc.data() + off, 2);
        return v;
    }
    u32 get32(size_t off) const {
        u32 v = 0;
        if (off + 4 <= desc.size()) std::memcpy(&v, desc.data() + off, 4);
        return v;
    }
    void set16(size_t off, u16 v) {
        if (off + 2 <= desc.size()) std::memcpy(desc.data() + off, &v, 2);
    }
    void set32(size_t off, u32 v) {
        if (off + 4 <= desc.size()) std::memcpy(desc.data() + off, &v, 4);
    }
};

void put_record(std::string& out, const KeyEvent& k, bool unicode, u32 cp) {
    char rec[20] = {};
    *reinterpret_cast<u16*>(rec) = 1;  // KEY_EVENT
    *reinterpret_cast<u32*>(rec + 4) = k.down ? 1u : 0u;
    *reinterpret_cast<u16*>(rec + 8) = 1;
    *reinterpret_cast<u16*>(rec + 10) = k.vk;
    *reinterpret_cast<u16*>(rec + 12) = k.scan;
    if (unicode) {
        *reinterpret_cast<u16*>(rec + 14) = k.ch;
    } else {
        std::string b = utf16_to_bytes(cp, std::u16string(1, k.ch));
        rec[14] = b.empty() ? 0 : b[0];
    }
    *reinterpret_cast<u32*>(rec + 16) = k.state;
    out.append(rec, 20);
}

void issue(const std::vector<u8>& body, std::vector<u8>& rsp) {
    proto::BufIn in(body);
    (void)in.r32();  // tag
    Msg m;
    m.con = in.r32();
    m.api = in.r32();
    u32 dsize = in.r32();
    if (dsize && dsize <= in.n - in.at) {
        m.desc.assign(reinterpret_cast<const char*>(in.p + in.at), dsize);
        in.at += dsize;
    } else {
        m.desc.assign(dsize, '\0');
    }
    u32 nin_extra = in.r32();
    for (u32 i = 0; i < nin_extra && in.ok; ++i) {
        u32 n = in.r32();
        std::string d;
        if (n && in.at + n <= in.n) {
            d.assign(reinterpret_cast<const char*>(in.p + in.at), n);
            in.at += n;
        }
        m.inputs.push_back(std::move(d));
    }
    u32 nout_extra = in.r32();
    for (u32 i = 0; i < nout_extra && in.ok; ++i) m.out_sizes.push_back(in.r32());

    State& st = state();
    std::lock_guard lk(st.mu);
    NTSTATUS status = st::SUCCESS;
    u64 info = 0;
    std::vector<std::string> outdata;
    auto coord = [](int x, int y) {
        return static_cast<u32>(static_cast<u16>(x)) | (static_cast<u32>(static_cast<u16>(y)) << 16);
    };
    bool is_input = m.con == static_cast<u32>(ConKind::Input) || m.con == static_cast<u32>(ConKind::CurrentIn);
    auto add_out = [&](const std::string& d) { outdata.push_back(d); };

    switch (m.api) {
        case 0x01000000: {  // GetConsoleCP
            bool is_out = m.desc.size() > 4 && static_cast<u8>(m.desc[4]) != 0;
            m.set32(0, is_out ? st.out_cp : st.in_cp);
            break;
        }
        case 0x01000001:  // GetConsoleMode
            m.set32(0, is_input ? st.in_mode : st.out_mode);
            break;
        case 0x01000002:  // SetConsoleMode
            if (is_input) st.in_mode = m.get32(0);
            else st.out_mode = m.get32(0);
            break;
        case 0x01000003:  // GetNumberOfConsoleInputEvents
            if (!st.keys.empty() && st.pending_bytes.empty()) input_ready(st, false);
            m.set32(0, static_cast<u32>(st.keys.size() / 2));
            break;
        case 0x01000004: {  // GetConsoleInput {NumRecords, Flags, Unicode}
            u16 flags = m.get16(4);
            bool unicode = m.desc.size() > 6 && static_cast<u8>(m.desc[6]) != 0;
            bool nowait = (flags & 2) != 0;
            bool peek = (flags & 1) != 0;
            if (!input_ready(st, !nowait)) {
                m.set32(0, 0);
                break;
            }
            u32 cap = m.out_sizes.empty() ? 0 : m.out_sizes[0] / 20;
            std::string buf;
            u32 n = 0;
            while (n < cap && !st.keys.empty()) {
                put_record(buf, st.keys.front(), unicode, st.in_cp);
                if (!peek) st.keys.pop_front();
                ++n;
            }
            m.set32(0, n);
            add_out(buf);
            info = buf.size();
            break;
        }
        case 0x01000005: {  // ReadConsole
            bool unicode = !m.desc.empty() && static_cast<u8>(m.desc[0]) != 0;
            u32 cap = m.out_sizes.empty() ? 0 : m.out_sizes[0];
            std::u16string text;
            if (!st.pending_line.empty()) {
                text = st.pending_line;
            } else if (st.in_mode & ENABLE_LINE_INPUT) {
                text = read_console_line(st, cap, unicode);
                text += u"\r\n";
            } else {
                read_console_raw(st, text, cap / (unicode ? 2 : 1));
            }
            size_t take = text.size();
            std::string bytes;
            for (;;) {
                bytes = unicode ? std::string(reinterpret_cast<const char*>(text.data()), text.size() * 2)
                                : utf16_to_bytes(st.in_cp, text);
                if (bytes.size() <= cap || take == 0) break;
                --take;
            }
            st.pending_line = text.substr(take);
            add_out(bytes.substr(0, std::min<size_t>(bytes.size(), cap)));
            m.set32(16, static_cast<u32>(std::min<size_t>(bytes.size(), cap)));
            info = std::min<size_t>(bytes.size(), cap);
            break;
        }
        case 0x01000006: {  // WriteConsole {NumBytes, Unicode} + input data
            if (m.desc.size() < 5) {
                status = st::INVALID_PARAMETER;
                break;
            }
            bool unicode = static_cast<u8>(m.desc[4]) != 0;
            std::string bytes;
            for (auto& s : m.inputs) bytes += s;
            std::u16string text = unicode
                ? std::u16string(reinterpret_cast<const char16_t*>(bytes.data()), bytes.size() / 2)
                : bytes_to_utf16(st.out_cp, bytes);
            write_text(st, text);
            m.set32(0, static_cast<u32>(bytes.size()));
            info = bytes.size();
            break;
        }
        case 0x01000008:  // GetConsoleLangId
            m.set16(0, 0x0804);
            break;
        case 0x02000000: {  // FillConsoleOutput
            int x = static_cast<int16_t>(m.get16(0));
            int y = static_cast<int16_t>(m.get16(2));
            u32 type = m.get32(4);
            u16 elem = m.get16(8);
            u32 len = m.get32(12);
            if (x < 0 || y < 0 || x >= st.w || y >= st.h) {
                status = st::INVALID_PARAMETER;
                break;
            }
            char16_t ch = u' ';
            if (type == 1) {
                std::string b(1, static_cast<char>(elem));
                std::u16string u = bytes_to_utf16(st.out_cp, b);
                ch = u.empty() ? u' ' : u[0];
            } else if (type == 2) {
                ch = elem;
            }
            u32 done = 0;
            int y0 = y;
            while (done < len) {
                Cell& cell = st.at(x, y);
                if (type == 3) cell.attr = elem;
                else { cell.ch = ch; cell.attr = type == 3 ? cell.attr : cell.attr; }
                ++done;
                if (++x >= st.w) { x = 0; if (++y >= st.h) break; }
            }
            st.mark(y0, std::min(y, st.h - 1));
            flush_paint(st);
            m.set32(12, done);
            info = done;
            break;
        }
        case 0x02000001:  // GenerateConsoleCtrlEvent
        case 0x02000002:  // SetActiveScreenBuffer
            break;
        case 0x02000003:  // FlushInputBuffer
            st.keys.clear();
            st.pending_bytes.clear();
            st.pending_line.clear();
            break;
        case 0x02000004: {  // SetConsoleCP {CodePage, Output}
            if (m.desc.size() > 4 && static_cast<u8>(m.desc[4]) != 0) st.out_cp = m.get32(0);
            else st.in_cp = m.get32(0);
            break;
        }
        case 0x02000005:  // GetCursorInfo {CursorSize, Visible}
            m.set32(0, st.cursor_size);
            if (m.desc.size() > 4) m.desc[4] = st.cursor_visible ? 1 : 0;
            break;
        case 0x02000006:  // SetCursorInfo {CursorSize, Visible}
            st.cursor_size = m.get32(0);
            st.cursor_visible = m.desc.size() > 4 && static_cast<u8>(m.desc[4]) != 0;
            emit_raw(st.cursor_visible ? "\x1b[?25h" : "\x1b[?25l");
            break;
        case 0x02000007: {  // GetConsoleScreenBufferInfo
            m.set32(0x00, coord(st.w, st.h));
            m.set32(0x04, coord(st.cx, st.cy));
            m.set32(0x08, 0);
            m.set16(0x0C, st.attr);
            m.set32(0x0E, coord(st.w, st.h));
            m.set32(0x12, coord(st.w, st.h));
            m.set16(0x16, 0xF5);
            if (m.desc.size() > 0x18) m.desc[0x18] = 0;
            static const u32 colors[16] = {0x0C0C0C, 0xDA3700, 0x0EA113, 0xDD963A, 0x1F0FC5, 0x981788,
                                           0x009CC1, 0xCCCCCC, 0x767676, 0xFF783B, 0x0CC616, 0xD6D661,
                                           0x5648E7, 0x9E00B4, 0xA5F1F9, 0xF2F2F2};
            for (int i = 0; i < 16; ++i) m.set32(0x1C + 4 * i, colors[i]);
            break;
        }
        case 0x02000008: {  // SetScreenBufferInfo {Attributes} at +0x0C
            st.attr = m.get16(0x0C);
            break;
        }
        case 0x02000009: {  // SetScreenBufferSize {Size}
            int nw = static_cast<int16_t>(m.get16(0));
            int nh = static_cast<int16_t>(m.get16(2));
            if (nw < 1 || nh < 1 || nw > 1000 || nh > 1000) {
                status = st::INVALID_PARAMETER;
                break;
            }
            std::vector<Cell> ng(static_cast<size_t>(nw) * nh, Cell{u' ', st.attr});
            int cw = std::min(st.w, nw), chh = std::min(st.h, nh);
            for (int y = 0; y < chh; ++y)
                for (int x = 0; x < cw; ++x) ng[static_cast<size_t>(y) * nw + x] = st.at(x, y);
            st.w = nw;
            st.h = nh;
            st.grid.swap(ng);
            st.cx = std::min(st.cx, nw - 1);
            st.cy = std::min(st.cy, nh - 1);
            st.mark_all();
            flush_paint(st);
            break;
        }
        case 0x0200000a: {  // SetCursorPosition {CursorPosition}
            int x = static_cast<int16_t>(m.get16(0));
            int y = static_cast<int16_t>(m.get16(2));
            if (x < 0 || y < 0 || x >= st.w || y >= st.h) {
                status = st::INVALID_PARAMETER;
                break;
            }
            st.cx = x;
            st.cy = y;
            flush_paint(st);
            break;
        }
        case 0x0200000b: {  // GetLargestWindowSize
            m.set32(0, coord(st.w, st.h));
            break;
        }
        case 0x0200000c: {  // ScrollScreenBuffer
            auto rect = [&](size_t off, int& l, int& t, int& r, int& b) {
                l = static_cast<int16_t>(m.get16(off));
                t = static_cast<int16_t>(m.get16(off + 2));
                r = static_cast<int16_t>(m.get16(off + 4));
                b = static_cast<int16_t>(m.get16(off + 6));
            };
            int l, t, r, b, cl, ct, cr, cb;
            rect(0, l, t, r, b);
            rect(8, cl, ct, cr, cb);
            if (!(m.desc.size() > 16 && static_cast<u8>(m.desc[16]) != 0)) {
                cl = 0; ct = 0; cr = st.w - 1; cb = st.h - 1;
            }
            int dx = static_cast<int16_t>(m.get16(18));
            int dy = static_cast<int16_t>(m.get16(20));
            bool unicode = m.desc.size() > 17 && static_cast<u8>(m.desc[17]) != 0;
            u16 fill_ch = m.get16(22);
            u16 fill_attr = m.get16(24);
            char16_t fc = unicode ? fill_ch : u' ';
            if (!unicode) {
                std::string one(1, static_cast<char>(fill_ch));
                std::u16string u = bytes_to_utf16(st.out_cp, one);
                fc = u.empty() ? u' ' : u[0];
            }
            l = std::clamp(l, 0, st.w - 1);
            t = std::clamp(t, 0, st.h - 1);
            r = std::clamp(r, 0, st.w - 1);
            b = std::clamp(b, 0, st.h - 1);
            auto inside = [&](int x, int y) { return x >= cl && x <= cr && y >= ct && y <= cb && x >= 0 && y >= 0 && x < st.w && y < st.h; };
            std::vector<Cell> src = st.grid;
            for (int y = t; y <= b; ++y)
                for (int x = l; x <= r; ++x)
                    if (inside(x, y)) st.at(x, y) = Cell{fc, fill_attr};
            for (int y = t; y <= b; ++y)
                for (int x = l; x <= r; ++x) {
                    int nx = dx + (x - l), ny = dy + (y - t);
                    if (inside(nx, ny)) st.at(nx, ny) = src[static_cast<size_t>(y) * st.w + x];
                }
            st.mark(std::min(t, dy), std::max(b, dy + (b - t)));
            flush_paint(st);
            break;
        }
        case 0x0200000d:  // SetTextAttribute
            st.attr = m.get16(0);
            break;
        case 0x0200000e:  // SetWindowInfo
            break;
        case 0x0200000f: {  // ReadConsoleOutputString
            int x = static_cast<int16_t>(m.get16(0));
            int y = static_cast<int16_t>(m.get16(2));
            u32 type = m.get32(4);
            u32 want = m.get32(8);
            if (x < 0 || y < 0 || x >= st.w || y >= st.h) {
                status = st::INVALID_PARAMETER;
                break;
            }
            std::u16string chars;
            for (u32 n = 0; n < want && y < st.h; ++n) {
                Cell& cell = st.at(x, y);
                if (type == 3) chars += static_cast<char16_t>(cell.attr);
                else chars += cell.ch ? cell.ch : u' ';
                if (++x >= st.w) { x = 0; ++y; }
            }
            std::string bytes = type == 1 ? utf16_to_bytes(st.out_cp, chars)
                                          : std::string(reinterpret_cast<const char*>(chars.data()), chars.size() * 2);
            add_out(bytes);
            m.set32(8, static_cast<u32>(chars.size()));
            info = bytes.size();
            break;
        }
        case 0x02000010: {  // WriteConsoleInput {NumRecords, Unicode, Append} + records
            bool unicode = m.desc.size() > 4 && static_cast<u8>(m.desc[4]) != 0;
            bool append = m.desc.size() > 5 && static_cast<u8>(m.desc[5]) != 0;
            if (!append) st.keys.clear();
            u32 n = 0;
            for (auto& recs : m.inputs) {
                for (size_t off = 0; off + 20 <= recs.size(); off += 20) {
                    const char* p = recs.data() + off;
                    if (*reinterpret_cast<const u16*>(p) != 1) continue;
                    KeyEvent k;
                    k.down = *reinterpret_cast<const u32*>(p + 4) != 0;
                    k.vk = *reinterpret_cast<const u16*>(p + 10);
                    k.scan = *reinterpret_cast<const u16*>(p + 12);
                    k.ch = unicode ? *reinterpret_cast<const u16*>(p + 14)
                                   : static_cast<char16_t>(static_cast<u8>(p[14]));
                    k.state = *reinterpret_cast<const u32*>(p + 16);
                    st.keys.push_back(k);
                    ++n;
                }
            }
            m.set32(0, n);
            break;
        }
        case 0x02000011:  // WriteConsoleOutput
        case 0x02000012: {  // WriteConsoleOutputString
            if (m.api == 0x02000011) {
                int l = static_cast<int16_t>(m.get16(0));
                int t = static_cast<int16_t>(m.get16(2));
                int r = static_cast<int16_t>(m.get16(4));
                int b = static_cast<int16_t>(m.get16(6));
                bool unicode = m.desc.size() > 8 && static_cast<u8>(m.desc[8]) != 0;
                std::string data;
                for (auto& s : m.inputs) data += s;
                size_t k = 0;
                int cols = r - l + 1;
                for (int y = t; y <= b; ++y)
                    for (int x = l; x < l + cols; ++x, ++k) {
                        if ((k + 1) * 4 > data.size()) break;
                        if (x < 0 || y < 0 || x >= st.w || y >= st.h) continue;
                        u16 ch = *reinterpret_cast<const u16*>(data.data() + 4 * k);
                        u16 a = *reinterpret_cast<const u16*>(data.data() + 4 * k + 2);
                        char16_t uc = static_cast<char16_t>(ch);
                        if (!unicode) {
                            std::u16string u = bytes_to_utf16(st.out_cp, std::string(1, static_cast<char>(ch)));
                            uc = u.empty() ? u' ' : u[0];
                        }
                        st.at(x, y) = Cell{uc, a};
                    }
                st.mark(t, b);
                flush_paint(st);
            } else {
                int x = static_cast<int16_t>(m.get16(0));
                int y = static_cast<int16_t>(m.get16(2));
                u32 type = m.get32(4);
                if (x < 0 || y < 0 || x >= st.w || y >= st.h) {
                    status = st::INVALID_PARAMETER;
                    break;
                }
                std::string data;
                for (auto& s : m.inputs) data += s;
                std::u16string chars;
                if (type == 1) chars = bytes_to_utf16(st.out_cp, data);
                else chars.assign(reinterpret_cast<const char16_t*>(data.data()), data.size() / 2);
                u32 n = 0;
                for (char16_t v : chars) {
                    if (y >= st.h) break;
                    if (type == 3) st.at(x, y).attr = v;
                    else st.at(x, y).ch = v;
                    ++n;
                    if (++x >= st.w) { x = 0; ++y; }
                }
                m.set32(8, n);
                st.mark(std::min(y, st.h - 1), std::min(y, st.h - 1));
                flush_paint(st);
            }
            break;
        }
        case 0x02000013: {  // ReadConsoleOutput
            int l = static_cast<int16_t>(m.get16(0));
            int t = static_cast<int16_t>(m.get16(2));
            int r = static_cast<int16_t>(m.get16(4));
            int b = static_cast<int16_t>(m.get16(6));
            bool unicode = m.desc.size() > 8 && static_cast<u8>(m.desc[8]) != 0;
            std::string buf;
            for (int y = t; y <= b; ++y)
                for (int x = l; x <= r; ++x) {
                    Cell cell = (x >= 0 && y >= 0 && x < st.w && y < st.h) ? st.at(x, y) : Cell{};
                    u16 ch = cell.ch ? cell.ch : u' ';
                    if (!unicode) {
                        std::string s = utf16_to_bytes(st.out_cp, std::u16string(1, ch));
                        ch = s.empty() ? ' ' : static_cast<u8>(s[0]);
                    }
                    buf.append(reinterpret_cast<const char*>(&ch), 2);
                    buf.append(reinterpret_cast<const char*>(&cell.attr), 2);
                }
            add_out(buf);
            info = buf.size();
            break;
        }
        case 0x02000014: {  // GetTitle
            bool unicode = m.desc.size() > 4 && static_cast<u8>(m.desc[4]) != 0;
            std::string b = utf16_to_bytes(unicode ? 1200 : st.out_cp, st.title);
            std::string z = b;
            z.append(unicode ? 2 : 1, '\0');
            if (!m.out_sizes.empty()) z.resize(std::min<size_t>(z.size(), m.out_sizes[0]));
            add_out(z);
            m.set32(0, static_cast<u32>(unicode ? st.title.size() : b.size()));
            info = z.size();
            break;
        }
        case 0x02000015: {  // SetTitle
            bool unicode = !m.desc.empty() && static_cast<u8>(m.desc[0]) != 0;
            std::string bytes;
            for (auto& s : m.inputs) bytes += s;
            st.title = unicode ? std::u16string(reinterpret_cast<const char16_t*>(bytes.data()), bytes.size() / 2)
                               : bytes_to_utf16(st.out_cp, bytes);
            while (!st.title.empty() && st.title.back() == 0) st.title.pop_back();
            emit_raw("\x1b]0;" + utf16_to_bytes(65001, st.title) + "\x07");
            break;
        }
        case 0x0300001f: {  // GetConsoleWindow (no desktop here)
            add_out(std::string(8, '\0'));
            break;
        }
        default:
            LOG_TRACE("[console-host] api %08x not handled", m.api);
            std::fill(m.desc.begin(), m.desc.end(), 0);
            break;
    }

    proto::BufOut o;
    o.w32(status);
    o.w64(info);
    o.w32(static_cast<u32>(m.desc.size()));
    if (!m.desc.empty()) o.raw(m.desc.data(), m.desc.size());
    o.w32(static_cast<u32>(outdata.size()));
    for (auto& d : outdata) {
        o.w32(static_cast<u32>(d.size()));
        if (!d.empty()) o.raw(d.data(), d.size());
    }
    rsp = std::move(o.b);
}

// ---- host lifecycle ------------------------------------------------------------------------

void set_raw_terminal(State& st, bool raw) {
    if (!st.in_tty || !st.saved_ok) return;
    if (raw == st.raw_set) return;
    if (raw) {
        termios t = st.saved;
        t.c_lflag &= ~(ICANON | ECHO | IEXTEN | ISIG);
        t.c_iflag &= ~(ICRNL | IXON | IXOFF);
        t.c_cc[VMIN] = 1;
        t.c_cc[VTIME] = 0;
        tcsetattr(st.in_fd, TCSANOW, &t);
    } else {
        tcsetattr(st.in_fd, TCSANOW, &st.saved);
    }
    st.raw_set = raw;
}

void host_init(bool tty) {
    State& st = state();
    st.in_fd = 0;
    st.out_fd = 1;
    st.in_tty = isatty(st.in_fd);
    st.out_tty = isatty(st.out_fd);
    if (st.in_tty && tcgetattr(st.in_fd, &st.saved) == 0) st.saved_ok = true;
    // The terminal size is the console window.
    winsize ws{};
    if (st.out_tty && ioctl(st.out_fd, TIOCGWINSZ, &ws) == 0 && ws.ws_col && ws.ws_row) {
        st.w = ws.ws_col;
        st.h = ws.ws_row;
    } else if (st.in_tty && ioctl(st.in_fd, TIOCGWINSZ, &ws) == 0 && ws.ws_col && ws.ws_row) {
        st.w = ws.ws_col;
        st.h = ws.ws_row;
    } else {
        st.w = 120;
        st.h = 30;
    }
    st.grid.assign(static_cast<size_t>(st.w) * st.h, Cell{});
    st.out_cp = st.in_cp = 936;
    if (tty && st.in_tty) set_raw_terminal(st, true);
    if (st.out_tty) {
        // Find the terminal's current cursor row so the virtual screen lines up with it.
        emit_raw("\x1b[6n");
        std::string resp;
        for (int tries = 0; tries < 50; ++tries) {
            if (!tty_ready(4)) continue;
            char ch;
            ssize_t n = ::read(st.in_fd, &ch, 1);
            if (n <= 0) break;
            resp += ch;
            if (ch == 'R') break;
        }
        int row = 0, col = 0;
        size_t esc = resp.find("\x1b[");
        if (esc != std::string::npos && std::sscanf(resp.c_str() + esc + 2, "%d;%dR", &row, &col) == 2) {
            st.cy = std::clamp(row - 1, 0, st.h - 1);
            st.cx = std::clamp(col - 1, 0, st.w - 1);
        } else {
            st.pending_bytes += resp;
        }
    }
}

void host_shutdown() {
    State& st = state();
    if (st.out_tty) emit_raw("\x1b[0m\x1b[?25h");
    set_raw_terminal(st, false);
}

void handle_client(int fd, std::atomic<int>& attached, std::atomic<bool>& ever_attached) {
    bool here = false;
    u32 op = 0;
    std::vector<u8> body;
    while (conproto::recv_frame(fd, op, body)) {
        proto::BufIn in(body);
        proto::BufOut o;
        if (op == conproto::Attach) {
            (void)in.r64();
            if (!here) {
                here = true;
                ever_attached.store(true);
                attached.fetch_add(1);
            }
            o.w32(0);
        } else if (op == conproto::GetServerPid) {
            o.w32(0);
            o.w32(static_cast<u32>(::getpid()));
        } else if (op == conproto::RawRead) {
            u32 kind = in.r32(), len = in.r32();
            (void)kind;
            State& st = state();
            std::lock_guard lk(st.mu);
            u16 tmp[4096];
            u32 want = std::min<u32>(len, 4096 * 2);
            std::u16string u16;
            if (st.in_mode & ENABLE_LINE_INPUT) {
                u16.clear();
                if (!st.pending_line.empty()) u16 = st.pending_line;
                else {
                    u16 = read_console_line(st, want, false);
                    u16 += u"\r\n";
                }
                std::string bytes = utf16_to_bytes(st.in_cp, u16);
                u16.clear();
                std::string outb = bytes.substr(0, std::min<size_t>(bytes.size(), len));
                (void)tmp;
                o.w32(0);
                o.w32(static_cast<u32>(outb.size()));
                if (!outb.empty()) o.raw(outb.data(), outb.size());
            } else {
                read_console_raw(st, u16, std::min<u32>(len, 4096));
                std::string outb = utf16_to_bytes(st.in_cp, u16);
                o.w32(0);
                o.w32(static_cast<u32>(outb.size()));
                if (!outb.empty()) o.raw(outb.data(), outb.size());
            }
        } else if (op == conproto::RawWrite) {
            u32 kind = in.r32();
            (void)kind;
            std::string d(reinterpret_cast<const char*>(in.p + in.at), in.n - in.at);
            State& st = state();
            std::lock_guard lk(st.mu);
            std::string bytes = st.out_partial + d;
            st.out_partial.clear();
            // Keep an incomplete multibyte tail for the next write.
            size_t keep = 0;
            if (st.out_cp != 65001 && bytes.size() > 1) {
                u8 last = static_cast<u8>(bytes.back());
                if (last >= 0x81 && last <= 0xFE) keep = 1;
            } else if (st.out_cp == 65001 && !bytes.empty()) {
                u8 last = static_cast<u8>(bytes.back());
                if (last >= 0xC0) {
                    size_t need = (last >= 0xF0) ? 4 : (last >= 0xE0) ? 3 : (last >= 0xC0) ? 2 : 1;
                    if (need > bytes.size() || (need > 1 && !(static_cast<u8>(bytes[bytes.size() - need]) >= 0xC0))) keep = 0;
                }
            }
            if (keep && bytes.size() > keep) {
                st.out_partial = bytes.substr(bytes.size() - keep);
                bytes.resize(bytes.size() - keep);
            }
            write_text(st, bytes_to_utf16(st.out_cp, bytes));
            o.w32(0);
            o.w32(static_cast<u32>(d.size()));
        } else if (op == conproto::Issue) {
            std::vector<u8> rsp;
            issue(body, rsp);
            o.b = std::move(rsp);
        } else {
            o.w32(0xC000000D);
        }
        if (!conproto::send_frame(fd, op, o.b)) break;
    }
    ::close(fd);
    if (here) attached.fetch_sub(1);
}

}  // namespace

int run_console_host(const char* sock_path, const char* mode, int verbose) {
    g_verbose = verbose;
    bool tty = mode && std::strcmp(mode, "tty") == 0;
    host_init(tty);
    int lfd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        host_shutdown();
        return 1;
    }
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    if (std::strlen(sock_path) + 1 > sizeof(a.sun_path)) {
        host_shutdown();
        return 1;
    }
    std::strcpy(a.sun_path, sock_path);
    ::unlink(sock_path);
    if (::bind(lfd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 || ::listen(lfd, 32) != 0) {
        ::close(lfd);
        host_shutdown();
        return 1;
    }
    std::atomic<int> attached{0};
    std::atomic<bool> ever_attached{false};
    for (;;) {
        if (ever_attached.load() && attached.load() == 0) break;
        pollfd p{lfd, POLLIN, 0};
        int pr = ::poll(&p, 1, 200);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;
        int fd = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        std::thread(handle_client, fd, std::ref(attached), std::ref(ever_attached)).detach();
    }
    ::close(lfd);
    ::unlink(sock_path);
    host_shutdown();
    return 0;
}

}  // namespace nt
