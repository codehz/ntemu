#include "host_internal.hpp"
#include <unistd.h>
#include <cstring>

namespace nt::console_host {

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

}  // namespace nt::console_host
