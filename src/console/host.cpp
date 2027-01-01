// The console host: owns the virtual screen, input queue and Windows console APIs,
// and mirrors the screen to a Linux terminal with ANSI/VT sequences.
#include "console.hpp"

#include <fcntl.h>
#include "host_internal.hpp"
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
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

namespace nt::console_host {

State& state() {
    static State s;
    return s;
}

namespace {

// ---- console API dispatch ------------------------------------------------------------------

// Only process keepalives register, not per-thread I/O sockets. Membership
// must not wait for the screen lock while another client blocks on input.
std::mutex members_mu;
struct Member { u32 pid, group; int fd; };
std::vector<Member> members;
bool ever_attached = false;
u32 console_session = 0;  // Fixed by the first attachment under members_mu.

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
    std::unique_lock reader(st.reader, std::defer_lock);
    if (m.api == 0x01000005) reader.lock();
    std::unique_lock lk(st.mu, std::defer_lock);
    if (m.api != 0x02000001 && m.api != 0x03000029) lk.lock();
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
            m.set32(0, static_cast<u32>(st.keys.size()));
            break;
        case 0x01000004: {  // GetConsoleInput {NumRecords, Flags, Unicode}
            u16 flags = m.get16(4);
            bool unicode = m.desc.size() > 6 && static_cast<u8>(m.desc[6]) != 0;
            bool nowait = (flags & 2) != 0;
            bool peek = (flags & 1) != 0;
            if (!nowait) st.input.wait(lk, [&] { return !st.keys.empty() || st.input_closed; });
            if (st.keys.empty()) {
                m.set32(0, 0);
                break;
            }
            u32 cap = m.out_sizes.empty() ? 0 : m.out_sizes[0] / 20;
            std::string buf;
            u32 n = 0;
            while (n < cap && n < st.keys.size()) {
                put_record(buf, st.keys[n], unicode, st.in_cp);
                ++n;
            }
            if (!peek) st.keys.erase(st.keys.begin(), st.keys.begin() + n);
            m.set32(0, n);
            add_out(buf);
            info = buf.size();
            break;
        }
        case 0x01000005: {  // ReadConsole
            bool unicode = !m.desc.empty() && static_cast<u8>(m.desc[0]) != 0;
            u32 cap = m.out_sizes.empty() ? 0 : m.out_sizes[0];
            std::u16string text;
            if (cap) status = read_console(st, lk, text);
            if (status != st::SUCCESS || !cap) {
                m.set32(16, 0);
                break;
            }
            size_t take = std::min<size_t>(text.size(), cap / (unicode ? 2 : 1));
            std::string bytes;
            if (unicode) bytes.assign(reinterpret_cast<const char*>(text.data()), take * 2);
            else {
                bytes = utf16_to_bytes(st.in_cp, text.substr(0, take));
                while (bytes.size() > cap) {
                    take -= (bytes.size() - cap + 3) / 4;
                    bytes = utf16_to_bytes(st.in_cp, text.substr(0, take));
                }
            }
            st.pending_line = text.substr(take);
            m.set32(16, bytes.size());
            info = bytes.size();
            outdata.push_back(std::move(bytes));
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
        case 0x02000001: {  // GenerateConsoleCtrlEvent
            u32 event = m.get32(0), group = m.get32(4);
            if (m.desc.size() != 8 || event > 1) {
                status = st::INVALID_PARAMETER;
                break;
            }
            status = send_control(event, group);
            break;
        }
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
            flush_paint(st);
            break;
        case 0x02000007: {  // GetConsoleScreenBufferInfo
            m.set32(0x00, coord(st.w, st.h));
            m.set32(0x04, coord(st.cx, st.cy));
            // KernelBase reconstructs the inclusive rectangle from origin and extent.
            m.set32(0x08, coord(st.view.x, st.view.y));
            m.set16(0x0C, st.attr);
            m.set32(0x0E, coord(st.view.w, st.view.h));
            m.set32(0x12, coord(std::min(st.w, st.max_w), std::min(st.h, st.max_h)));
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
            if (nw < st.view.w || nh < st.view.h || nw > 1000 || nh > 1000) {
                status = st::INVALID_PARAMETER;
                break;
            }
            if (nw == st.w && nh == st.h) break;
            std::vector<Cell> ng(static_cast<size_t>(nw) * nh, Cell{u' ', st.attr});
            int cw = std::min(st.w, nw), chh = std::min(st.h, nh);
            for (int y = 0; y < chh; ++y)
                for (int x = 0; x < cw; ++x) ng[static_cast<size_t>(y) * nw + x] = st.at(x, y);
            st.w = nw;
            st.h = nh;
            st.grid.swap(ng);
            st.view.x = std::min(st.view.x, nw - st.view.w);
            st.view.y = std::min(st.view.y, nh - st.view.h);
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
            follow_cursor(st);
            break;
        }
        case 0x0200000b: {  // GetLargestWindowSize
            m.set32(0, coord(st.max_w, st.max_h));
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
        case 0x0200000e: {  // SetWindowInfo {BOOLEAN Absolute, padding, SMALL_RECT Window}
            if (m.desc.size() != 10) {
                status = st::INVALID_PARAMETER;
                break;
            }
            int left = static_cast<int16_t>(m.get16(2));
            int top = static_cast<int16_t>(m.get16(4));
            int right = static_cast<int16_t>(m.get16(6));
            int bottom = static_cast<int16_t>(m.get16(8));
            if (!m.desc[0]) {
                left += st.view.x;
                top += st.view.y;
                right += st.view.x + st.view.w - 1;
                bottom += st.view.y + st.view.h - 1;
            }
            int width = right - left + 1, height = bottom - top + 1;
            if (left < 0 || top < 0 || right >= st.w || bottom >= st.h ||
                width <= 0 || height <= 0 || width > st.max_w || height > st.max_h) {
                status = st::INVALID_PARAMETER;
                break;
            }
            set_viewport(st, {left, top, width, height});
            break;
        }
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
                const int first_row = y;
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
                st.mark(first_row, std::min(y, st.h - 1));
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
        case 0x03000029: {  // GetConsoleProcessList
            if (m.desc.size() != sizeof(u32) || m.out_sizes.size() != 1) {
                status = st::INVALID_PARAMETER;
                break;
            }
            std::lock_guard guard(members_mu);
            m.set32(0, members.size());
            size_t bytes = members.size() * sizeof(u32);
            if (bytes && bytes <= m.out_sizes[0]) {
                auto& ids = outdata.emplace_back();
                ids.reserve(bytes);
                for (auto& member : members)
                    ids.append(reinterpret_cast<const char*>(&member.pid), sizeof(member.pid));
            }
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
    // The terminal bounds the viewport, not the backing buffer.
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
    st.max_w = st.w;
    st.max_h = st.h;
    st.view = {0, 0, st.w, st.h};
    st.grid.assign(static_cast<size_t>(st.w) * st.h, Cell{});
    st.out_cp = st.in_cp = 936;
    if (tty && st.in_tty) set_raw_terminal(st, true);
    if (st.out_tty && st.in_tty) {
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

void handle_client(int fd) {
    u32 pid = 0;
    u32 op = 0;
    std::vector<u8> body;
    while (conproto::recv_frame(fd, op, body)) {
        proto::BufIn in(body);
        proto::BufOut o;
        if (op == conproto::Attach) {
            auto id = in.r64();
            auto group = in.r32();
            auto session = in.r32();
            std::lock_guard guard(members_mu);
            if (!in.ok || !id || id > UINT32_MAX || pid ||
                std::any_of(members.begin(), members.end(), [id](auto& m) { return m.pid == id; })) break;
            if (ever_attached && session != console_session) {
                o.w32(nt::st::ACCESS_DENIED);
                conproto::send_frame(fd, op, o.b);
                break;
            }
            o.w32(0);
            if (!conproto::send_frame(fd, op, o.b)) break;
            pid = static_cast<u32>(id);
            members.push_back({pid, group, fd});
            console_session = session;
            ever_attached = true;
            continue;
        } else if (op == conproto::GetServerPid) {
            o.w32(0);
            o.w32(static_cast<u32>(::getpid()));
        } else if (op == conproto::RawRead) {
            u32 kind = in.r32(), len = in.r32();
            (void)kind;
            State& st = state();
            std::lock_guard reader(st.reader);
            std::unique_lock lk(st.mu);
            std::u16string text;
            auto status = len ? read_console(st, lk, text) : st::SUCCESS;
            std::string bytes = utf16_to_bytes(st.in_cp, text);
            size_t count = std::min<size_t>(bytes.size(), len);
            o.w32(status);
            o.w32(count);
            if (count) o.raw(bytes.data(), count);
        } else if (op == conproto::RawWrite) {
            (void)in.r32(); // kind
            std::string d = in.rbytes(); // The length prefix is not console text.
            if (!in.ok || in.at != in.n) break;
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
    if (pid) {
        std::lock_guard guard(members_mu);
        std::erase_if(members, [fd](auto& m) { return m.fd == fd; });
    }
    ::close(fd);
}

}  // namespace

NTSTATUS send_control(u8 event, u32 group) {
    if (!event && group) return st::SUCCESS; // Ctrl+C cannot target a group.
    std::lock_guard guard(members_mu);
    NTSTATUS status = st::SUCCESS;
    for (auto& member : members) {
        if (group && group != member.group) continue;
        if (::send(member.fd, &event, 1, MSG_DONTWAIT | MSG_NOSIGNAL) != 1) status = st::UNSUCCESSFUL;
    }
    return status;
}

}  // namespace nt::console_host

namespace nt {

int run_console_host(const char* sock_path, const char* mode, int verbose) {
    using namespace console_host;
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
    // A late terminal must never replace the hidden fallback's listener.
    bool bound = ::bind(lfd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0;
    if (!bound || ::listen(lfd, 32) != 0) {
        LOG_INFO("[console] cannot listen on %s: %s", sock_path, std::strerror(errno));
        if (bound) ::unlink(sock_path);
        ::close(lfd);
        host_shutdown();
        return 1;
    }
    auto& st = state();
    st.input_closed = !st.raw_set;
    // The creator may fail before attaching or before creating its child.
    auto attach_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    for (;;) {
        {
            std::lock_guard guard(members_mu);
            if (ever_attached && members.empty()) break;
            if (!ever_attached && std::chrono::steady_clock::now() >= attach_deadline) break;
        }
        pollfd p[] = {{lfd, POLLIN, 0}, {st.raw_set && !st.input_closed ? st.in_fd : -1, POLLIN, 0}};
        int pr = ::poll(p, 2, 200);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (p[1].revents) pump_input(st);
        if (!(p[0].revents & POLLIN)) continue;
        int fd = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        std::thread(handle_client, fd).detach();
    }
    {
        std::lock_guard guard(st.mu);
        st.input_closed = true;
        st.input.notify_all();
    }
    ::close(lfd);
    ::unlink(sock_path);
    host_shutdown();
    return 0;
}

}  // namespace nt
