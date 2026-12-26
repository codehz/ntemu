// The console host: owns console state and turns Windows console requests into terminal I/O.
#include "console.hpp"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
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
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "conproto.hpp"
#include "log.hpp"
#include "protocol.hpp"

namespace nt {

namespace {

constexpr u32 kProcessedOutput = 0x1, kWrapAtEol = 0x2;
constexpr u32 kProcessedInput = 0x1, kLineInput = 0x2, kEchoInput = 0x4;

struct State {
    std::mutex mu;
    u32 in_cp = 936, out_cp = 936;
    u32 in_mode = kProcessedInput | kLineInput | kEchoInput;
    u32 out_mode = kProcessedOutput | kWrapAtEol;
    int w = 80, h = 25, cx = 0, cy = 0;
    u16 attr = 7;
    std::u16string title = u"NtEmu";
};

State& state() {
    static State s;
    return s;
}

std::string utf16_to_utf8(const std::u16string& s) {
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        u32 cp = s[i];
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < s.size() && s[i + 1] >= 0xDC00 && s[i + 1] <= 0xDFFF)
            cp = 0x10000 + ((cp - 0xD800) << 10) + (s[++i] - 0xDC00);
        if (cp < 0x80) out.push_back(static_cast<char>(cp));
        else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 63)));
        } else if (cp < 0x10000) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 63)));
            out.push_back(static_cast<char>(0x80 | (cp & 63)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 63)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 63)));
            out.push_back(static_cast<char>(0x80 | (cp & 63)));
        }
    }
    return out;
}

std::u16string utf8_to_utf16(const std::string& s) {
    std::u16string out;
    for (size_t i = 0; i < s.size();) {
        u8 c = static_cast<u8>(s[i++]);
        u32 cp = c;
        int need = 0;
        if (c >= 0xF0) { cp = c & 7; need = 3; }
        else if (c >= 0xE0) { cp = c & 15; need = 2; }
        else if (c >= 0xC0) { cp = c & 31; need = 1; }
        for (int k = 0; k < need && i < s.size(); ++k) cp = (cp << 6) | (static_cast<u8>(s[i++]) & 63);
        if (cp >= 0x10000) {
            cp -= 0x10000;
            out += static_cast<char16_t>(0xD800 + (cp >> 10));
            out += static_cast<char16_t>(0xDC00 + (cp & 0x3FF));
        } else out += static_cast<char16_t>(cp);
    }
    return out;
}

std::string cp_from_utf16(u32 cp, const std::u16string& s) {
    if (cp == 65001 || cp == 0 || cp == 1200) return utf16_to_utf8(s);
    std::string out;
    for (char16_t ch : s) out.push_back(ch < 0x80 ? static_cast<char>(ch) : '?');
    return out;
}

std::u16string cp_to_utf16(u32 cp, const std::string& s) {
    if (cp == 1200) return std::u16string(reinterpret_cast<const char16_t*>(s.data()), s.size() / 2);
    if (cp == 65001 || cp == 0) return utf8_to_utf16(s);
    std::u16string out;
    for (u8 c : s) out += static_cast<char16_t>(c);
    return out;
}

void write_out(const std::string& s) {
    size_t off = 0;
    while (off < s.size()) {
        ssize_t n = ::write(1, s.data() + off, s.size() - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return;
        off += static_cast<size_t>(n);
    }
}

bool read_input(std::string& out, size_t max) {
    char buf[1024];
    out.clear();
    for (;;) {
        ssize_t n = ::read(0, buf, std::min<size_t>(sizeof(buf), max ? max - out.size() : sizeof(buf)));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        out.append(buf, static_cast<size_t>(n));
        return true;
    }
}

void issue(const std::vector<u8>& body, std::vector<u8>& rsp) {
    proto::BufIn in(body);
    (void)in.r32();  // tag
    u32 con = in.r32();
    u32 api = in.r32();
    u32 dsize = in.r32();
    std::string desc;
    if (dsize && dsize <= in.n - in.at) {
        desc.assign(reinterpret_cast<const char*>(in.p + in.at), dsize);
        in.at += dsize;
    } else {
        desc.assign(dsize, '\0');
    }
    u32 nin_extra = in.r32();
    std::vector<std::string> inputs;
    for (u32 i = 0; i < nin_extra && in.ok; ++i) {
        u32 n = in.r32();
        std::string d;
        if (in.at + n <= in.n) {
            d.assign(reinterpret_cast<const char*>(in.p + in.at), n);
            in.at += n;
        }
        inputs.push_back(std::move(d));
    }
    u32 nout_extra = in.r32();
    std::vector<u32> out_sizes;
    for (u32 i = 0; i < nout_extra && in.ok; ++i) out_sizes.push_back(in.r32());

    auto get16 = [&](size_t off) -> u16 {
        u16 v = 0;
        if (off + 2 <= desc.size()) std::memcpy(&v, desc.data() + off, 2);
        return v;
    };
    auto get32 = [&](size_t off) -> u32 {
        u32 v = 0;
        if (off + 4 <= desc.size()) std::memcpy(&v, desc.data() + off, 4);
        return v;
    };
    auto set16 = [&](size_t off, u16 v) {
        if (off + 2 <= desc.size()) std::memcpy(desc.data() + off, &v, 2);
    };
    auto set32 = [&](size_t off, u32 v) {
        if (off + 4 <= desc.size()) std::memcpy(desc.data() + off, &v, 4);
    };
    auto coord = [](int x, int y) { return static_cast<u32>(static_cast<u16>(x)) | (static_cast<u32>(static_cast<u16>(y)) << 16); };

    State& st = state();
    std::lock_guard lk(st.mu);
    NTSTATUS status = st::SUCCESS;
    u64 info = 0;
    std::vector<std::string> outdata;

    switch (api) {
        case 0x01000000: {  // GetConsoleCP {CodePage, Output}
            bool is_out = desc.size() > 4 && static_cast<u8>(desc[4]) != 0;
            set32(0, is_out ? st.out_cp : st.in_cp);
            break;
        }
        case 0x01000001: {  // GetConsoleMode {Mode}
            bool is_in = con == static_cast<u32>(ConKind::Input) || con == static_cast<u32>(ConKind::CurrentIn);
            set32(0, is_in ? st.in_mode : st.out_mode);
            break;
        }
        case 0x01000002: {  // SetConsoleMode {Mode}
            bool is_in = con == static_cast<u32>(ConKind::Input) || con == static_cast<u32>(ConKind::CurrentIn);
            if (is_in) st.in_mode = get32(0);
            else st.out_mode = get32(0);
            break;
        }
        case 0x01000003:  // GetNumberOfConsoleInputEvents {ReadyEvents}
            set32(0, 0);
            break;
        case 0x01000004:  // GetConsoleInput {NumRecords, Flags, Unicode}
            set32(0, 0);
            break;
        case 0x01000005: {  // ReadConsole
            std::string bytes;
            bool unicode = !desc.empty() && static_cast<u8>(desc[0]) != 0;
            u32 cap = out_sizes.empty() ? 4096 : out_sizes[0];
            if (read_input(bytes, unicode ? cap / 2 : cap)) {
                std::u16string text = cp_to_utf16(st.in_cp, bytes);
                std::string conv = unicode ? std::string(reinterpret_cast<const char*>(text.data()), text.size() * 2)
                                           : cp_from_utf16(st.in_cp, text);
                if (conv.size() > cap) conv.resize(cap);
                outdata.push_back(conv);
                set32(16, static_cast<u32>(conv.size()));
                info = conv.size();
            }
            break;
        }
        case 0x01000006: {  // WriteConsole {NumBytes, Unicode} + input data
            if (desc.size() < 5) {
                status = st::INVALID_PARAMETER;
                break;
            }
            bool unicode = static_cast<u8>(desc[4]) != 0;
            std::string bytes;
            for (auto& s : inputs) bytes += s;
            std::u16string text = unicode ? cp_to_utf16(1200, bytes) : cp_to_utf16(st.out_cp, bytes);
            std::string u8 = utf16_to_utf8(text);
            write_out(u8);
            set32(0, static_cast<u32>(bytes.size()));
            info = bytes.size();
            break;
        }
        case 0x01000008: {  // GetConsoleLangId {LangId}
            u16 lang = 0x0804;
            set16(0, lang);
            break;
        }
        case 0x02000007: {  // GetConsoleScreenBufferInfo
            // {Size, CursorPosition, ScrollPosition, Attributes, CurrentWindowSize, MaxWindowSize,
            //  PopupAttributes, FullscreenSupported, ColorTable[16]}
            set32(0x00, coord(st.w, st.h));
            set32(0x04, coord(st.cx, st.cy));
            set32(0x08, 0);
            set16(0x0C, st.attr);
            set32(0x0E, coord(st.w, st.h));
            set32(0x12, coord(st.w, st.h));
            set16(0x16, 0xF5);
            if (desc.size() > 0x18) desc[0x18] = 0;
            static const u32 colors[16] = {0x0C0C0C, 0xDA3700, 0x0EA113, 0xDD963A, 0x1F0FC5, 0x981788, 0x009CC1, 0xCCCCCC,
                                           0x767676, 0xFF783B, 0x0CC616, 0xD6D661, 0x5648E7, 0x9E00B4, 0xA5F1F9, 0xF2F2F2};
            for (int i = 0; i < 16; ++i) set32(0x1C + 4 * i, colors[i]);
            break;
        }
        case 0x0200000a: {  // SetCursorPosition {CursorPosition}
            int x = static_cast<int16_t>(get16(0)), y = static_cast<int16_t>(get16(2));
            if (x < 0 || y < 0 || x >= st.w || y >= st.h) {
                status = st::INVALID_PARAMETER;
                break;
            }
            st.cx = x;
            st.cy = y;
            break;
        }
        case 0x0200000d:  // SetTextAttribute {Attributes}
            st.attr = get16(0);
            break;
        case 0x02000014: {  // SetConsoleTitle {Unicode} + input data
            bool unicode = !desc.empty() && static_cast<u8>(desc[0]) != 0;
            std::string bytes;
            for (auto& s : inputs) bytes += s;
            st.title = cp_to_utf16(unicode ? 1200 : st.out_cp, bytes);
            while (!st.title.empty() && st.title.back() == 0) st.title.pop_back();
            break;
        }
        case 0x02000013: {  // GetConsoleTitle {TitleLength, Unicode, Original}
            bool unicode = desc.size() > 4 && static_cast<u8>(desc[4]) != 0;
            std::string b = cp_from_utf16(unicode ? 1200 : st.out_cp, st.title);
            std::string z = b;
            z.append(unicode ? 2 : 1, '\0');
            if (!out_sizes.empty()) z.resize(std::min<size_t>(z.size(), out_sizes[0]));
            outdata.push_back(z);
            set32(0, static_cast<u32>(unicode ? st.title.size() : b.size()));
            info = z.size();
            break;
        }
        case 0x0200000b:  // FlushInputBuffer
        case 0x02000001:  // GenerateCtrlEvent
        case 0x02000002:  // SetActiveScreenBuffer
        case 0x02000000:  // FillConsoleOutput
        case 0x0200000c:  // SetScreenBufferInfo
        case 0x0200000e:  // SetScreenBufferSize
        case 0x0200000f:  // SetWindowInfo
            break;
        default:
            LOG_TRACE("[console-host] api %08x not handled", api);
            break;
    }

    proto::BufOut o;
    o.w32(status);
    o.w64(info);
    o.w32(static_cast<u32>(desc.size()));
    if (!desc.empty()) o.raw(desc.data(), desc.size());
    o.w32(static_cast<u32>(outdata.size()));
    for (auto& d : outdata) {
        o.w32(static_cast<u32>(d.size()));
        if (!d.empty()) o.raw(d.data(), d.size());
    }
    rsp = std::move(o.b);
    (void)nout_extra;
}

void handle_client(int fd, std::atomic<int>& clients) {
    u32 op = 0;
    std::vector<u8> body;
    while (conproto::recv_frame(fd, op, body)) {
        proto::BufIn in(body);
        proto::BufOut o;
        if (op == conproto::Attach) {
            (void)in.r64();
            o.w32(0);
        } else if (op == conproto::GetServerPid) {
            o.w32(0);
            o.w32(static_cast<u32>(::getpid()));
        } else if (op == conproto::RawRead) {
            u32 kind = in.r32(), len = in.r32();
            (void)kind;
            std::string d;
            if (len && read_input(d, len)) d.resize(std::min<size_t>(d.size(), len));
            o.w32(0);
            o.w32(static_cast<u32>(d.size()));
            if (!d.empty()) o.raw(d.data(), d.size());
        } else if (op == conproto::RawWrite) {
            u32 kind = in.r32();
            (void)kind;
            std::string d(reinterpret_cast<const char*>(in.p + in.at), in.n - in.at);
            write_out(utf16_to_utf8(cp_to_utf16(state().out_cp, d)));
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
    clients.fetch_sub(1);
}

}  // namespace

int run_console_host(const char* sock_path, const char* mode, int verbose) {
    g_verbose = verbose;
    bool tty = mode && std::strcmp(mode, "tty") == 0;
    if (tty && isatty(0)) {
        termios t;
        if (tcgetattr(0, &t) == 0) {
            t.c_lflag &= ~(ICANON | ECHO | IEXTEN);
            t.c_iflag &= ~(ICRNL | IXON);
            t.c_cc[VMIN] = 1;
            t.c_cc[VTIME] = 0;
            tcsetattr(0, TCSANOW, &t);
        }
    }
    int lfd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) return 1;
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    if (std::strlen(sock_path) + 1 > sizeof(a.sun_path)) return 1;
    std::strcpy(a.sun_path, sock_path);
    ::unlink(sock_path);
    if (::bind(lfd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 || ::listen(lfd, 32) != 0) {
        ::close(lfd);
        return 1;
    }
    std::atomic<int> clients{0};
    bool had_client = false;
    for (;;) {
        if (had_client && clients.load() == 0) break;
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
        had_client = true;
        clients.fetch_add(1);
        std::thread(handle_client, fd, std::ref(clients)).detach();
    }
    ::close(lfd);
    ::unlink(sock_path);
    return 0;
}

}  // namespace nt
