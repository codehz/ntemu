#include "host_internal.hpp"
#include <unistd.h>
#include <cstring>
#include <iconv.h>

namespace nt::console_host {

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

}  // namespace nt::console_host
