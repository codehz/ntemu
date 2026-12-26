#include "nt.hpp"

#include <algorithm>
#include <cwctype>

namespace nt {

std::u16string read_ustr(u64 ptr) {
    if (!ptr) return {};
    const auto* us = gp<const UnicodeString>(ptr);
    if (!us->Buffer || !us->Length) return {};
    size_t n = us->Length / 2;
    return std::u16string(gp<const char16_t>(us->Buffer), n);
}

std::u16string read_wide(u64 ptr, size_t chars) {
    if (!ptr) return {};
    return std::u16string(gp<const char16_t>(ptr), chars);
}

std::string narrow(const std::u16string& s) {
    std::string out;
    out.reserve(s.size());
    for (char16_t c : s) {
        if (c < 0x80) out.push_back(static_cast<char>(c));
        else if (c < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (c >> 6)));
            out.push_back(static_cast<char>(0x80 | (c & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xE0 | (c >> 12)));
            out.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (c & 0x3F)));
        }
    }
    return out;
}

std::u16string widen(const std::string& s) {
    std::u16string out;
    out.reserve(s.size());
    for (unsigned char c : s) out.push_back(static_cast<char16_t>(c));
    return out;
}

std::u16string upcase(std::u16string s) {
    for (char16_t& c : s) {
        if (c >= u'a' && c <= u'z') c = static_cast<char16_t>(c - u'a' + u'A');
    }
    return s;
}

}  // namespace nt
