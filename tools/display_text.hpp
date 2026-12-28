#pragma once
#include "display.hpp"
#include <iconv.h>

namespace nt {
template<class T> bool convert_text(const char* to, const char* from, const void* data,
                                    size_t bytes, std::basic_string<T>& out) {
    auto cd = iconv_open(to, from);
    if (cd == (iconv_t)-1) return false;
    out.resize(std::min(bytes, clipboard_limit) * (sizeof(T) == 1 ? 3 : 1));
    auto src = static_cast<char*>(const_cast<void*>(data));
    auto dst = reinterpret_cast<char*>(out.data());
    size_t left = out.size() * sizeof(T);
    bool ok = iconv(cd, &src, &bytes, &dst, &left) != size_t(-1);
    iconv_close(cd);
    out.resize(ok ? out.size() - left / sizeof(T) : 0);
    return ok;
}
}  // namespace nt
