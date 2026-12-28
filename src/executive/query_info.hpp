#pragma once

#include <cstring>
#include <string_view>

#include "nt.hpp"

namespace nt {

template <typename T>
inline NTSTATUS put_fixed(u64 buf, u32 len, u32* ret, const T& v) {
    if (ret) *ret = sizeof(T);
    if (len < sizeof(T)) return st::INFO_LENGTH_MISMATCH;
    std::memcpy(gp<void>(buf), &v, sizeof(T));
    return st::SUCCESS;
}

inline NTSTATUS put_ustring_info(u64 buf, u32 len, u32* ret, std::u16string_view v) {
    u32 need = sizeof(UnicodeString) + static_cast<u32>(v.size() * 2 + 2);
    if (ret) *ret = need;
    if (len < need) return st::INFO_LENGTH_MISMATCH;
    auto* us = gp<UnicodeString>(buf);
    us->Length = static_cast<u16>(v.size() * 2);
    us->MaximumLength = static_cast<u16>(v.size() * 2 + 2);
    us->pad = 0;
    us->Buffer = buf + sizeof(UnicodeString);
    if (!v.empty()) std::memcpy(gp<void>(us->Buffer), v.data(), v.size() * 2);
    *gp<char16_t>(us->Buffer + v.size() * 2) = 0;
    return st::SUCCESS;
}

}  // namespace nt
