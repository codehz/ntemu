#pragma once
#include "nt.hpp"

namespace nt::gdi_detail {
// Both axes start on an included pixel and stop at an excluded endpoint.
// EngStretchBlt samples destination centers in physical order, mirroring
// the source before sampling (so exact boundaries reverse their tie break).
inline i64 sample_axis(i64 p, i64 d, i64 end, i64 s, i64 last) {
    u64 dst = d < end ? u64(end)-d : u64(d)-end;
    u64 src = s < last ? u64(last)-s : u64(s)-last;
    if (!dst || !src) return s;
    u64 i = d < end ? u64(p)-d : u64(p)-end-1;
    // Unsigned differences span the full signed coordinate range. For a
    // covered pixel i < dst, even the biased product fits in 128 bits.
    u64 offset = (__uint128_t(i)*src + src/2) / dst;
    if (d > end) offset = src-1-offset;
    return s < last ? u64(s)+offset : u64(s)-offset;
}
}  // namespace nt::gdi_detail
