#include "policy_algorithm.hpp"

#include <cstring>

namespace nt::policy {
namespace {

inline u32 rotate_right(u32 x, u32 n) noexcept {
    n &= 31;
    return n ? (x >> n) | (x << (32 - n)) : x;
}

inline u32 rotate_left(u32 x, u32 n) noexcept {
    n &= 31;
    return n ? (x << n) | (x >> (32 - n)) : x;
}

inline u32 read_be32(const u8* p) noexcept {
    return (static_cast<u32>(p[0]) << 24) | (static_cast<u32>(p[1]) << 16) |
           (static_cast<u32>(p[2]) << 8) | p[3];
}

inline void write_be32(u8* p, u32 v) noexcept {
    p[0] = static_cast<u8>(v >> 24);
    p[1] = static_cast<u8>(v >> 16);
    p[2] = static_cast<u8>(v >> 8);
    p[3] = static_cast<u8>(v);
}

template <typename T>
inline T read_native(const u8* p) noexcept {
    T v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

template <typename T>
inline void write_native(u8* p, T v) noexcept {
    std::memcpy(p, &v, sizeof(v));
}

// The request ladder constants are the seed's two 32-bit key words and the
// four multipliers derived from its bytes. The response ladder inlines its
// constants directly so the arithmetic stays close to winbrand's loop.
constexpr u32 kKeyWord0 = 0xc81ecb17u;
constexpr u32 kKeyWord1 = 0xb1b54a58u;
constexpr u32 kFactor0 = 0x4a58u;
constexpr u32 kFactor1 = 0xcb17u;
constexpr u32 kFactor2 = 0xb1b5u;
constexpr u32 kFactor3 = 0xc81eu;

// First-stage plaintext: status, nonce placeholder, type, edition, limit,
// followup and a trailing word.
constexpr u8 kStage1Plain[64] = {
    0x06, 0x00, 0x00, 0x00, 0x34, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x08, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x8d, 0x71, 0x07, 0x00, 0x04, 0x00, 0x00, 0x00,
    0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
    0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x8d, 0x71, 0x07, 0x00,
};

// Second-stage plaintext: status zero and the echoed nonce, plus the trailing
// word. The nonce bytes are filled in by build_answer.
constexpr u8 kStage2Plain[20] = {
    0x02, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x08, 0x00, 0x00, 0x00,
};

// Fixed A0-byte table emitted as the second answer record.
constexpr u8 kResponseTable[160] = {
    0x95, 0x97, 0x99, 0xc4, 0x2f, 0x89, 0xc6, 0x57, 0x24, 0x4e, 0x89, 0x6e, 0x58, 0x98, 0x8d, 0x2f,
    0x22, 0xd9, 0xde, 0xbf, 0x11, 0x69, 0x56, 0xdc, 0x39, 0xf1, 0xe6, 0x44, 0xbb, 0x2e, 0xb3, 0x4c,
    0xa9, 0x08, 0x59, 0x23, 0x9a, 0x62, 0x56, 0x6e, 0x7b, 0xda, 0xd3, 0xf1, 0x1e, 0x22, 0x42, 0x53,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x14, 0x02, 0x0f, 0x0c, 0x16, 0x19, 0x1c, 0x09, 0x03, 0x15, 0x06, 0x1d, 0x1f, 0x1f, 0x1f, 0x1f,
    0x1f, 0x1f, 0x1f, 0x1f, 0x1f, 0x1f, 0x1f, 0x1f, 0x1f, 0x1f, 0x1f, 0x1f, 0x1f, 0x1f, 0x1f, 0x1f,
};

// Fixed eight-byte seed emitted as the third answer record.
constexpr u8 kRequestSeed[8] = {0x5e, 0x60, 0x69, 0xab, 0x7f, 0x13, 0xf1, 0x07};

// State carried between blocks: the previous block's plaintext words and its
// two ciphertext words. The ladder mixes the carried words into each block, so
// it is not restartable per block.
struct LadderState {
    u32 plain0, plain1;
    u32 prevCipher0, prevCipher1;
};

struct Request {
    bool valid = false;
    u8 nonce[8] = {};
    u32 edition = 0;
    u32 recordCount = 0;
};

void seal_block(LadderState& state, u32 plain0, u32 plain1, u32& cipher0, u32& cipher1) noexcept {
    const u32 prevPlain0 = state.plain0, prevPlain1 = state.plain1;
    u32 b = plain1 ^ state.prevCipher1;
    u32 a = plain0 ^ (rotate_right(b ^ 0x7f1137fu, 0x1cu) * 0x605eu) ^ rotate_right(b, 0x1eu) ^ state.prevCipher0;
    b ^= ((a ^ 0x605eu) * 0xab69u) ^ (a >> 3);
    a ^= rotate_right(b + 0xab69605eu, 0x11u) * 0x137fu - rotate_right(b, 0xeu);
    b ^= rotate_right(a + 0xab69605eu, 0x1du) * 0x7f1u + rotate_right(a, 0x12u);
    a ^= rotate_right(b + 0xf80eec81u, 1) * 0x605eu - rotate_right(b, 6);
    b ^= (rotate_right(a, 3) - 0xab69u) * 0x137fu;
    a ^= b ^ 0xac987321u;
    b ^= rotate_right(a ^ 0xab69u, 0x1bu) * 0x7f1u + rotate_right(a, 0x19u);
    a ^= rotate_right(b, 9) + (b ^ 0x137fu) * 0x605eu;
    b ^= rotate_right(a + 0xf80eec81u, 6) * 0xab69u + rotate_right(a, 0x19u);
    a ^= rotate_right(0x7f1u ^ b, 0x1eu) * 0x137fu + (b >> 2);
    u32 r = b ^ 0xab69605eu;
    r ^= a - 0x7f1u;
    a ^= (rotate_right(~r, 5) + 0x605eu) * 0x7f1u;
    r ^= ((a ^ 0x7f1u) * 0xab69u) ^ (a >> 10);
    a ^= (rotate_right(r ^ 0xab69605eu, 0xcu) * 0x137fu) ^ rotate_right(r, 0xau);
    r ^= rotate_right(a + 0x54969fa2u, 0xeu) * 0x7f1u - rotate_right(a, 0x18u);
    a ^= rotate_right(r + 0x7f1137fu, 0xf) * 0x605eu + rotate_right(r, 0x1eu);
    r ^= rotate_right(a, 6) ^ (a ^ 0x137fu) * 0xab69u;
    a ^= 0x7f1137fu - (r ^ 0xab69605eu);
    r ^= rotate_right(a ^ 0xab69u, 0x1au) * 0x7f1u - rotate_right(a, 0x1eu);
    a ^= (r - 0x137fu) * 0x605eu - (r >> 0xd);
    r ^= rotate_right(a + 0x7f1137fu, 9) * 0xab69u - rotate_right(a, 0x1eu);
    a ^= rotate_right(r + 0x54969fa2u, 0x1bu) * 0x137fu + rotate_right(r, 0x16);
    cipher1 = r ^ prevPlain1 ^ a ^ 0xac987321u;
    cipher0 = a ^ prevPlain0;
    state.plain0 = plain0;
    state.plain1 = plain1;
    state.prevCipher0 = cipher0;
    state.prevCipher1 = cipher1;
}

void unround_request_block(u32& low, u32& high) noexcept {
    const u32 preLow = low ^ kKeyWord0 ^ kKeyWord1;
    u32 ecx = ((kFactor2 ^ preLow) * kFactor1) ^ (preLow >> 8);
    high ^= ecx;
    low = preLow;
    ecx = rotate_right(kKeyWord0 - high, 0xbu) * kFactor2 - rotate_right(high, 0xcu);
    low ^= ecx;
    ecx = rotate_right(kKeyWord0 ^ low, 0x18u) * kFactor0 - rotate_right(low, 0x1eu);
    high ^= ecx;
    ecx = (rotate_right(high - kKeyWord1, 4) * kFactor3) ^ rotate_right(high, 9);
    low ^= ecx;
    ecx = rotate_right(kKeyWord1 - low, 0xau) * kFactor1 + rotate_right(low, 4);
    high ^= ecx;
    ecx = rotate_right(high ^ kFactor3, 0x1cu) * kFactor2 - rotate_right(high, 0x10u);
    low ^= ecx;
    high ^= (kFactor2 ^ low) * kFactor0 - rotate_right(low, 7);
    low ^= high - kFactor3 - kKeyWord1;
    high ^= (rotate_right(kKeyWord1 - low, 9) * kFactor1) ^ rotate_right(low, 0xbu);
    low ^= (high - kFactor1) * kFactor2 - (high >> 0xdu);
    high ^= (rotate_left(low - kFactor1, 3) * kFactor0) ^ (low >> 0xfu);
    high ^= ((kFactor3 ^ low) * kFactor0) ^ (low >> 1);
    low ^= (rotate_right(high, 0xfu) - kFactor3) * kFactor0;
    high ^= (rotate_right(low ^ kFactor0, 0x1au) * kFactor1) ^ rotate_right(low, 3);
    ecx = ((high ^ kFactor3) * kFactor2) ^ rotate_right(high, 0xau);
    low ^= ecx;
    high ^= low - kKeyWord0 - kFactor0;
    low ^= (rotate_right(~high, 3) + kFactor3) * kFactor1;
    high ^= (rotate_right(low, 0xfu) ^ kFactor1) * kFactor0;
    low ^= (high - kFactor0) * kFactor2 - (high >> 6);
    high ^= kKeyWord0 - (low ^ kKeyWord1);
    low ^= rotate_right(high ^ kFactor1, 0x1cu) * kFactor3 + rotate_right(high, 0x1bu);
    high ^= rotate_right(low + kKeyWord1, 9) * kFactor1 - rotate_right(low, 0xau);
    low ^= rotate_right(kKeyWord0 ^ high, 0xfu) * kFactor2 + rotate_right(high, 7);
}

Request decode_request(const u8* data, u32 length) noexcept {
    Request result;
    if (length < 16 || ((length - 8) & 7)) return result;
    const u32 sealedLength = length - 8;
    if (sealedLength > 0x400) return result;

    u8 plain[0x400];
    u32 prevCipherLow = 0xffffffffu, prevCipherHigh = 0;
    u32 prevPlainLow = 0, prevPlainHigh = 0;
    for (u32 offset = 0; offset < sealedLength; offset += 8) {
        const u32 cipherLow = read_be32(data + offset);
        const u32 cipherHigh = read_be32(data + offset + 4);
        const u32 mixedLow = cipherLow ^ prevPlainLow;
        u32 low = (cipherHigh ^ prevPlainHigh) ^ mixedLow;
        u32 high = mixedLow;
        unround_request_block(low, high);
        const u32 plainHigh = low ^ prevCipherLow;
        const u32 plainLow = (high ^ prevCipherHigh) ^ (low - kFactor0) ^ kKeyWord0;
        write_be32(plain + offset, plainLow);
        write_be32(plain + offset + 4, plainHigh);
        prevPlainLow = plainLow;
        prevPlainHigh = plainHigh;
        prevCipherLow = cipherHigh;
        prevCipherHigh = cipherLow;
    }

    const u64 checksum = read_native<u64>(data + sealedLength);
    u8 digest = 0;
    for (u32 i = 0; i < sealedLength; ++i) digest ^= plain[i];
    if (checksum != digest) return result;

    u32 count = 0;
    u32 size = 0;
    std::memcpy(&count, plain, 4);
    std::memcpy(&size, plain + 4, 4);
    result.recordCount = count;
    if (!count || count > 16 || size > sealedLength - 8) return result;

    bool haveNonce = false;
    u32 offset = 8;
    for (u32 i = 0; i < count; ++i) {
        if (offset + 4 > 8 + size) return result;
        u32 recordLength = 0;
        std::memcpy(&recordLength, plain + offset, 4);
        if (offset + 4 + recordLength > 8 + size) return result;
        const u8* value = plain + offset + 4;
        if (i == 3 && recordLength == 8) {
            std::memcpy(result.nonce, value, 8);
            haveNonce = true;
        }
        if (i + 1 == count && recordLength == 4) std::memcpy(&result.edition, value, 4);
        offset += 4 + recordLength;
    }
    if (offset != 8 + size || !haveNonce) return result;
    result.valid = true;
    return result;
}

}  // namespace

u32 build_answer(u8* out, u32 capacity, const u8* request, u32 requestLength) noexcept {
    u32 recordOffset[3] = {};
    u32 recordLength[3] = {};
    u32 offset = 0;
    for (u32 i = 0; i < 3 && offset + 4 <= requestLength; ++i) {
        u32 n = 0;
        std::memcpy(&n, request + offset, 4);
        if (offset + 4 + n > requestLength) return 0;
        recordOffset[i] = offset + 4;
        recordLength[i] = n;
        offset += 4 + n;
    }
    const Request requestInfo = decode_request(request + recordOffset[0], recordLength[0]);
    const bool second = requestInfo.valid && requestInfo.recordCount == 4;
    const u32 cipherLength = second ? 32 : 64;
    const u32 recordSize = cipherLength + 8;
    const u32 fixedSize = 4 + recordSize + 4 + sizeof(kResponseTable) + 4 + sizeof(kRequestSeed);
    if (capacity < fixedSize) return 0;

    u8 plain[64] = {};
    if (second) {
        std::memcpy(plain, kStage2Plain, sizeof(kStage2Plain));
        std::memcpy(plain + 20, requestInfo.nonce, 8);
        std::memcpy(plain + 28, requestInfo.nonce + 4, 4);
    } else {
        std::memcpy(plain, kStage1Plain, sizeof(kStage1Plain));
        if (requestInfo.valid) {
            std::memcpy(plain + 20, requestInfo.nonce, 8);
            if (requestInfo.edition) std::memcpy(plain + 40, &requestInfo.edition, 4);
        } else if (recordLength[2] == 8) {
            std::memcpy(plain + 20, request + recordOffset[2], 8);
        }
    }

    u8 sealed[80] = {};
    LadderState ladder{0, 0, 0, 0xffffffffu};
    for (u32 off = 0; off < cipherLength; off += 8) {
        u32 cipher0 = 0, cipher1 = 0;
        seal_block(ladder, read_be32(plain + off), read_be32(plain + off + 4), cipher0, cipher1);
        write_be32(sealed + off, cipher0);
        write_be32(sealed + off + 4, cipher1);
    }
    u8 checksum = 0;
    for (u32 i = 0; i < cipherLength; ++i) checksum ^= plain[i];
    sealed[cipherLength] = checksum;
    for (u32 i = cipherLength + 1; i < recordSize; ++i) sealed[i] = 0;

    u32 written = 0;
    auto append = [&](const u8* src, u32 n) {
        write_native<u32>(out + written, n);
        std::memcpy(out + written + 4, src, n);
        written += 4 + n;
    };
    append(sealed, recordSize);
    append(kResponseTable, sizeof(kResponseTable));
    append(kRequestSeed, sizeof(kRequestSeed));
    return written;
}

}  // namespace nt::policy
