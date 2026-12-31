#pragma once

#include <memory>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include "nt.hpp"

namespace nt {
// SystemFunction040/041 preserve length and allow moving the buffer between
// calls. One independent protector per process or simulated logon.
class MemoryProtector {
    u8 key[32], legacy[24], iv[16];
    bool ready = RAND_priv_bytes(key, sizeof(key)) == 1 && RAND_priv_bytes(legacy, sizeof(legacy)) == 1 &&
                 RAND_bytes(iv, sizeof(iv)) == 1;
public:
    MemoryProtector() = default;
    MemoryProtector(const MemoryProtector&) = delete;
    MemoryProtector& operator=(const MemoryProtector&) = delete;
    ~MemoryProtector() {
        OPENSSL_cleanse(key, sizeof(key));
        OPENSSL_cleanse(legacy, sizeof(legacy));
        OPENSSL_cleanse(iv, sizeof(iv));
    }
    bool transform(bool encrypt, const u8* input, u8* output, int length) const {
        std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        int written, tail;
        bool short_block = length % 16;
        return ready && ctx && EVP_CipherInit_ex(ctx.get(), short_block ? EVP_des_ede3_cbc() : EVP_aes_256_cbc(),
                   nullptr, short_block ? legacy : key, iv, encrypt) && EVP_CIPHER_CTX_set_padding(ctx.get(), 0) &&
               EVP_CipherUpdate(ctx.get(), output, &written, input, length) && written == length &&
               EVP_CipherFinal_ex(ctx.get(), output + written, &tail) && !tail;
    }
};
}  // namespace nt
