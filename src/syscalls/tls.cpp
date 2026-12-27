// Private Schannel client transport: one memory-BIO connection per open file.
#include <arpa/inet.h>
#include <idn2.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <cstdlib>
#include <cstring>
#include "object.hpp"
#include "vm.hpp"

namespace nt {
namespace {
constexpr u32 init = 0x222000, handshake = 0x222004, encrypt_data = 0x222008,
              decrypt_data = 0x22200c, close_tls = 0x222010, peer_cert = 0x222014,
              offer_protocols = 0x222018, selected_protocol = 0x22201c;
constexpr u32 more = 0x90312, expired = 0x90317, internal = 0x80090304,
              invalid = internal + 4, sequence = 0x80090310, untrusted = 0x80090325;
constexpr size_t capacity = 65536;

struct TlsDevice final : File {
    std::unique_ptr<SSL, decltype(&SSL_free)> session{nullptr, SSL_free};
    bool started = false;

    u32 initialize(const std::string& host) {
        session.reset();
        started = false;
        if (host.empty() || host.find('\0') != host.npos) return invalid;
        std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
        if (!ctx || !SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION)) return internal;
        SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
        SSL_CTX_set_options(ctx.get(), SSL_OP_NO_RENEGOTIATION);
        const char* roots = std::getenv("SSL_CERT_FILE");
        if (!(roots && *roots ? SSL_CTX_load_verify_locations(ctx.get(), roots, nullptr)
                            : SSL_CTX_set_default_verify_paths(ctx.get()))) return untrusted;
        decltype(session) conn(SSL_new(ctx.get()), SSL_free);
        SSL* ssl = conn.get();
        if (!ssl) return internal;
        auto param = SSL_get0_param(ssl);
        unsigned char ip[16];
        if (inet_pton(AF_INET, host.c_str(), ip) == 1 || inet_pton(AF_INET6, host.c_str(), ip) == 1) {
            if (!X509_VERIFY_PARAM_set1_ip_asc(param, host.c_str())) return invalid;
        } else {
            for (unsigned char c : host)
                if (c < 128 && !std::isalnum(c) && c != '-' && c != '.') return invalid;
            uint8_t* ascii = nullptr;
            if (idn2_lookup_u8(reinterpret_cast<const uint8_t*>(host.c_str()), &ascii,
                               IDN2_NONTRANSITIONAL | IDN2_USE_STD3_ASCII_RULES) != IDN2_OK) return invalid;
            std::unique_ptr<uint8_t, decltype(&idn2_free)> owner(ascii, idn2_free);
            std::string dns(reinterpret_cast<char*>(ascii));
            if (dns.ends_with('.')) dns.pop_back();
            if (dns.empty() || dns.starts_with('.') || dns.ends_with('.') || dns.find("..") != dns.npos ||
                inet_pton(AF_INET, dns.c_str(), ip) == 1) return invalid;
            X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
            if (!X509_VERIFY_PARAM_set1_host(param, dns.c_str(), dns.size()) ||
                !SSL_set_tlsext_host_name(ssl, dns.c_str())) return internal;
        }
        SSL_set0_rbio(ssl, BIO_new(BIO_s_mem()));
        SSL_set0_wbio(ssl, BIO_new(BIO_s_mem()));
        if (!SSL_get_rbio(ssl) || !SSL_get_wbio(ssl)) return internal;
        SSL_set_connect_state(ssl);
        session = std::move(conn);
        return 0;
    }

    u32 run(u32 op, const std::string& input, u8* output, size_t& n) {
        if (op == init) return initialize(input);
        SSL* ssl = session.get();
        if (!ssl) return sequence;
        if (op == offer_protocols) {
            if (started || input.empty()) return sequence;
            return SSL_set_alpn_protos(ssl, reinterpret_cast<const u8*>(input.data()), input.size()) ? invalid : 0;
        }
        if (op == handshake) {
            if (SSL_is_init_finished(ssl) || started != !input.empty()) return sequence;
        } else if (!SSL_is_init_finished(ssl)) return sequence;
        if (op == selected_protocol) {
            const unsigned char* protocol = nullptr;
            unsigned length = 0;
            SSL_get0_alpn_selected(ssl, &protocol, &length);
            if (length) std::memcpy(output, protocol, length);
            n = length;
            return 0;
        }
        if (op == peer_cert) {
            auto cert = SSL_get0_peer_certificate(ssl);
            int len = cert ? i2d_X509(cert, nullptr) : 0;
            if (len <= 0 || size_t(len) > capacity || i2d_X509(cert, &output) != len) return internal;
            n = len;
            return 0;
        }
        if ((op == handshake || op == decrypt_data) && !input.empty()) {
            auto p = reinterpret_cast<const u8*>(input.data());
            if (input.size() < 5 || input.size() != 5u + p[3] * 256u + p[4]) return invalid;
            if (BIO_write(SSL_get_rbio(ssl), p, input.size()) != int(input.size())) {
                session.reset();
                return internal;
            }
        }
        started = true;
        ERR_clear_error();
        int rc;
        if (op == handshake) rc = SSL_do_handshake(ssl);
        else if (op == close_tls) rc = SSL_shutdown(ssl);
        else if (op == encrypt_data) rc = SSL_write(ssl, input.data(), input.size());
        else rc = SSL_read(ssl, output, capacity);
        u32 status = 0;
        if (rc <= 0 && !(rc == 0 && (op == close_tls || (op == encrypt_data && input.empty())))) {
            int err = SSL_get_error(ssl, rc);
            if (err == SSL_ERROR_WANT_READ && (op == handshake || op == decrypt_data)) {
                // A TLS 1.3 NewSessionTicket consumes a record without returning plaintext.
                status = op == handshake ? more : 0;
            } else if (err == SSL_ERROR_ZERO_RETURN) {
                return expired;
            } else {
                long verify = SSL_get_verify_result(ssl);
                session.reset();
                if (verify == X509_V_ERR_HOSTNAME_MISMATCH || verify == X509_V_ERR_IP_ADDRESS_MISMATCH)
                    return 0x80090322;
                if (verify == X509_V_ERR_CERT_HAS_EXPIRED || verify == X509_V_ERR_CERT_NOT_YET_VALID)
                    return 0x80090328;
                return verify != X509_V_OK ? untrusted : 0x80090326;
            }
        }
        if (op == decrypt_data) {
            if (rc > 0) n = rc;
            return status;
        }
        BIO* wire = SSL_get_wbio(ssl);
        size_t pending = BIO_ctrl_pending(wire);
        if (pending > capacity || (pending && BIO_read(wire, output, pending) != int(pending))) {
            session.reset();
            return internal;
        }
        n = pending;
        return status;
    }
};
}  // namespace

std::shared_ptr<File> tls_open() {
    auto f = std::make_shared<TlsDevice>();
    f->dev = File::Dev::Tls;
    return f;
}

NTSTATUS tls_ioctl(File& file, u32 code, u64 in, u32 inlen, u64 out, u32 outlen, u64& bytes) {
    if (code < init || code > selected_protocol || (code & 3)) return st::INVALID_DEVICE_REQUEST;
    if (inlen > 18437 || (code == encrypt_data && inlen > 16384) ||
        (code == decrypt_data && !inlen) || (code >= close_tls && code != offer_protocols && inlen))
        return st::INVALID_PARAMETER;
    size_t limit = code == init ? 4 : capacity + 4;
    if (outlen < limit) return st::BUFFER_TOO_SMALL;
    auto& vm = AddressSpace::get();
    if ((inlen && !vm.readable(in, inlen)) || !vm.writable(out, limit)) return st::ACCESS_VIOLATION;
    std::string input;
    if (inlen) input.assign(gp<const char>(in), inlen);
    auto reply = std::make_unique_for_overwrite<u8[]>(limit);
    std::lock_guard lock(file.mu);
    size_t n = 0;
    ERR_clear_error();
    u32 status = static_cast<TlsDevice&>(file).run(code, input, reply.get() + 4, n);
    ERR_clear_error();
    std::memcpy(reply.get(), &status, 4);
    bytes = n + 4;
    std::memcpy(gp<void>(out), reply.get(), bytes);
    return st::SUCCESS;
}
}  // namespace nt
