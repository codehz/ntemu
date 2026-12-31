#include "registry_roots.hpp"

#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <set>

namespace nt::roots {
namespace {
using cm::Command;
using View = std::u16string_view;
constexpr View store = u"\\Registry\\Machine\\SOFTWARE\\Microsoft\\SystemCertificates\\ROOT";
constexpr View certificates = u"\\Registry\\Machine\\SOFTWARE\\Microsoft\\SystemCertificates\\ROOT\\Certificates";
using Bundle = std::map<std::u16string, RegValue, std::less<>>;

char16_t upper(char16_t c) { return c >= u'a' && c <= u'z' ? c - 32 : c; }
bool equal(View a, View b) {
    return std::ranges::equal(a, b, [](auto x, auto y) { return upper(x) == upper(y); });
}

Bundle load_bundle() {
    Bundle result;
    const char* path = std::getenv("SSL_CERT_FILE");
    if (!path || !*path) path = X509_get_default_cert_file();
    std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)> roots(X509_STORE_new(), X509_STORE_free);
    if (!roots || !X509_STORE_load_file(roots.get(), path)) {
        ERR_clear_error();
        return result;
    }
    auto free_certs = [](STACK_OF(X509)* certs) { sk_X509_pop_free(certs, X509_free); };
    std::unique_ptr<STACK_OF(X509), decltype(free_certs)> certs(X509_STORE_get1_all_certs(roots.get()));
    for (int i = 0; i < sk_X509_num(certs.get()); ++i) {
        auto cert = sk_X509_value(certs.get(), i);
        // Do not discard explicit OpenSSL purpose restrictions when exporting DER.
        if (!cert || X509_get0_reject_objects(cert) || X509_get0_trust_objects(cert)) continue;
        unsigned char hash[20];
        int size = i2d_X509(cert, nullptr);
        if (size <= 0 || !X509_digest(cert, EVP_sha1(), hash, nullptr)) continue;
        std::u16string name;
        constexpr char16_t hex[] = u"0123456789ABCDEF";
        for (auto byte : hash) {
            name += hex[byte >> 4];
            name += hex[byte & 15];
        }
        // Serialized store properties: DWORD id, encoding, length, then payload.
        // CERT_SHA1_HASH_PROP_ID precedes the final CERT_CERT_PROP_ID.
        RegValue value{0, u"Blob", 3, {}};
        const u32 digest[] = {3, 1, sizeof(hash)}, encoded[] = {32, 1, static_cast<u32>(size)};
        value.data.resize(sizeof(digest) + sizeof(hash) + sizeof(encoded) + size);
        auto p = value.data.data();
        std::memcpy(p, digest, sizeof(digest));
        p += sizeof(digest);
        std::memcpy(p, hash, sizeof(hash));
        p += sizeof(hash);
        std::memcpy(p, encoded, sizeof(encoded));
        p += sizeof(encoded);
        if (i2d_X509(cert, &p) == size) result.emplace(std::move(name), std::move(value));
    }
    return result;
}

const Bundle& bundle() {
    static const Bundle roots = load_bundle();
    return roots;
}

RegKeyInfo metadata(View path, const RegValue* blob = nullptr) {
    RegKeyInfo info;
    info.path = path;
    info.name = path.substr(path.rfind(u'\\') + 1);
    info.name_bytes = info.name.size() * 2;
    if (blob) {
        info.values = 1;
        info.max_value_name_len = blob->name.size() * 2;
        info.max_value_data_len = blob->data.size();
    }
    return info;
}

struct RootKey final : Key {
    const RegValue* blob = nullptr;
    u32 installed = 0;
    std::vector<RegKeyInfo> extra;
};

// Keep native indexes intact. Append only names not supplied by this installation.
NTSTATUS merge(RootKey& key, View path, u64 object) {
    std::set<std::u16string> names;
    if (object) {
        cm::Request child;
        child.op = Command::EnumKey;
        child.key = object;
        for (;; ++child.index) {
            cm::Reply reply;
            auto status = cm::call(child, reply);
            if (status == st::NO_MORE_ENTRIES) break;
            if (!ok(status)) return status;
            auto& name = reply.key.name;
            std::ranges::transform(name, name.begin(), upper);
            names.insert(std::move(name));
        }
        key.installed = child.index;
    }
    if (equal(path, store)) {
        if (!names.contains(u"CERTIFICATES")) key.extra.push_back(metadata(certificates));
    } else {
        for (auto& [hash, value] : bundle()) {
            if (!names.contains(hash)) key.extra.push_back(metadata(std::u16string(certificates) + u'\\' + hash, &value));
        }
    }
    return st::SUCCESS;
}
}  // namespace

// Bind each custom trust profile to the actual, immutable ROOT projection.
// A child that sees a replaced file must not join the old LSASS session.
const std::string& trust_profile() {
    static const std::string profile = [] {
        const char* path = std::getenv("SSL_CERT_FILE");
        if (!path || !*path) return std::string{};
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        if (!ctx || !EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr)) std::abort();
        for (auto& [name, value] : bundle()) {
            if (!EVP_DigestUpdate(ctx.get(), value.data.data(), value.data.size())) std::abort();
        }
        unsigned char digest[32];
        if (!EVP_DigestFinal_ex(ctx.get(), digest, nullptr)) std::abort();
        return std::string(reinterpret_cast<const char*>(digest), sizeof(digest));
    }();
    return profile;
}

NTSTATUS open(const cm::Request& req, const Key* parent, cm::Reply& reply, std::shared_ptr<Key>& key) {
    const bool local = parent && !req.key;
    if (local && (req.transaction || req.op != Command::Open)) return st::ACCESS_DENIED;
    auto status = local ? st::OBJECT_NAME_NOT_FOUND : cm::call(req, reply);
    if (ok(status)) {
        if (!reply.object) return st::UNSUCCESSFUL;
        key = std::make_shared<Key>();
        if (req.transaction || (!equal(reply.key.path, store) && !equal(reply.key.path, certificates)) ||
            bundle().empty()) return status;
        auto merged = std::make_shared<RootKey>();
        if (ok(merge(*merged, reply.key.path, reply.object)) && !merged->extra.empty()) key = merged;
        return status;
    }
    if (req.transaction || req.op != Command::Open ||
        (status != st::OBJECT_NAME_NOT_FOUND && status != st::OBJECT_PATH_NOT_FOUND)) return status;

    std::u16string full;
    View path = req.name;
    if (parent) {
        full = parent->name;
        if (!path.empty()) full += u'\\';
        full += path;
        path = full;
    }
    if (path.ends_with(u'\\')) path.remove_suffix(1);
    if (equal(path, store) || equal(path, certificates)) {
        if (bundle().empty()) return status;
        auto projected = std::make_shared<RootKey>();
        reply.key = metadata(equal(path, store) ? store : certificates);
        merge(*projected, path, 0);
        key = projected;
    } else {
        if (path.size() != certificates.size() + 41 || path[certificates.size()] != u'\\' ||
            !equal(path.substr(0, certificates.size()), certificates)) return status;
        std::u16string hash(path.substr(certificates.size() + 1));
        std::ranges::transform(hash, hash.begin(), upper);
        auto it = bundle().find(hash);
        if (it == bundle().end()) return status;
        auto projected = std::make_shared<RootKey>();
        projected->blob = &it->second;
        reply.key = metadata(std::u16string(certificates) + u'\\' + hash, projected->blob);
        key = projected;
    }
    constexpr u32 read = 0x20019, maximum = 0x02000000, generic_read = 0xa0000000;
    if (req.access & ~(read | maximum | generic_read | 0x300)) return st::ACCESS_DENIED;
    reply.granted = req.access & (maximum | generic_read) ? read : req.access & read;
    return st::SUCCESS;
}

NTSTATUS query(const cm::Request& req, const Key& key, cm::Reply& reply) {
    auto root = dynamic_cast<const RootKey*>(&key);
    if (!root) return cm::call(req, reply);
    if (req.op == Command::EnumKey && req.index >= root->installed) {
        auto index = req.index - root->installed;
        if (index >= root->extra.size()) return st::NO_MORE_ENTRIES;
        reply.key = root->extra[index];
        return st::SUCCESS;
    }
    if (req.key) {
        auto status = cm::call(req, reply);
        if (!ok(status) || req.op != Command::QueryKey) return status;
    } else if (req.op == Command::QueryKey) {
        reply.key = metadata(key.name, root->blob);
    } else {
        if (req.op == Command::EnumValue) {
            if (req.index || !root->blob) return st::NO_MORE_ENTRIES;
        } else if (req.op == Command::QueryMultiple) {
            for (auto& name : req.names) {
                if (!root->blob || !equal(name, u"Blob")) return st::OBJECT_NAME_NOT_FOUND;
                reply.values.push_back(*root->blob);
            }
            return st::SUCCESS;
        } else if (!root->blob || !equal(req.name, u"Blob")) return st::OBJECT_NAME_NOT_FOUND;
        reply.values.push_back(*root->blob);
        return st::SUCCESS;
    }
    reply.key.subkeys += root->extra.size();
    if (!root->extra.empty()) reply.key.max_name_len = std::max(reply.key.max_name_len, root->extra.front().name_bytes);
    return st::SUCCESS;
}
}  // namespace nt::roots
