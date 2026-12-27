#include "overlay_codec.hpp"

#include <cstring>

namespace nt::cm {
namespace {

constexpr u32 version = 2;
bool session(u64 id) { return (id >> 62) == 2; }

// Fixed-width little-endian fields on the x86-64 host. Lengths count elements.
struct Writer {
    std::vector<u8> bytes;

    template<class T> void number(T n) {
        auto p = reinterpret_cast<const u8*>(&n);
        bytes.insert(bytes.end(), p, p + sizeof(n));
    }
    template<class T> void sequence(const T& s) {
        number<u64>(s.size());
        auto p = reinterpret_cast<const u8*>(s.data());
        if (!s.empty()) bytes.insert(bytes.end(), p, p + s.size() * sizeof(s[0]));
    }
};

struct Reader {
    std::span<const u8> bytes;

    template<class T> bool number(T& n) {
        if (bytes.size() < sizeof(n)) return false;
        std::memcpy(&n, bytes.data(), sizeof(n));
        bytes = bytes.subspan(sizeof(n));
        return true;
    }
    template<class T> bool sequence(T& s) {
        u64 count;
        if (!number(count) || count > bytes.size() / sizeof(s[0])) return false;
        s.resize(count);
        auto size = count * sizeof(s[0]);
        if (size) std::memcpy(s.data(), bytes.data(), size);
        bytes = bytes.subspan(size);
        return true;
    }

    bool delta(Delta& d, u32 format) {
        u32 flags;
        u64 count;
        if (!number(d.parent) || session(d.parent) || !number(d.time) || !number(flags) || flags > 3 ||
            !sequence(d.name) || !sequence(d.cls) || !sequence(d.target) ||
            // Version 1 predates explicit security descriptors.
            (format >= 2 && !sequence(d.security)) || !number(count)) return false;
        d.deleted = flags & 1;
        d.link = flags & 2;
        for (u64 i = 0; i < count; ++i) {
            std::u16string name;
            u64 target;
            if (!sequence(name) || !number(target) || session(target) ||
                !d.children.emplace(std::move(name), target).second) return false;
        }
        if (!number(count)) return false;
        for (u64 i = 0; i < count; ++i) {
            RegValue v;
            if (!number(v.id) || !number(v.type) || !sequence(v.name) || !sequence(v.data)) return false;
            d.values.push_back(std::move(v));
        }
        if (!number(count)) return false;
        for (u64 i = 0; i < count; ++i)
            if (!sequence(d.hidden.emplace_back())) return false;
        return true;
    }
};

}  // namespace

std::vector<u8> encode_overlay(const Overlay& nodes, u64 next) {
    Writer w;
    w.number(version);
    w.number(next);
    for (const auto& [id, d] : nodes) {
        if (session(id) || d.transient) continue;
        w.number(id);
        w.number(d.parent);
        w.number(d.time);
        w.number<u32>(d.deleted | (d.link << 1));
        w.sequence(d.name);
        w.sequence(d.cls);
        w.sequence(d.target);
        w.sequence(d.security);
        w.number<u64>(d.children.size());
        for (const auto& [name, target] : d.children) {
            w.sequence(name);
            // A volatile replacement may cover a previously hidden native key.
            w.number<u64>(session(target) ? 0 : target);
        }
        w.number<u64>(d.values.size());
        for (const auto& v : d.values) {
            w.number(v.id);
            w.number(v.type);
            w.sequence(v.name);
            w.sequence(v.data);
        }
        w.number<u64>(d.hidden.size());
        for (const auto& name : d.hidden) w.sequence(name);
    }
    return std::move(w.bytes);
}

NTSTATUS decode_overlay(std::span<const u8> bytes, Batch& batch) {
    Reader r{bytes};
    Batch decoded;
    u32 format;
    if (!r.number(format) || (format != 1 && format != version) ||
        !r.number(decoded.next) || (decoded.next >> 62) != 1)
        return st::REGISTRY_CORRUPT;
    while (!r.bytes.empty()) {
        u64 id;
        if (!r.number(id) || !id || session(id) || ((id >> 62) == 1 && id >= decoded.next))
            return st::REGISTRY_CORRUPT;
        auto [it, inserted] = decoded.changes.try_emplace(id);
        if (!inserted || !r.delta(it->second, format)) return st::REGISTRY_CORRUPT;
    }
    batch = std::move(decoded);
    return st::SUCCESS;
}

}  // namespace nt::cm
