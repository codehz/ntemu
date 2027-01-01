#include "registry_wire.hpp"
#include "restrictions_wire.hpp"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace nt::cm::wire {
namespace {
constexpr size_t kMaxRecord = 128u << 20;
constexpr int kSeals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK;

void put_data(proto::BufOut& out, const std::vector<u8>& data) {
    out.w32(data.size());
    if (!data.empty()) out.raw(data.data(), data.size());
}

void get_data(proto::BufIn& in, std::vector<u8>& data) {
    u32 len = in.r32();
    if (!in.ok || len > in.n - in.at) {
        in.ok = false;
        return;
    }
    data.assign(in.p + in.at, in.p + in.at + len);
    in.at += len;
}

struct Mapping {
    void* p = MAP_FAILED;
    size_t size = 0;
    ~Mapping() { if (p != MAP_FAILED) ::munmap(p, size); }

    bool unpack(proto::BufIn& in, int& fd) {
        if (in.n) return true;
        if (fd < 0) return false;
        struct stat sb{};
        int seals = ::fcntl(fd, F_GET_SEALS);
        if (seals >= 0 && (seals & kSeals) == kSeals && !::fstat(fd, &sb) &&
            sb.st_size > 0 && static_cast<size_t>(sb.st_size) <= kMaxRecord) {
            size = sb.st_size;
            p = ::mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
        }
        ::close(fd);
        fd = -1;
        if (p == MAP_FAILED) return false;
        in.p = static_cast<const u8*>(p);
        in.n = size;
        return true;
    }
};
}  // namespace

Packet::~Packet() {
    if (storage >= 0) ::close(storage);
}

bool Packet::pack() {
    if (body.b.size() <= proto::kMaxPayload) return true;
    if (body.b.size() > kMaxRecord) return false;
    storage = ::memfd_create("ntemu-registry", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (storage < 0 || ::write(storage, body.b.data(), body.b.size()) != static_cast<ssize_t>(body.b.size()) ||
        ::fcntl(storage, F_ADD_SEALS, kSeals) < 0) return false;
    body.b.clear();
    return true;
}

bool encode(Packet& packet, const Request& r, Subject subject) {
    auto& out = packet.body;
    out.w32(static_cast<u32>(r.op));
    out.w64(r.key);
    out.w64(r.transaction);
    out.w32(r.access);
    out.w32(r.options);
    out.w32(r.index);
    out.w32(r.type);
    out.w32(subject.groups);
    out.w32(subject.privileges);
    out.w8(subject.system);
    out.w64(subject.logon_id);
    out.w8(subject.service_account);
    if (subject.service_account) {
        out.raw(subject.service_sid.data(), subject.service_sid.size());
        u8 count = 0;
        while (count < subject.extra_sids.size() && subject.extra_sids[count][0]) ++count;
        out.w8(count);
        out.raw(subject.extra_sids.data(), count * sizeof(ServiceSid));
    }
    if (!subject.restrictions.valid()) return false;
    out.w32(subject.integrity);
    restrictions_wire::put(out, subject.restrictions);
    restrictions_wire::put_dacl(out, subject.default_dacl);
    out.wstr(r.name);
    out.wstr(r.class_name);
    put_data(out, r.data);
    out.w32(r.names.size());
    for (const auto& name : r.names) out.wstr(name);
    return packet.pack();
}

bool decode(proto::BufIn& in, int& fd, Request& r) {
    Mapping mapping;
    if (!mapping.unpack(in, fd)) return false;
    r.op = static_cast<Command>(in.r32());
    r.key = in.r64();
    r.transaction = in.r64();
    r.access = in.r32();
    r.options = in.r32();
    r.index = in.r32();
    r.type = in.r32();
    r.subject.groups = in.r32();
    r.subject.privileges = in.r32();
    r.subject.system = in.r8() != 0;
    r.subject.logon_id = in.r64();
    r.subject.service_account = in.r8();
    if (r.subject.service_account) {
        if (r.subject.service_account == 18 ? !r.subject.system :
            (r.subject.service_account != 19 && r.subject.service_account != 20) || r.subject.system) return false;
        for (auto& byte : r.subject.service_sid) byte = in.r8();
        const u8 count = in.r8();
        if (count > r.subject.extra_sids.size() || (count && !r.subject.service_sid[0])) return false;
        for (u8 i = 0; i < count; ++i) {
            for (auto& byte : r.subject.extra_sids[i]) byte = in.r8();
            if (!r.subject.extra_sids[i][0]) return false;
        }
    }
    r.subject.integrity = in.r32();
    if (!restrictions_wire::get(in, r.subject.restrictions)) return false;
    r.subject.default_dacl = restrictions_wire::get_dacl(in);
    r.name = in.rstr();
    r.class_name = in.rstr();
    get_data(in, r.data);
    u32 count = in.r32();
    if (!in.ok || count > (in.n - in.at) / 4 || r.op > Command::ReleaseTransaction ||
        (r.op == Command::Watch) != (fd >= 0)) return false;
    for (u32 i = 0; i < count && in.ok; ++i) r.names.push_back(in.rstr());
    return in.ok && in.at == in.n;
}

bool encode(Packet& packet, NTSTATUS status, const Reply& r) {
    auto& out = packet.body;
    out.w32(status);
    if (!ok(status)) return true;
    out.w64(r.object);
    out.w32(r.granted);
    out.w8(r.created);
    const auto& k = r.key;
    out.w64(k.id);
    out.wstr(k.name);
    out.wstr(k.path);
    out.w64(k.last_write);
    out.wstr(k.class_name);
    out.w32(k.name_bytes);
    out.w32(k.subkeys);
    out.w32(k.values);
    out.w32(k.max_name_len);
    out.w32(k.max_class_len);
    out.w32(k.max_value_name_len);
    out.w32(k.max_value_data_len);
    out.w8(k.hive_root);
    out.w32(r.values.size());
    for (const auto& v : r.values) {
        out.w64(v.id);
        out.wstr(v.name);
        out.w32(v.type);
        put_data(out, v.data);
    }
    return packet.pack();
}

NTSTATUS decode(std::span<const u8> bytes, int fd, Reply& r) {
    proto::BufIn in(bytes);
    Mapping mapping;
    if (!mapping.unpack(in, fd)) return st::UNSUCCESSFUL;
    if (fd >= 0) {
        ::close(fd);
        return st::UNSUCCESSFUL;
    }
    NTSTATUS status = in.r32();
    if (!in.ok) return st::UNSUCCESSFUL;
    if (!ok(status)) return status;
    r.object = in.r64();
    r.granted = in.r32();
    r.created = in.r8();
    auto& k = r.key;
    k.id = in.r64();
    k.name = in.rstr();
    k.path = in.rstr();
    k.last_write = in.r64();
    k.class_name = in.rstr();
    k.name_bytes = in.r32();
    k.subkeys = in.r32();
    k.values = in.r32();
    k.max_name_len = in.r32();
    k.max_class_len = in.r32();
    k.max_value_name_len = in.r32();
    k.max_value_data_len = in.r32();
    k.hive_root = in.r8();
    u32 count = in.r32();
    if (!in.ok || count > (in.n - in.at) / 20) return st::UNSUCCESSFUL;
    r.values.resize(count);
    for (auto& v : r.values) {
        v.id = in.r64();
        v.name = in.rstr();
        v.type = in.r32();
        get_data(in, v.data);
        if (!in.ok) return st::UNSUCCESSFUL;
    }
    return in.at == in.n ? status : st::UNSUCCESSFUL;
}
}  // namespace nt::cm::wire
