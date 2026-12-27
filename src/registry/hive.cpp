#include "registry_internal.hpp"
#include "log.hpp"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <vector>

namespace nt::registry_detail {

namespace {

// ---- regf hive parser ----------------------------------------------------------------------

struct Hive {
    std::vector<u8> bytes;

    bool valid() const { return bytes.size() >= 0x1000 && std::memcmp(bytes.data(), "regf", 4) == 0; }
    u32 u32_at(size_t p) const {
        u32 v = 0;
        if (p + 4 <= bytes.size()) std::memcpy(&v, bytes.data() + p, 4);
        return v;
    }
    i32 i32_at(size_t p) const {
        i32 v = 0;
        if (p + 4 <= bytes.size()) std::memcpy(&v, bytes.data() + p, 4);
        return v;
    }
    u16 u16_at(size_t p) const {
        u16 v = 0;
        if (p + 2 <= bytes.size()) std::memcpy(&v, bytes.data() + p, 2);
        return v;
    }

    bool cell(u32 off, size_t& payload, size_t& len) const {
        if (off == 0xffffffffu) return false;
        size_t p = 0x1000 + static_cast<size_t>(off);
        if (p + 4 > bytes.size()) return false;
        i32 sz = i32_at(p);
        if (sz >= 0) return false;
        size_t total = static_cast<size_t>(-static_cast<i64>(sz));
        if (total < 4 || p + total > bytes.size()) return false;
        payload = p + 4;
        len = total - 4;
        return true;
    }

    static std::u16string decode_name(const u8* p, size_t bytes_n, bool compressed) {
        std::u16string out;
        if (compressed) {
            out.reserve(bytes_n);
            for (size_t i = 0; i < bytes_n; ++i) out.push_back(static_cast<char16_t>(p[i]));
        } else {
            size_t n = bytes_n / 2;
            out.resize(n);
            if (n) std::memcpy(out.data(), p, n * 2);
        }
        return out;
    }

    struct Nk {
        bool ok = false;
        u16 flags = 0;
        u16 name_len = 0;
        u16 class_len = 0;
        u32 subkeys = 0;
        u32 subkey_list = 0xffffffffu;
        u32 values = 0;
        u32 value_list = 0xffffffffu;
        u32 class_off = 0xffffffffu;
        u64 last_write = 0;
        std::u16string name;
        std::u16string class_name;
    };

    Nk read_nk(u32 off) const {
        Nk k;
        size_t p = 0, len = 0;
        if (!cell(off, p, len) || len < 0x4c) return k;
        if (std::memcmp(bytes.data() + p, "nk", 2) != 0) return k;
        k.flags = u16_at(p + 2);
        if (p + 12 <= bytes.size()) std::memcpy(&k.last_write, bytes.data() + p + 4, 8);
        k.subkeys = u32_at(p + 0x14);
        k.subkey_list = u32_at(p + 0x1c);
        k.values = u32_at(p + 0x24);
        k.value_list = u32_at(p + 0x28);
        k.class_off = u32_at(p + 0x30);
        k.name_len = u16_at(p + 0x48);
        k.class_len = u16_at(p + 0x4a);
        size_t name_at = p + 0x4c;
        size_t nb = std::min<size_t>(k.name_len, name_at <= bytes.size() ? bytes.size() - name_at : 0);
        k.name = decode_name(bytes.data() + name_at, nb, (k.flags & 0x20) != 0);
        if (k.class_len) {
            size_t cp = 0, clen = 0;
            if (cell(k.class_off, cp, clen)) {
                size_t cb = std::min<size_t>(k.class_len, clen);
                k.class_name = decode_name(bytes.data() + cp, cb, false);
            }
        }
        k.ok = true;
        return k;
    }

    struct Vk {
        bool ok = false;
        u32 type = 0;
        u32 data_size = 0;
        u32 data_off = 0;
        u16 flags = 0;
        std::u16string name;
    };

    Vk read_vk(u32 off) const {
        Vk v;
        size_t p = 0, len = 0;
        if (!cell(off, p, len) || len < 0x14) return v;
        if (std::memcmp(bytes.data() + p, "vk", 2) != 0) return v;
        u16 name_len = u16_at(p + 2);
        v.data_size = u32_at(p + 4);
        v.data_off = u32_at(p + 8);
        v.type = u32_at(p + 0x0c);
        v.flags = u16_at(p + 0x10);
        size_t name_at = p + 0x14;
        size_t nb = std::min<size_t>(name_len, name_at <= bytes.size() ? bytes.size() - name_at : 0);
        v.name = decode_name(bytes.data() + name_at, nb, (v.flags & 1) != 0);
        v.ok = true;
        return v;
    }

    std::vector<u8> value_data(u32 vk_off, const Vk& v) const {
        if (v.data_size & 0x80000000u) {
            u32 n = v.data_size & 0x7fffffffu;
            size_t p = 0, len = 0;
            if (!cell(vk_off, p, len)) return {};
            size_t take = std::min<size_t>({static_cast<size_t>(n), 4, len >= 0x12 ? len - 0x0c : 0});
            return std::vector<u8>(bytes.begin() + p + 8, bytes.begin() + p + 8 + take);
        }
        u32 size = v.data_size;
        if (!size) return {};
        if (size <= 16344) {
            size_t p = 0, len = 0;
            if (!cell(v.data_off, p, len)) return {};
            size_t take = std::min<size_t>(size, len);
            return std::vector<u8>(bytes.begin() + p, bytes.begin() + p + take);
        }
        size_t dp = 0, dlen = 0;
        if (!cell(v.data_off, dp, dlen) || dlen < 8 || std::memcmp(bytes.data() + dp, "db", 2) != 0) return {};
        u16 count = u16_at(dp + 2);
        u32 list_off = u32_at(dp + 4);
        size_t lp = 0, llen = 0;
        if (!cell(list_off, lp, llen)) return {};
        size_t usable = std::min<size_t>(count, llen / 4);
        std::vector<u8> out;
        out.reserve(size);
        for (size_t i = 0; i < usable && out.size() < size; ++i) {
            size_t sp = 0, slen = 0;
            if (!cell(u32_at(lp + i * 4), sp, slen)) break;
            size_t take = std::min<size_t>({static_cast<size_t>(16344), slen, size - out.size()});
            out.insert(out.end(), bytes.begin() + sp, bytes.begin() + sp + take);
        }
        return out;
    }

    std::vector<u32> subkey_offsets(u32 list_off, int depth = 0) const {
        std::vector<u32> out;
        if (list_off == 0xffffffffu || depth > 8) return out;
        size_t p = 0, len = 0;
        if (!cell(list_off, p, len) || len < 4) return out;
        const char* sig = reinterpret_cast<const char*>(bytes.data() + p);
        u16 count = u16_at(p + 2);
        if (!std::memcmp(sig, "lf", 2) || !std::memcmp(sig, "lh", 2)) {
            if (len < 4 + static_cast<size_t>(count) * 8) count = static_cast<u16>((len - 4) / 8);
            out.reserve(count);
            for (u16 i = 0; i < count; ++i) out.push_back(u32_at(p + 4 + i * 8));
        } else if (!std::memcmp(sig, "li", 2)) {
            if (len < 4 + static_cast<size_t>(count) * 4) count = static_cast<u16>((len - 4) / 4);
            out.reserve(count);
            for (u16 i = 0; i < count; ++i) out.push_back(u32_at(p + 4 + i * 4));
        } else if (!std::memcmp(sig, "ri", 2)) {
            if (len < 4 + static_cast<size_t>(count) * 4) count = static_cast<u16>((len - 4) / 4);
            for (u16 i = 0; i < count; ++i) {
                auto sub = subkey_offsets(u32_at(p + 4 + i * 4), depth + 1);
                out.insert(out.end(), sub.begin(), sub.end());
            }
        }
        return out;
    }
};

struct ImportCtx {
    sqlite3* db = nullptr;
    sqlite3_stmt* ins_key = nullptr;
    sqlite3_stmt* ins_val = nullptr;
    std::vector<u32> seen;
    int keys = 0;
    int values = 0;
    bool failed = false;

    ~ImportCtx() {
        if (ins_key) sqlite3_finalize(ins_key);
        if (ins_val) sqlite3_finalize(ins_val);
    }
};

bool seen_offset(const std::vector<u32>& seen, u32 off) {
    for (u32 x : seen)
        if (x == off) return true;
    return false;
}

u64 import_key(const Hive& h, ImportCtx& ctx, u32 off, i64 parent_id, i64 seq) {
    if (ctx.failed || !off || off == 0xffffffffu) return 0;
    if (seen_offset(ctx.seen, off) || ctx.seen.size() > 400000) return 0;
    ctx.seen.push_back(off);
    Hive::Nk nk = h.read_nk(off);
    if (!nk.ok) return 0;

    std::string nm = to_utf8(nk.name);
    std::string nn = norm_name(nk.name);
    std::string cls = to_utf8(nk.class_name);
    sqlite3_stmt* ks = ctx.ins_key;
    sqlite3_reset(ks);
    sqlite3_clear_bindings(ks);
    sqlite3_bind_int64(ks, 1, parent_id);
    sqlite3_bind_text(ks, 2, nm.c_str(), static_cast<int>(nm.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(ks, 3, nn.c_str(), static_cast<int>(nn.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(ks, 4, cls.c_str(), static_cast<int>(cls.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(ks, 5, static_cast<i64>(nk.last_write));
    sqlite3_bind_int64(ks, 6, seq);
    sqlite3_bind_int(ks, 7, static_cast<int>(nk.name_len));
    sqlite3_bind_int(ks, 8, static_cast<int>(nk.class_len));
    if (sqlite3_step(ks) != SQLITE_DONE) {
        LOG_WARN("[registry] key insert '%s' failed: %s", nm.c_str(), sqlite3_errmsg(ctx.db));
        ctx.failed = true;
        return 0;
    }
    i64 key_id = sqlite3_last_insert_rowid(ctx.db);
    ++ctx.keys;

    u32 max_vn = 0, max_vd = 0;
    if (nk.values && nk.value_list != 0xffffffffu) {
        size_t lp = 0, llen = 0;
        if (h.cell(nk.value_list, lp, llen)) {
            size_t count = std::min<size_t>(nk.values, llen / 4);
            for (size_t i = 0; i < count; ++i) {
                u32 voff = h.u32_at(lp + i * 4);
                Hive::Vk vk = h.read_vk(voff);
                if (!vk.ok) continue;
                std::vector<u8> data = h.value_data(voff, vk);
                std::string vn = to_utf8(vk.name);
                std::string vnn = norm_name(vk.name);
                sqlite3_stmt* vs = ctx.ins_val;
                sqlite3_reset(vs);
                sqlite3_clear_bindings(vs);
                sqlite3_bind_int64(vs, 1, key_id);
                sqlite3_bind_int64(vs, 2, static_cast<i64>(i));
                sqlite3_bind_text(vs, 3, vn.c_str(), static_cast<int>(vn.size()), SQLITE_TRANSIENT);
                sqlite3_bind_text(vs, 4, vnn.c_str(), static_cast<int>(vnn.size()), SQLITE_TRANSIENT);
                sqlite3_bind_int(vs, 5, static_cast<int>(vk.type));
                sqlite3_bind_blob(vs, 6, data.empty() ? static_cast<const void*>(&data) : data.data(),
                                  static_cast<int>(data.size()), SQLITE_TRANSIENT);
                if (sqlite3_step(vs) != SQLITE_DONE) {
                    LOG_WARN("[registry] value insert '%s' failed: %s", vn.c_str(), sqlite3_errmsg(ctx.db));
                    ctx.failed = true;
                    break;
                }
                ++ctx.values;
                max_vn = std::max<u32>(max_vn, static_cast<u32>(vk.name.size() * 2));
                max_vd = std::max<u32>(max_vd, static_cast<u32>(data.size()));
            }
        }
    }
    Stmt upd;
    if (!upd.prepare(ctx.db, "UPDATE keys SET max_value_name_len=?, max_value_data_len=? WHERE id=?")) {
        LOG_WARN("[registry] key metadata prepare failed: %s", sqlite3_errmsg(ctx.db));
        ctx.failed = true;
    } else {
        sqlite3_bind_int(upd.p, 1, static_cast<int>(max_vn));
        sqlite3_bind_int(upd.p, 2, static_cast<int>(max_vd));
        sqlite3_bind_int64(upd.p, 3, key_id);
        if (sqlite3_step(upd.p) != SQLITE_DONE) {
            LOG_WARN("[registry] key metadata update failed: %s", sqlite3_errmsg(ctx.db));
            ctx.failed = true;
        }
    }
    auto kids = h.subkey_offsets(nk.subkey_list);
    for (size_t i = 0; i < kids.size(); ++i)
        import_key(h, ctx, kids[i], key_id, static_cast<i64>(i));
    return static_cast<u64>(key_id);
}

}  // namespace

NTSTATUS import_hive(sqlite3* db, const std::string& host, const std::u16string& mount_path, i64 root_parent) {
    (void)mount_path;
    FILE* f = std::fopen(host.c_str(), "rb");
    if (!f) return st::OBJECT_NAME_NOT_FOUND;
    std::fseek(f, 0, SEEK_END);
    long size = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    if (size <= 0) {
        std::fclose(f);
        return st::OBJECT_NAME_NOT_FOUND;
    }
    Hive h;
    h.bytes.resize(static_cast<size_t>(size));
    bool read_ok = std::fread(h.bytes.data(), 1, h.bytes.size(), f) == h.bytes.size();
    std::fclose(f);
    if (!read_ok || !h.valid()) {
        LOG_WARN("[registry] %s is not a valid regf hive", host.c_str());
        return st::UNSUCCESSFUL;
    }
    u32 root_off = h.u32_at(0x24);
    Hive::Nk root = h.read_nk(root_off);
    if (!root.ok) {
        LOG_WARN("[registry] %s has an invalid root key", host.c_str());
        return st::UNSUCCESSFUL;
    }

    i64 parent = root_parent;
    if (!parent) return st::UNSUCCESSFUL;

    Stmt upd;
    if (!upd.prepare(db, "UPDATE keys SET last_write=?, class=?, max_name_len=?, max_class_len=? WHERE id=?"))
        return st::UNSUCCESSFUL;
    std::string cls = to_utf8(root.class_name);
    sqlite3_bind_int64(upd.p, 1, static_cast<i64>(root.last_write));
    sqlite3_bind_text(upd.p, 2, cls.c_str(), static_cast<int>(cls.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int(upd.p, 3, static_cast<int>(root.name_len));
    sqlite3_bind_int(upd.p, 4, static_cast<int>(root.class_len));
    sqlite3_bind_int64(upd.p, 5, parent);
    if (sqlite3_step(upd.p) != SQLITE_DONE) {
        LOG_WARN("[registry] root update failed: %s", sqlite3_errmsg(db));
        return st::UNSUCCESSFUL;
    }

    ImportCtx ctx;
    ctx.db = db;
    static const char* kInsKey =
        "INSERT INTO keys(parent,name,name_norm,class,last_write,seq,max_name_len,max_class_len,"
        "max_value_name_len,max_value_data_len) VALUES(?,?,?,?,?,?,?,?,0,0)";
    static const char* kInsVal =
        "INSERT INTO reg_values(key_id,seq,name,name_norm,type,data) VALUES(?,?,?,?,?,?)";
    if (sqlite3_prepare_v2(db, kInsKey, -1, &ctx.ins_key, nullptr) != SQLITE_OK) return st::UNSUCCESSFUL;
    if (sqlite3_prepare_v2(db, kInsVal, -1, &ctx.ins_val, nullptr) != SQLITE_OK) return st::UNSUCCESSFUL;
    ctx.seen.push_back(root_off);
    auto kids = h.subkey_offsets(root.subkey_list);
    for (size_t k = 0; k < kids.size() && !ctx.failed; ++k)
        import_key(h, ctx, kids[k], parent, static_cast<i64>(k));
    LOG_INFO("[registry] imported %s: %d keys, %d values", host.c_str(), ctx.keys, ctx.values);
    return ctx.failed ? st::UNSUCCESSFUL : st::SUCCESS;
}

}  // namespace nt::registry_detail
