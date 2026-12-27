// SQLite-backed Windows registry storage and Windows regf hive import.
#include "registry.hpp"

#include <sqlite3.h>
#include <sys/stat.h>
#include <time.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "log.hpp"

namespace nt {

namespace {

constexpr const char* kSchemaVersion = "1";
constexpr u64 kEpochDelta = 116444736000000000ull;

struct Stmt {
    sqlite3_stmt* p = nullptr;
    Stmt() = default;
    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;
    ~Stmt() {
        if (p) sqlite3_finalize(p);
    }
    bool prepare(sqlite3* db, const char* sql) {
        if (p) sqlite3_finalize(p);
        p = nullptr;
        return sqlite3_prepare_v2(db, sql, -1, &p, nullptr) == SQLITE_OK;
    }
};

std::mutex g_mu;
sqlite3* g_db = nullptr;
std::string g_db_path;
bool g_inited = false;
std::string str_of(sqlite3_stmt* st, int col);

bool ensure_wal(sqlite3* db) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    for (;;) {
        Stmt mode;
        if (!mode.prepare(db, "PRAGMA journal_mode=WAL")) {
            LOG_WARN("[registry] journal_mode WAL prepare failed: %s", sqlite3_errmsg(db));
            return false;
        }
        int rc = sqlite3_step(mode.p);
        if (rc == SQLITE_ROW) {
            std::string current = str_of(mode.p, 0);
            if (current == "wal") return true;
            LOG_WARN("[registry] journal_mode WAL returned %s", current.c_str());
            return false;
        }
        if (rc != SQLITE_BUSY && rc != SQLITE_LOCKED) {
            LOG_WARN("[registry] journal_mode WAL failed: %s", sqlite3_errmsg(db));
            return false;
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            LOG_WARN("[registry] journal_mode WAL timed out: %s", sqlite3_errmsg(db));
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

bool execute(sqlite3* db, const char* sql) {
    char* err = nullptr;
    if (sqlite3_exec(db, sql, nullptr, nullptr, &err) != SQLITE_OK) {
        if (err) {
            LOG_WARN("[registry] sqlite error: %s", err);
            sqlite3_free(err);
        }
        return false;
    }
    return true;
}

struct Txn {
    sqlite3* db = nullptr;
    bool active = false;

    explicit Txn(sqlite3* d) : db(d) {}
    Txn(const Txn&) = delete;
    Txn& operator=(const Txn&) = delete;
    ~Txn() { rollback(); }

    bool begin(bool wait_for_peer = false) {
        if (active) return false;
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
        for (;;) {
            char* err = nullptr;
            int rc = sqlite3_exec(db, "BEGIN IMMEDIATE", nullptr, nullptr, &err);
            if (rc == SQLITE_OK) {
                active = true;
                return true;
            }
            bool transient = rc == SQLITE_BUSY || rc == SQLITE_LOCKED;
            if (!transient || !wait_for_peer || std::chrono::steady_clock::now() >= deadline) {
                if (err) {
                    LOG_WARN("[registry] begin: %s", err);
                    sqlite3_free(err);
                }
                return false;
            }
            if (err) sqlite3_free(err);
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }

    bool commit() {
        if (!active) return false;
        char* err = nullptr;
        int rc = sqlite3_exec(db, "COMMIT", nullptr, nullptr, &err);
        if (rc != SQLITE_OK) {
            if (err) {
                LOG_WARN("[registry] commit: %s", err);
                sqlite3_free(err);
            }
            return false;
        }
        active = false;
        return true;
    }

    void rollback() {
        if (!active) return;
        char* err = nullptr;
        int rc = sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, &err);
        if (rc != SQLITE_OK && err) {
            LOG_WARN("[registry] rollback: %s", err);
            sqlite3_free(err);
        } else if (err) {
            sqlite3_free(err);
        }
        active = false;
    }
};

std::string norm_name(const std::u16string& s) {
    std::string out;
    out.reserve(s.size() * 3);
    for (char16_t c : s) {
        if (c >= u'A' && c <= u'Z') c = static_cast<char16_t>(c - u'A' + u'a');
        if (c <= 0x7f) {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back(static_cast<char>(0xe0 | (c >> 12)));
            out.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3f)));
            out.push_back(static_cast<char>(0x80 | (c & 0x3f)));
        }
    }
    return out;
}

std::string to_utf8(const std::u16string& s) { return narrow(s); }

std::u16string from_utf8(const std::string& s) {
    std::u16string out;
    size_t i = 0;
    while (i < s.size()) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c < 0x80) {
            out.push_back(static_cast<char16_t>(c));
            ++i;
        } else if ((c & 0xe0) == 0xc0 && i + 1 < s.size()) {
            char16_t v = static_cast<char16_t>((c & 0x1f) << 6) |
                         (static_cast<unsigned char>(s[i + 1]) & 0x3f);
            out.push_back(v);
            i += 2;
        } else if ((c & 0xf0) == 0xe0 && i + 2 < s.size()) {
            char16_t v = static_cast<char16_t>((c & 0x0f) << 12) |
                         (static_cast<unsigned char>(s[i + 1]) & 0x3f) << 6 |
                         (static_cast<unsigned char>(s[i + 2]) & 0x3f);
            out.push_back(v);
            i += 3;
        } else {
            out.push_back(0xfffd);
            ++i;
        }
    }
    return out;
}

std::string str_of(sqlite3_stmt* st, int col) {
    const unsigned char* p = sqlite3_column_text(st, col);
    return p ? std::string(reinterpret_cast<const char*>(p)) : std::string();
}

bool schema_present(sqlite3* db) {
    Stmt st;
    if (!st.prepare(db,
                    "SELECT COUNT(*) FROM sqlite_master WHERE type IN ('table','index') AND name IN "
                    "('meta','keys','reg_values','hives','keys_parent','keys_parent_seq',"
                    "'values_key','values_seq')"))
        return false;
    return sqlite3_step(st.p) == SQLITE_ROW && sqlite3_column_int(st.p, 0) >= 8;
}

bool schema_init(sqlite3* db) {
    sqlite3_busy_timeout(db, 10000);
    if (!execute(db, "PRAGMA synchronous=NORMAL")) return false;
    bool wal = false;
    {
        Stmt mode;
        if (mode.prepare(db, "PRAGMA journal_mode")) {
            if (sqlite3_step(mode.p) == SQLITE_ROW) wal = str_of(mode.p, 0) == "wal";
        }
    }
    if (!wal && !ensure_wal(db)) return false;
    if (schema_present(db)) return true;
    static const char* kSchemaSql =
        "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);"
        "CREATE TABLE IF NOT EXISTS keys("
        "  id INTEGER PRIMARY KEY,"
        "  parent INTEGER NOT NULL,"
        "  name TEXT NOT NULL,"
        "  name_norm TEXT NOT NULL,"
        "  class TEXT NOT NULL DEFAULT '',"
        "  last_write INTEGER NOT NULL DEFAULT 0,"
        "  seq INTEGER NOT NULL DEFAULT 0,"
        "  max_name_len INTEGER NOT NULL DEFAULT 0,"
        "  max_class_len INTEGER NOT NULL DEFAULT 0,"
        "  max_value_name_len INTEGER NOT NULL DEFAULT 0,"
        "  max_value_data_len INTEGER NOT NULL DEFAULT 0"
        ");"
        "CREATE INDEX IF NOT EXISTS keys_parent ON keys(parent, name_norm);"
        "CREATE INDEX IF NOT EXISTS keys_parent_seq ON keys(parent, seq);"
        "CREATE TABLE IF NOT EXISTS reg_values("
        "  id INTEGER PRIMARY KEY,"
        "  key_id INTEGER NOT NULL,"
        "  seq INTEGER NOT NULL DEFAULT 0,"
        "  name TEXT NOT NULL,"
        "  name_norm TEXT NOT NULL,"
        "  type INTEGER NOT NULL,"
        "  data BLOB NOT NULL"
        ");"
        "CREATE INDEX IF NOT EXISTS values_key ON reg_values(key_id, name_norm);"
        "CREATE INDEX IF NOT EXISTS values_seq ON reg_values(key_id, seq);"
        "CREATE TABLE IF NOT EXISTS hives("
        "  name TEXT PRIMARY KEY,"
        "  source TEXT NOT NULL,"
        "  imported INTEGER NOT NULL DEFAULT 0"
        ");";
    Txn txn(db);
    if (!txn.begin(true)) return false;
    if (!execute(db, kSchemaSql)) {
        txn.rollback();
        return false;
    }
    return txn.commit();
}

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

u64 insert_key_row(sqlite3* db, i64 parent, const std::u16string& name, const std::u16string& class_name) {
    Stmt st;
    if (!st.prepare(db, "INSERT INTO keys(parent,name,name_norm,class,last_write,seq,max_name_len,max_class_len,"
                        "max_value_name_len,max_value_data_len) VALUES(?,?,?,?,?,?,?,?,0,0)"))
        return 0;
    struct timespec ts {};
    clock_gettime(CLOCK_REALTIME, &ts);
    u64 now = static_cast<u64>(ts.tv_sec) * 10000000ull + static_cast<u64>(ts.tv_nsec) / 100 + kEpochDelta;
    Stmt seqq;
    i64 seq = 0;
    if (seqq.prepare(db, "SELECT IFNULL(MAX(seq),-1)+1 FROM keys WHERE parent=?")) {
        sqlite3_bind_int64(seqq.p, 1, parent);
        if (sqlite3_step(seqq.p) == SQLITE_ROW) seq = sqlite3_column_int64(seqq.p, 0);
    }
    std::string nm = to_utf8(name);
    std::string nn = norm_name(name);
    std::string cls = to_utf8(class_name);
    sqlite3_bind_int64(st.p, 1, parent);
    sqlite3_bind_text(st.p, 2, nm.c_str(), static_cast<int>(nm.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(st.p, 3, nn.c_str(), static_cast<int>(nn.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(st.p, 4, cls.c_str(), static_cast<int>(cls.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.p, 5, static_cast<i64>(now));
    sqlite3_bind_int64(st.p, 6, seq);
    sqlite3_bind_int(st.p, 7, static_cast<int>(name.size() * 2));
    sqlite3_bind_int(st.p, 8, static_cast<int>(class_name.size() * 2));
    if (sqlite3_step(st.p) != SQLITE_DONE) return 0;
    return static_cast<u64>(sqlite3_last_insert_rowid(db));
}

bool find_child(sqlite3* db, i64 parent, const std::u16string& name, i64& out) {
    Stmt st;
    if (!st.prepare(db, "SELECT id FROM keys WHERE parent=? AND name_norm=? LIMIT 1")) return false;
    std::string nn = norm_name(name);
    sqlite3_bind_int64(st.p, 1, parent);
    sqlite3_bind_text(st.p, 2, nn.c_str(), static_cast<int>(nn.size()), SQLITE_TRANSIENT);
    if (sqlite3_step(st.p) != SQLITE_ROW) return false;
    out = sqlite3_column_int64(st.p, 0);
    return true;
}

struct SplitPath {
    std::vector<std::u16string> parts;
};

SplitPath split_path(const std::u16string& path) {
    SplitPath out;
    size_t i = 0;
    while (i < path.size()) {
        while (i < path.size() && (path[i] == u'\\' || path[i] == u'/')) ++i;
        size_t j = i;
        while (j < path.size() && path[j] != u'\\' && path[j] != u'/') ++j;
        if (j > i) out.parts.push_back(path.substr(i, j - i));
        i = j;
    }
    return out;
}

bool name_eq_ascii(const std::u16string& s, const char* lit) {
    size_t n = std::strlen(lit);
    if (s.size() != n) return false;
    for (size_t i = 0; i < n; ++i) {
        char16_t c = s[i];
        if (c >= u'A' && c <= u'Z') c = static_cast<char16_t>(c - u'A' + u'a');
        if (c != static_cast<unsigned char>(lit[i])) return false;
    }
    return true;
}

// Returns the registry root path of a key row without holding the mutex itself.
std::vector<std::u16string> key_parts_locked(u64 key_id, bool* found = nullptr) {
    std::vector<std::u16string> parts;
    if (found) *found = false;
    if (!g_db) return parts;
    Stmt st;
    if (!st.prepare(g_db, "SELECT name, parent FROM keys WHERE id=?")) return parts;
    sqlite3_bind_int64(st.p, 1, static_cast<i64>(key_id));
    if (sqlite3_step(st.p) != SQLITE_ROW) return parts;
    parts.push_back(from_utf8(str_of(st.p, 0)));
    u64 parent = static_cast<u64>(sqlite3_column_int64(st.p, 1));
    int guard = 0;
    while (parent && guard++ < 64) {
        Stmt up;
        if (!up.prepare(g_db, "SELECT name, parent FROM keys WHERE id=?")) break;
        sqlite3_bind_int64(up.p, 1, static_cast<i64>(parent));
        if (sqlite3_step(up.p) != SQLITE_ROW) break;
        parts.push_back(from_utf8(str_of(up.p, 0)));
        parent = static_cast<u64>(sqlite3_column_int64(up.p, 1));
    }
    std::reverse(parts.begin(), parts.end());
    if (found) *found = true;
    return parts;
}

std::u16string join_parts(const std::vector<std::u16string>& parts) {
    std::u16string path;
    for (auto& p : parts) {
        path += u'\\';
        path += p;
    }
    return path;
}

NTSTATUS get_key_locked(u64 key_id, RegKeyInfo& info) {
    if (!g_db) return st::OBJECT_NAME_NOT_FOUND;
    Stmt st;
    if (!st.prepare(g_db,
                    "SELECT k.id, k.name, k.class, k.last_write, k.parent,"
                    " (SELECT COUNT(*) FROM keys c WHERE c.parent=k.id),"
                    " (SELECT COUNT(*) FROM reg_values v WHERE v.key_id=k.id),"
                    " (SELECT COALESCE(MAX(length(c.name)*2),0) FROM keys c WHERE c.parent=k.id),"
                    " (SELECT COALESCE(MAX(length(c.class)*2),0) FROM keys c WHERE c.parent=k.id),"
                    " (SELECT COALESCE(MAX(length(v.name)*2),0) FROM reg_values v WHERE v.key_id=k.id),"
                    " (SELECT COALESCE(MAX(length(v.data)),0) FROM reg_values v WHERE v.key_id=k.id)"
                    " FROM keys k WHERE k.id=?"))
        return st::UNSUCCESSFUL;
    sqlite3_bind_int64(st.p, 1, static_cast<i64>(key_id));
    if (sqlite3_step(st.p) != SQLITE_ROW) return st::OBJECT_NAME_NOT_FOUND;
    info = {};
    info.id = key_id;
    info.name = from_utf8(str_of(st.p, 1));
    info.class_name = from_utf8(str_of(st.p, 2));
    info.last_write = static_cast<u64>(sqlite3_column_int64(st.p, 3));
    info.subkeys = static_cast<u32>(sqlite3_column_int(st.p, 5));
    info.values = static_cast<u32>(sqlite3_column_int(st.p, 6));
    info.max_name_len = static_cast<u32>(sqlite3_column_int64(st.p, 7));
    info.max_class_len = static_cast<u32>(sqlite3_column_int64(st.p, 8));
    info.max_value_name_len = static_cast<u32>(sqlite3_column_int64(st.p, 9));
    info.max_value_data_len = static_cast<u32>(sqlite3_column_int64(st.p, 10));
    info.name_bytes = static_cast<u32>(info.name.size() * 2);
    auto parts = key_parts_locked(key_id);
    info.path = join_parts(parts);
    info.hive_root = false;
    return st::SUCCESS;
}

bool selected_control_set_locked(u64 system_id, std::u16string& out) {
    i64 select_id = 0;
    if (find_child(g_db, static_cast<i64>(system_id), u"Select", select_id)) {
        Stmt q;
        if (q.prepare(g_db, "SELECT data FROM reg_values WHERE key_id=? AND name_norm=?")) {
            sqlite3_bind_int64(q.p, 1, select_id);
            std::string nn = norm_name(u"Current");
            sqlite3_bind_text(q.p, 2, nn.c_str(), static_cast<int>(nn.size()), SQLITE_TRANSIENT);
            if (sqlite3_step(q.p) == SQLITE_ROW) {
                const void* p = sqlite3_column_blob(q.p, 0);
                int n = sqlite3_column_bytes(q.p, 0);
                if (p && n >= 4) {
                    u32 v = 0;
                    std::memcpy(&v, p, 4);
                    char buf[32];
                    std::snprintf(buf, sizeof(buf), "ControlSet%03u", v);
                    std::u16string cand = widen(buf);
                    i64 chk = 0;
                    if (find_child(g_db, static_cast<i64>(system_id), cand, chk)) {
                        out = cand;
                        return true;
                    }
                }
            }
        }
    }
    Stmt scan;
    if (scan.prepare(g_db, "SELECT name FROM keys WHERE parent=? ORDER BY name_norm")) {
        sqlite3_bind_int64(scan.p, 1, static_cast<i64>(system_id));
        while (sqlite3_step(scan.p) == SQLITE_ROW) {
            std::u16string nm = from_utf8(str_of(scan.p, 0));
            if (nm.size() >= 10 && name_eq_ascii(nm.substr(0, 10), "controlset")) {
                out = nm;
                return true;
            }
        }
    }
    return false;
}

NTSTATUS lookup_path_locked(const std::u16string& path_in, RegKeyInfo& info) {
    if (!g_db) return st::OBJECT_NAME_NOT_FOUND;
    SplitPath sp = split_path(path_in);
    if (sp.parts.empty()) return st::OBJECT_NAME_INVALID;
    i64 parent = 0;
    std::vector<std::u16string> resolved;
    for (size_t k = 0; k < sp.parts.size(); ++k) {
        i64 child = 0;
        bool found = find_child(g_db, parent, sp.parts[k], child);
        std::u16string matched = sp.parts[k];
        if (!found && name_eq_ascii(sp.parts[k], "currentcontrolset") && resolved.size() == 3 &&
            name_eq_ascii(resolved[0], "registry") && name_eq_ascii(resolved[1], "machine") &&
            name_eq_ascii(resolved[2], "system")) {
            std::u16string target;
            if (selected_control_set_locked(static_cast<u64>(parent), target) &&
                find_child(g_db, parent, target, child)) {
                found = true;
                matched = target;
            }
        }
        if (!found) return k + 1 < sp.parts.size() ? st::OBJECT_PATH_NOT_FOUND : st::OBJECT_NAME_NOT_FOUND;
        parent = child;
        resolved.push_back(matched);
    }
    return get_key_locked(static_cast<u64>(parent), info);
}

bool key_is_system_locked(u64 key_id) {
    auto parts = key_parts_locked(key_id);
    return parts.size() == 3 && name_eq_ascii(parts[0], "registry") && name_eq_ascii(parts[1], "machine") &&
           name_eq_ascii(parts[2], "system");
}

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

bool ensure_path_rows_locked(const std::u16string& mount_path, i64& out_id) {
    i64 parent = 0;
    SplitPath sp = split_path(mount_path);
    for (auto& part : sp.parts) {
        i64 child = 0;
        if (!find_child(g_db, parent, part, child))
            child = static_cast<i64>(insert_key_row(g_db, parent, part, std::u16string()));
        if (!child) return false;
        parent = child;
    }
    out_id = parent;
    return parent != 0;
}

NTSTATUS create_under_locked(u64 parent_id, const std::u16string& relative, const std::u16string& class_name,
                             RegKeyInfo& info, bool& created) {
    SplitPath sp = split_path(relative);
    if (sp.parts.empty()) return st::OBJECT_NAME_INVALID;
    i64 parent = static_cast<i64>(parent_id);
    u64 existing_final = 0;
    Txn txn(g_db);
    if (!txn.begin(true)) return st::UNSUCCESSFUL;
    size_t idx = 0;
    for (; idx < sp.parts.size(); ++idx) {
        i64 child = 0;
        if (!find_child(g_db, parent, sp.parts[idx], child)) break;
        parent = child;
        if (idx + 1 == sp.parts.size()) existing_final = static_cast<u64>(child);
    }
    if (idx == sp.parts.size()) {
        created = false;
        txn.rollback();
        NTSTATUS gs = get_key_locked(existing_final, info);
        return nt::ok(gs) ? st::OBJECT_NAME_EXISTS : gs;
    }
    u64 last_id = 0;
    for (size_t k = idx; k < sp.parts.size(); ++k) {
        last_id = insert_key_row(g_db, parent, sp.parts[k], k + 1 == sp.parts.size() ? class_name : std::u16string());
        if (!last_id) {
            txn.rollback();
            return st::UNSUCCESSFUL;
        }
        parent = static_cast<i64>(last_id);
    }
    if (!txn.commit()) return st::UNSUCCESSFUL;
    created = true;
    return get_key_locked(last_id, info);
}

NTSTATUS create_absolute_locked(const std::u16string& path, const std::u16string& class_name, RegKeyInfo& info,
                                bool& created) {
    SplitPath sp = split_path(path);
    if (sp.parts.empty()) return st::OBJECT_NAME_INVALID;
    i64 parent = 0;
    i64 existing_final = 0;
    size_t idx = 0;
    Txn txn(g_db);
    if (!txn.begin(true)) return st::UNSUCCESSFUL;
    for (; idx < sp.parts.size(); ++idx) {
        i64 child = 0;
        if (!find_child(g_db, parent, sp.parts[idx], child)) break;
        parent = child;
        existing_final = child;
    }
    if (idx == sp.parts.size()) {
        created = false;
        txn.rollback();
        NTSTATUS gs = get_key_locked(static_cast<u64>(existing_final), info);
        return nt::ok(gs) ? st::OBJECT_NAME_EXISTS : gs;
    }
    u64 last_id = 0;
    for (size_t k = idx; k < sp.parts.size(); ++k) {
        last_id = insert_key_row(g_db, parent, sp.parts[k], k + 1 == sp.parts.size() ? class_name : std::u16string());
        if (!last_id) {
            txn.rollback();
            return st::UNSUCCESSFUL;
        }
        parent = static_cast<i64>(last_id);
    }
    if (!txn.commit()) return st::UNSUCCESSFUL;
    created = true;
    return get_key_locked(last_id, info);
}

NTSTATUS enum_key_locked(u64 key_id, u32 index, RegKeyInfo& out) {
    if (!g_db) return st::NO_MORE_ENTRIES;
    Stmt cnt;
    i64 count = 0;
    if (cnt.prepare(g_db, "SELECT COUNT(*) FROM keys WHERE parent=?")) {
        sqlite3_bind_int64(cnt.p, 1, static_cast<i64>(key_id));
        if (sqlite3_step(cnt.p) == SQLITE_ROW) count = sqlite3_column_int64(cnt.p, 0);
    }
    bool system = key_is_system_locked(key_id);
    if (system && static_cast<i64>(index) == count) {
        RegKeyInfo target;
        std::u16string alias = u"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet";
        NTSTATUS ts = lookup_path_locked(alias, target);
        if (!nt::ok(ts)) return ts;
        out = target;
        out.id = 0;
        out.name = u"CurrentControlSet";
        out.path = alias;
        out.name_bytes = static_cast<u32>(out.name.size() * 2);
        return st::SUCCESS;
    }
    Stmt st;
    if (!st.prepare(g_db, "SELECT id FROM keys WHERE parent=? ORDER BY name_norm, seq LIMIT 1 OFFSET ?"))
        return st::UNSUCCESSFUL;
    sqlite3_bind_int64(st.p, 1, static_cast<i64>(key_id));
    sqlite3_bind_int64(st.p, 2, static_cast<i64>(index));
    if (sqlite3_step(st.p) != SQLITE_ROW) return st::NO_MORE_ENTRIES;
    return get_key_locked(static_cast<u64>(sqlite3_column_int64(st.p, 0)), out);
}

NTSTATUS read_value_row(sqlite3_stmt* st, RegValue& out) {
    out.id = static_cast<u64>(sqlite3_column_int64(st, 0));
    out.name = from_utf8(str_of(st, 1));
    out.type = static_cast<u32>(sqlite3_column_int(st, 2));
    const void* p = sqlite3_column_blob(st, 3);
    int n = sqlite3_column_bytes(st, 3);
    out.data.clear();
    if (p && n > 0) {
        const u8* q = static_cast<const u8*>(p);
        out.data.assign(q, q + n);
    }
    return st::SUCCESS;
}

}  // namespace

void registry_init(const std::string& root) {
    std::lock_guard lk(g_mu);
    if (g_inited) return;
    std::string rootdir = root;
    while (rootdir.size() > 1 && rootdir.back() == '/') rootdir.pop_back();
    g_db_path = rootdir + "/registry.db";
    if (sqlite3_open(g_db_path.c_str(), &g_db) != SQLITE_OK) {
        LOG_WARN("[registry] cannot open %s: %s", g_db_path.c_str(), g_db ? sqlite3_errmsg(g_db) : "sqlite error");
        if (g_db) sqlite3_close(g_db);
        g_db = nullptr;
        return;
    }
    if (!schema_init(g_db)) {
        LOG_WARN("[registry] schema init failed for %s", g_db_path.c_str());
        sqlite3_close(g_db);
        g_db = nullptr;
        return;
    }

    bool need_bootstrap = true;
    {
        Stmt chk;
        if (chk.prepare(g_db, "SELECT value FROM meta WHERE key='schema'")) {
            if (sqlite3_step(chk.p) == SQLITE_ROW && str_of(chk.p, 0) == kSchemaVersion) need_bootstrap = false;
        }
    }
    if (need_bootstrap) {
        Txn txn(g_db);
        if (!txn.begin(true)) {
            LOG_WARN("[registry] bootstrap begin failed for %s", g_db_path.c_str());
            sqlite3_close(g_db);
            g_db = nullptr;
            return;
        }
        bool already_bootstrapped = false;
        {
            Stmt chk;
            if (chk.prepare(g_db, "SELECT value FROM meta WHERE key='schema'")) {
                if (sqlite3_step(chk.p) == SQLITE_ROW && str_of(chk.p, 0) == kSchemaVersion)
                    already_bootstrapped = true;
            }
        }
        if (already_bootstrapped) {
            txn.rollback();
        } else {
            i64 reg = 0;
            bool paths_ok = ensure_path_rows_locked(u"\\REGISTRY", reg);
            paths_ok = paths_ok && ensure_path_rows_locked(u"\\REGISTRY\\MACHINE", reg);
            paths_ok = paths_ok && ensure_path_rows_locked(u"\\REGISTRY\\USER", reg);
            if (!paths_ok) {
                LOG_WARN("[registry] bootstrap path creation failed for %s", g_db_path.c_str());
                txn.rollback();
                sqlite3_close(g_db);
                g_db = nullptr;
                return;
            }
            bool meta_ok = false;
            {
                Stmt ins;
                if (ins.prepare(g_db, "INSERT OR REPLACE INTO meta(key,value) VALUES('schema',?)")) {
                    sqlite3_bind_text(ins.p, 1, kSchemaVersion, -1, SQLITE_STATIC);
                    meta_ok = sqlite3_step(ins.p) == SQLITE_DONE;
                }
            }
            if (!meta_ok || !txn.commit()) {
                LOG_WARN("[registry] bootstrap failed for %s", g_db_path.c_str());
                txn.rollback();
                sqlite3_close(g_db);
                g_db = nullptr;
                return;
            }
        }
    }

    struct Mount {
        const char* name;
        std::string host;
        std::u16string path;
    };
    std::vector<Mount> mounts = {
        {"SYSTEM", rootdir + "/Windows/System32/config/SYSTEM", u"\\REGISTRY\\MACHINE\\SYSTEM"},
        {"SOFTWARE", rootdir + "/Windows/System32/config/SOFTWARE", u"\\REGISTRY\\MACHINE\\SOFTWARE"},
        {"SAM", rootdir + "/Windows/System32/config/SAM", u"\\REGISTRY\\MACHINE\\SAM"},
        {"SECURITY", rootdir + "/Windows/System32/config/SECURITY", u"\\REGISTRY\\MACHINE\\SECURITY"},
        {"DEFAULT", rootdir + "/Windows/System32/config/DEFAULT", u"\\REGISTRY\\USER\\.DEFAULT"},
        {"NTUSER", rootdir + "/Users/Default/NTUSER.DAT", std::u16string(u"\\REGISTRY\\USER\\") + kCurrentUserSid},
    };
    struct stat sb {};
    for (auto& m : mounts) {
        if (stat(m.host.c_str(), &sb) != 0) continue;
        Txn txn(g_db);
        if (!txn.begin(true)) {
            LOG_WARN("[registry] hive %s begin failed", m.name);
            continue;
        }
        bool imported = false;
        {
            Stmt chk;
            if (chk.prepare(g_db, "SELECT imported FROM hives WHERE name=?")) {
                sqlite3_bind_text(chk.p, 1, m.name, -1, SQLITE_STATIC);
                if (sqlite3_step(chk.p) == SQLITE_ROW) imported = sqlite3_column_int(chk.p, 0) != 0;
            }
        }
        if (imported) {
            txn.rollback();
            continue;
        }
        i64 root_parent = 0;
        bool path_ok = ensure_path_rows_locked(m.path, root_parent);
        NTSTATUS is = path_ok ? import_hive(g_db, m.host, m.path, root_parent) : st::UNSUCCESSFUL;
        if (!nt::ok(is)) {
            txn.rollback();
            continue;
        }
        bool mark_ok = false;
        {
            Stmt ins;
            if (ins.prepare(g_db, "INSERT OR REPLACE INTO hives(name,source,imported) VALUES(?,?,1)")) {
                sqlite3_bind_text(ins.p, 1, m.name, -1, SQLITE_STATIC);
                sqlite3_bind_text(ins.p, 2, m.host.c_str(), -1, SQLITE_TRANSIENT);
                mark_ok = sqlite3_step(ins.p) == SQLITE_DONE;
            }
        }
        if (!mark_ok || !txn.commit()) {
            LOG_WARN("[registry] hive %s commit failed", m.name);
            txn.rollback();
        }
    }
    g_inited = true;
}

void registry_shutdown() {
    std::lock_guard lk(g_mu);
    if (g_db) sqlite3_close(g_db);
    g_db = nullptr;
    g_inited = false;
}

const char* registry_db_path() { return g_db_path.c_str(); }

NTSTATUS registry_get_key(u64 key_id, RegKeyInfo& info) {
    std::lock_guard lk(g_mu);
    return get_key_locked(key_id, info);
}

NTSTATUS registry_key_path(u64 key_id, std::u16string& path) {
    std::lock_guard lk(g_mu);
    auto parts = key_parts_locked(key_id);
    if (parts.empty()) return st::OBJECT_NAME_NOT_FOUND;
    path = join_parts(parts);
    return st::SUCCESS;
}

NTSTATUS registry_open(const std::u16string& path, RegKeyInfo& info) {
    std::lock_guard lk(g_mu);
    return lookup_path_locked(path, info);
}

NTSTATUS registry_create(const std::u16string& path, const std::u16string& class_name, RegKeyInfo& info, bool& created) {
    std::lock_guard lk(g_mu);
    if (!g_db) return st::UNSUCCESSFUL;
    return create_absolute_locked(path, class_name, info, created);
}

NTSTATUS registry_create_child(u64 parent_id, const std::u16string& path, const std::u16string& class_name,
                               RegKeyInfo& info, bool& created) {
    std::lock_guard lk(g_mu);
    if (!g_db) return st::UNSUCCESSFUL;
    return create_under_locked(parent_id, path, class_name, info, created);
}

NTSTATUS registry_delete_key(u64 key_id) {
    std::lock_guard lk(g_mu);
    if (!g_db) return st::OBJECT_NAME_NOT_FOUND;
    Txn txn(g_db);
    if (!txn.begin(true)) return st::UNSUCCESSFUL;
    {
        Stmt exists;
        if (!exists.prepare(g_db, "SELECT 1 FROM keys WHERE id=?")) return st::UNSUCCESSFUL;
        sqlite3_bind_int64(exists.p, 1, static_cast<i64>(key_id));
        if (sqlite3_step(exists.p) != SQLITE_ROW) return st::OBJECT_NAME_NOT_FOUND;
    }
    {
        Stmt q;
        if (!q.prepare(g_db, "SELECT COUNT(*) FROM keys WHERE parent=?")) return st::UNSUCCESSFUL;
        sqlite3_bind_int64(q.p, 1, static_cast<i64>(key_id));
        if (sqlite3_step(q.p) == SQLITE_ROW && sqlite3_column_int(q.p, 0) > 0) {
            txn.rollback();
            return 0xC0000180u;
        }
    }
    {
        Stmt d;
        if (!d.prepare(g_db, "DELETE FROM reg_values WHERE key_id=?")) return st::UNSUCCESSFUL;
        sqlite3_bind_int64(d.p, 1, static_cast<i64>(key_id));
        if (sqlite3_step(d.p) != SQLITE_DONE) return st::UNSUCCESSFUL;
    }
    {
        Stmt d;
        if (!d.prepare(g_db, "DELETE FROM keys WHERE id=?")) return st::UNSUCCESSFUL;
        sqlite3_bind_int64(d.p, 1, static_cast<i64>(key_id));
        if (sqlite3_step(d.p) != SQLITE_DONE) return st::UNSUCCESSFUL;
    }
    if (!txn.commit()) return st::UNSUCCESSFUL;
    return st::SUCCESS;
}

NTSTATUS registry_delete_key_path(const std::u16string& path) {
    RegKeyInfo info;
    NTSTATUS s = registry_open(path, info);
    if (!nt::ok(s)) return s;
    return registry_delete_key(info.id);
}

NTSTATUS registry_delete_value(u64 key_id, const std::u16string& value_name) {
    std::lock_guard lk(g_mu);
    if (!g_db) return st::OBJECT_NAME_NOT_FOUND;
    Txn txn(g_db);
    if (!txn.begin(true)) return st::UNSUCCESSFUL;
    Stmt d;
    if (!d.prepare(g_db, "DELETE FROM reg_values WHERE key_id=? AND name_norm=?")) return st::UNSUCCESSFUL;
    std::string nn = norm_name(value_name);
    sqlite3_bind_int64(d.p, 1, static_cast<i64>(key_id));
    sqlite3_bind_text(d.p, 2, nn.c_str(), static_cast<int>(nn.size()), SQLITE_TRANSIENT);
    if (sqlite3_step(d.p) != SQLITE_DONE) return st::UNSUCCESSFUL;
    int changed = sqlite3_changes(g_db);
    if (!txn.commit()) return st::UNSUCCESSFUL;
    return changed > 0 ? st::SUCCESS : st::OBJECT_NAME_NOT_FOUND;
}

NTSTATUS registry_set_value(u64 key_id, const std::u16string& value_name, u32 type, const void* data, u32 len) {
    std::lock_guard lk(g_mu);
    if (!g_db) return st::UNSUCCESSFUL;
    Txn txn(g_db);
    if (!txn.begin(true)) return st::UNSUCCESSFUL;
    RegKeyInfo kinfo;
    NTSTATUS ks = get_key_locked(key_id, kinfo);
    if (!nt::ok(ks)) return ks;
    i64 existing_id = 0;
    i64 seq = -1;
    std::string nn = norm_name(value_name);
    {
        Stmt find;
        if (!find.prepare(g_db, "SELECT id, seq FROM reg_values WHERE key_id=? AND name_norm=?"))
            return st::UNSUCCESSFUL;
        sqlite3_bind_int64(find.p, 1, static_cast<i64>(key_id));
        sqlite3_bind_text(find.p, 2, nn.c_str(), static_cast<int>(nn.size()), SQLITE_TRANSIENT);
        if (sqlite3_step(find.p) == SQLITE_ROW) {
            existing_id = sqlite3_column_int64(find.p, 0);
            seq = sqlite3_column_int64(find.p, 1);
        }
    }
    if (!existing_id) {
        Stmt seqq;
        if (seqq.prepare(g_db, "SELECT IFNULL(MAX(seq),-1)+1 FROM reg_values WHERE key_id=?")) {
            sqlite3_bind_int64(seqq.p, 1, static_cast<i64>(key_id));
            if (sqlite3_step(seqq.p) == SQLITE_ROW) seq = sqlite3_column_int64(seqq.p, 0);
        }
    }
    std::string nm = to_utf8(value_name);
    bool ok = false;
    if (existing_id) {
        Stmt up;
        if (up.prepare(g_db, "UPDATE reg_values SET type=?, data=? WHERE id=?")) {
            sqlite3_bind_int(up.p, 1, static_cast<int>(type));
            sqlite3_bind_blob(up.p, 2, len ? data : static_cast<const void*>(&data), static_cast<int>(len), SQLITE_TRANSIENT);
            sqlite3_bind_int64(up.p, 3, existing_id);
            ok = sqlite3_step(up.p) == SQLITE_DONE;
        }
    } else {
        Stmt ins;
        if (ins.prepare(g_db, "INSERT INTO reg_values(key_id,seq,name,name_norm,type,data) VALUES(?,?,?,?,?,?)")) {
            sqlite3_bind_int64(ins.p, 1, static_cast<i64>(key_id));
            sqlite3_bind_int64(ins.p, 2, seq < 0 ? 0 : seq);
            sqlite3_bind_text(ins.p, 3, nm.c_str(), static_cast<int>(nm.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(ins.p, 4, nn.c_str(), static_cast<int>(nn.size()), SQLITE_TRANSIENT);
            sqlite3_bind_int(ins.p, 5, static_cast<int>(type));
            sqlite3_bind_blob(ins.p, 6, len ? data : static_cast<const void*>(&data), static_cast<int>(len), SQLITE_TRANSIENT);
            ok = sqlite3_step(ins.p) == SQLITE_DONE;
        }
    }
    if (!ok || !txn.commit()) {
        txn.rollback();
        return st::UNSUCCESSFUL;
    }
    return st::SUCCESS;
}

NTSTATUS registry_get_value(u64 key_id, const std::u16string& value_name, RegValue& out) {
    std::lock_guard lk(g_mu);
    if (!g_db) return st::OBJECT_NAME_NOT_FOUND;
    Stmt st;
    if (!st.prepare(g_db, "SELECT id, name, type, data FROM reg_values WHERE key_id=? AND name_norm=? LIMIT 1"))
        return st::UNSUCCESSFUL;
    std::string nn = norm_name(value_name);
    sqlite3_bind_int64(st.p, 1, static_cast<i64>(key_id));
    sqlite3_bind_text(st.p, 2, nn.c_str(), static_cast<int>(nn.size()), SQLITE_TRANSIENT);
    if (sqlite3_step(st.p) != SQLITE_ROW) return st::OBJECT_NAME_NOT_FOUND;
    return read_value_row(st.p, out);
}

NTSTATUS registry_enum_key(u64 key_id, u32 index, RegKeyInfo& out) {
    std::lock_guard lk(g_mu);
    return enum_key_locked(key_id, index, out);
}

NTSTATUS registry_enum_value(u64 key_id, u32 index, RegValue& out) {
    std::lock_guard lk(g_mu);
    if (!g_db) return st::NO_MORE_ENTRIES;
    RegKeyInfo kinfo;
    NTSTATUS ks = get_key_locked(key_id, kinfo);
    if (!nt::ok(ks)) return ks;
    Stmt st;
    if (!st.prepare(g_db, "SELECT id, name, type, data FROM reg_values WHERE key_id=? ORDER BY seq, id LIMIT 1 OFFSET ?"))
        return st::SUCCESS;
    sqlite3_bind_int64(st.p, 1, static_cast<i64>(key_id));
    sqlite3_bind_int64(st.p, 2, static_cast<i64>(index));
    if (sqlite3_step(st.p) != SQLITE_ROW) return st::NO_MORE_ENTRIES;
    return read_value_row(st.p, out);
}

NTSTATUS registry_rename_key(u64 key_id, const std::u16string& new_name, std::u16string& new_path) {
    std::lock_guard lk(g_mu);
    if (!g_db) return st::OBJECT_NAME_NOT_FOUND;
    if (new_name.empty()) return st::OBJECT_NAME_INVALID;
    Txn txn(g_db);
    if (!txn.begin(true)) return st::UNSUCCESSFUL;
    i64 parent = 0;
    {
        Stmt ps;
        if (!ps.prepare(g_db, "SELECT parent FROM keys WHERE id=?")) return st::UNSUCCESSFUL;
        sqlite3_bind_int64(ps.p, 1, static_cast<i64>(key_id));
        if (sqlite3_step(ps.p) != SQLITE_ROW) return st::OBJECT_NAME_NOT_FOUND;
        parent = sqlite3_column_int64(ps.p, 0);
    }
    i64 existing = 0;
    if (find_child(g_db, parent, new_name, existing) && static_cast<u64>(existing) != key_id)
        return st::OBJECT_NAME_COLLISION;
    Stmt up;
    if (!up.prepare(g_db, "UPDATE keys SET name=?, name_norm=?, max_name_len=? WHERE id=?"))
        return st::UNSUCCESSFUL;
    std::string nm = to_utf8(new_name);
    std::string nn = norm_name(new_name);
    sqlite3_bind_text(up.p, 1, nm.c_str(), static_cast<int>(nm.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(up.p, 2, nn.c_str(), static_cast<int>(nn.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int(up.p, 3, static_cast<int>(new_name.size() * 2));
    sqlite3_bind_int64(up.p, 4, static_cast<i64>(key_id));
    if (sqlite3_step(up.p) != SQLITE_DONE) return st::UNSUCCESSFUL;
    if (!txn.commit()) return st::UNSUCCESSFUL;
    new_path = join_parts(key_parts_locked(key_id));
    return st::SUCCESS;
}

NTSTATUS registry_flush() {
    std::lock_guard lk(g_mu);
    if (!g_db) return st::SUCCESS;
    sqlite3_wal_checkpoint_v2(g_db, nullptr, SQLITE_CHECKPOINT_PASSIVE, nullptr, nullptr);
    return st::SUCCESS;
}

}  // namespace nt
