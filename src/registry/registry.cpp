#include "registry_internal.hpp"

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

using namespace registry_detail;

namespace {

constexpr const char* kSchemaVersion = "1";
constexpr u64 kEpochDelta = 116444736000000000ull;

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
        // Follow the lookup alias before creating any missing descendant.
        // A literal CurrentControlSet would hide the selected control set.
        if (name_eq_ascii(sp.parts[idx], "currentcontrolset") && key_is_system_locked(parent)) {
            std::u16string target;
            if (!selected_control_set_locked(parent, target)) return st::OBJECT_PATH_NOT_FOUND;
            sp.parts[idx] = std::move(target);
        }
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
    return create_under_locked(0, path, class_name, info, created);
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
