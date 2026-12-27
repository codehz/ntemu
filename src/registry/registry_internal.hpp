#pragma once

#include "registry.hpp"
#include <sqlite3.h>

namespace nt::registry_detail {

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

inline std::string norm_name(const std::u16string& s) {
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

inline std::string to_utf8(const std::u16string& s) { return narrow(s); }

NTSTATUS import_hive(sqlite3* db, const std::string& host, const std::u16string& mount_path, i64 root_parent);

}  // namespace nt::registry_detail
