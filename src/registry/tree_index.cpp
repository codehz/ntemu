#include "tree.hpp"
#include "key_security.hpp"

#include <algorithm>
#include <set>

namespace nt::cm {

NTSTATUS Tree::index(u64 id, const Index*& result) {
    const Delta* key;
    auto status = node(id, key);
    if (status != st::SUCCESS) return status;
    if (auto it = cache_.find(id); it != cache_.end()) {
        result = &it->second;
        return st::SUCCESS;
    }

    Index idx;
    auto& meta = idx.meta;
    meta.last_write = key->time;
    auto add_value = [&](bool overlay, u32 slot, NameView name, size_t bytes) {
        idx.values.emplace_back(overlay, slot);
        meta.max_value_name_len = std::max<u32>(meta.max_value_name_len, name.size() * 2);
        meta.max_value_data_len = std::max<u32>(meta.max_value_data_len, bytes);
    };

    // Merge in folded order. Read the original NK spelling before applying
    // overrides: a renamed native child already has its new name in node().
    auto children = key->children;
    if (auto* view = hive(id)) {
        const u32 cell = static_cast<u32>(id);
        HiveKey base;
        status = view->key(cell, base);
        if (status != st::SUCCESS) return status;
        for (u32 i = 0; i < base.meta.subkeys; ++i) {
            u32 offset;
            status = view->child(cell, i, offset);
            if (status != st::SUCCESS) return status;
            HiveKey nk;
            status = view->key(offset, nk);
            if (status != st::SUCCESS) return status;
            children.try_emplace(fold(nk.name), KeyId::base({static_cast<HiveId>(id >> 32), offset}).value);
        }

        std::set<std::u16string> masked(key->hidden.begin(), key->hidden.end());
        for (const auto& v : key->values) masked.insert(fold(v.name));
        for (u32 i = 0; i < base.meta.values; ++i) {
            HiveValue v;
            status = view->value(cell, i, v);
            if (status != st::SUCCESS) return status;
            if (masked.empty() || !masked.contains(fold(v.name))) add_value(false, i, v.name, v.data.size());
        }
    }
    for (const auto& [name, target] : children) {
        if (!target) continue;
        const Delta* entry;
        status = node(target, entry);
        if (status != st::SUCCESS) return status;
        idx.children.push_back(target);
        meta.max_name_len = std::max<u32>(meta.max_name_len, name.size() * 2);
        meta.max_class_len = std::max<u32>(meta.max_class_len, entry->cls.size() * 2);
    }
    for (u32 i = 0; i < key->values.size(); ++i) {
        const auto& v = key->values[i];
        add_value(true, i, v.name, v.data.size());
    }
    meta.subkeys = idx.children.size();
    meta.values = idx.values.size();
    result = &cache_.emplace(id, std::move(idx)).first->second;
    return st::SUCCESS;
}

NTSTATUS Tree::enum_value(u64 id, u32 i, RegValue& result) {
    const Index* idx;
    auto status = index(id, idx);
    if (status != st::SUCCESS) return status;
    if (i >= idx->values.size()) return st::NO_MORE_ENTRIES;
    auto [overlay, slot] = idx->values[i];
    if (overlay) {
        const Delta* key;
        status = node(id, key);
        if (status != st::SUCCESS) return status;
        result = key->values[slot];
    } else {
        HiveValue v;
        status = hive(id)->value(static_cast<u32>(id), slot, v);
        if (status != st::SUCCESS) return status;
        result = base_value(id, std::move(v));
    }
    return st::SUCCESS;
}

NTSTATUS Tree::info(u64 id, RegKeyInfo& out, bool full) {
    const Delta* key;
    auto status = node(id, key);
    if (status != st::SUCCESS) return status;
    out = {};
    out.id = id;
    out.name = key->name;
    out.name_bytes = key->name.size() * 2;
    out.class_name = key->cls;
    out.last_write = key->time;
    out.hive_root = key->mounted;
    if (auto* view = hive(id)) out.hive_root = view->root() == static_cast<u32>(id);

    std::vector<NameView> parts;
    for (;;) {
        parts.emplace_back(key->name);
        if (!key->parent) break;
        status = node(key->parent, key);
        if (status != st::SUCCESS) return status;
    }
    for (auto it = parts.rbegin(); it != parts.rend(); ++it) {
        out.path += u'\\';
        out.path += *it;
    }
    if (!full) return st::SUCCESS;
    const Index* idx;
    status = index(id, idx);
    if (status != st::SUCCESS) return status;
    const auto& m = idx->meta;
    out.subkeys = m.subkeys;
    out.values = m.values;
    out.max_name_len = m.max_name_len;
    out.max_class_len = m.max_class_len;
    out.max_value_name_len = m.max_value_name_len;
    out.max_value_data_len = m.max_value_data_len;
    return st::SUCCESS;
}

bool Tree::proxy_configured() const {
    // Native hives commonly contain ProxyEnable=0 and direct/autodetect
    // profiles. Even an identical guest write is explicit policy. Consult
    // the transaction-visible Delta before checking the imported bytes.
    auto configured = [&](NameView path, std::initializer_list<NameView> names) {
        u64 id;
        auto s = resolve(0, path, 0, id);
        if (s == st::OBJECT_NAME_NOT_FOUND || s == st::OBJECT_PATH_NOT_FOUND) return false;
        const Delta* key;
        if (!ok(s) || !ok(node(id, key))) return true;
        for (auto name : names) {
            for (const auto& v : key->values)
                if (!names_.compare(v.name, name) && v.id != kMigratedDefault) return true;
            RegValue v;
            s = value(id, name, v);
            if (s == st::OBJECT_NAME_NOT_FOUND) continue;
            if (!ok(s)) return true;
            if (v.type == 3) {
                if (v.data.size() >= 12 && (v.data[8] & 6)) return true; // PROXY or PAC
            } else if (std::any_of(v.data.begin(), v.data.end(), [](u8 b) { return b != 0; })) {
                return true;
            }
        }
        return false;
    };
    return configured(user_internet(), {u"ProxyEnable", u"ProxyServer", u"ProxyOverride", u"AutoConfigURL"}) ||
           configured(user_connections(), {u"DefaultConnectionSettings"}) ||
           configured(machine_connections, {u"WinHttpSettings"});
}

NTSTATUS Tree::read(const Request& req, Reply& out) {
    out = {};
    const Delta* key;
    if (req.key || req.op != Command::Open) {
        auto status = node(req.key, key);
        if (status != st::SUCCESS) return status;
    }
    switch (req.op) {
    case Command::Open: {
        u64 id;
        auto path = view_path(req);
        if (path.status != st::SUCCESS) return path.status;
        auto status = resolve(path.root, path.name, req.options, id);
        if (status != st::SUCCESS) return status;
        status = node(id, key);
        if (status != st::SUCCESS) return status;
        status = key_access(key->security, req.access, out.granted, req.subject);
        if (status != st::SUCCESS) return status;
        if (req.options == kInternetView && proxy_configured()) out.values.emplace_back();
        return info(id, out.key, false);
    }
    case Command::QuerySecurity:
        return query_security(key->security, req.options, out.values.emplace_back().data);
    case Command::QueryKey: {
        auto s = info(req.key, out.key, true);
        if (!ok(s) || req.options != kInternetView) return s;
        out.granted = proxy_configured();
        if (out.granted) return st::SUCCESS;
        // Snapshot only for enumeration and key statistics. Named reads
        // need only the policy decision and the resolved key path.
        if (req.index) {
            out.values.resize(out.key.values);
            for (u32 i = 0; i < out.key.values; ++i) {
                s = enum_value(req.key, i, out.values[i]);
                if (!ok(s)) return s;
            }
        }
        return st::SUCCESS;
    }
    case Command::EnumKey: {
        const Index* idx;
        auto status = index(req.key, idx);
        if (status != st::SUCCESS) return status;
        if (req.index >= idx->children.size()) return st::NO_MORE_ENTRIES;
        // Basic/Node enumeration must not index the next level of a large tree.
        return info(idx->children[req.index], out.key, req.options != kEnumWithoutStats);
    }
    case Command::QueryValue:
    case Command::EnumValue: {
        RegValue v;
        auto status = req.op == Command::QueryValue ? value(req.key, req.name, v)
                                                    : enum_value(req.key, req.index, v);
        if (status == st::SUCCESS) out.values.push_back(std::move(v));
        return status;
    }
    case Command::QueryMultiple:
        out.values.reserve(req.names.size());
        for (const auto& name : req.names) {
            auto status = value(req.key, name, out.values.emplace_back());
            if (status != st::SUCCESS) {
                out.values.clear();
                return status;
            }
        }
        return st::SUCCESS;
    default:
        return st::INVALID_PARAMETER;
    }
}

}  // namespace nt::cm
