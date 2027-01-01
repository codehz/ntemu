#include "tree.hpp"
#include "key_security.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>

namespace nt::cm {
namespace {
u64 file_time() {
    using namespace std::chrono;
    auto elapsed = system_clock::now().time_since_epoch();
    return 116444736000000000ull + duration_cast<nanoseconds>(elapsed).count() / 100;
}

bool valid_leaf(NameView name) {
    return !name.empty() && name.size() <= 255 && name.find(u'\\') == NameView::npos &&
           name.find(u'\0') == NameView::npos;
}
}  // namespace

NTSTATUS Tree::prepare(const Request& req, Batch& batch, Reply& out) {
    batch = {};
    batch.next = next_;
    out = {};
    const Delta* key;
    if (req.op == Command::Create) {
        auto normalized = view_path(req);
        if (normalized.status != st::SUCCESS) return normalized.status;
        NameView path = normalized.name;
        while (path.size() > 1 && path.back() == u'\\') path.remove_suffix(1);
        const bool link = req.options & kCreateLink;
        u64 id;
        auto status = resolve(normalized.root, path, req.options | (link ? kOpenLink : 0), id);
        if (status == st::SUCCESS) {
            if (link) return st::OBJECT_NAME_COLLISION;
            status = node(id, key);
            if (status != st::SUCCESS) return status;
            out.key.id = id;
            out.key.name = key->name;
            return key_access(key->security, req.access, out.granted, req.subject);
        }
        if (status != st::OBJECT_NAME_NOT_FOUND && status != st::OBJECT_PATH_NOT_FOUND) return status;

        auto split = path.rfind(u'\\');
        NameView leaf = path.substr(split == NameView::npos ? 0 : split + 1);
        if (!valid_leaf(leaf)) return st::OBJECT_NAME_INVALID;
        NameView prefix = split == NameView::npos ? NameView{} : path.substr(0, split);
        u64 parent;
        status = resolve(normalized.root, prefix, 0, parent);
        if (status == st::OBJECT_NAME_NOT_FOUND) return st::OBJECT_PATH_NOT_FOUND;
        if (status != st::SUCCESS) return status;
        status = node(parent, key);
        if (status != st::SUCCESS) return status;
        // A dangling link is not a free slot, even though full resolution failed.
        u64 existing;
        auto found = child(parent, leaf, existing);
        if (found == st::SUCCESS) return st::OBJECT_NAME_NOT_FOUND;
        if (found != st::OBJECT_NAME_NOT_FOUND) return found;
        bool transient = req.options & kCreateVolatile;
        if (key->transient && !transient) {
            const Delta* ancestor = key;
            while (!ancestor->mounted && ancestor->transient) {
                status = node(ancestor->parent, ancestor);
                if (!ok(status)) return status;
            }
            if (!ancestor->mounted) return st::CHILD_MUST_BE_VOLATILE;
            transient = true;
        }
        id = transient ? session_ : next_;
        if ((id >> 62) != ((id + 1) >> 62)) return st::INSUFFICIENT_RESOURCES;
        if (!transient) ++batch.next;
        auto& updated = batch.changes.emplace(parent, *key).first->second;
        updated.children[fold(leaf)] = id;
        auto& created = batch.changes[id];
        status = create_security(key->security, req.data, created.security, req.subject);
        if (!ok(status)) return status;
        status = key_access(created.security, req.access, out.granted, req.subject);
        if (!ok(status)) return status;
        created.parent = parent;
        created.time = updated.time = file_time();
        created.name = leaf;
        created.cls = req.class_name;
        created.link = link;
        created.transient = transient;
        batch.notify = parent;
        batch.mask = 1;
        out.created = true;
        out.key.id = id;
        out.key.name = leaf;
        return st::SUCCESS;
    }

    auto status = node(req.key, key);
    if (status != st::SUCCESS) return status;
    if (req.op == Command::SetSecurity || req.op == Command::SetInformation) {
        auto& updated = batch.changes.emplace(req.key, *key).first->second;
        batch.notify = req.key;
        if (req.op == Command::SetSecurity) {
            batch.mask = 8;
            return set_security(updated.security, req.options, req.data, subject_sid(req.subject));
        }
        if (req.data.size() != sizeof(updated.time)) return st::INFO_LENGTH_MISMATCH;
        std::memcpy(&updated.time, req.data.data(), sizeof(updated.time));
        batch.mask = 2;
        return st::SUCCESS;
    }
    if (req.op == Command::SetValue || req.op == Command::DeleteValue) {
        const bool remove = req.op == Command::DeleteValue;
        RegValue old;
        status = value(req.key, req.name, old);
        if (status != st::SUCCESS && (remove || status != st::OBJECT_NAME_NOT_FOUND)) return status;
        auto& updated = batch.changes.emplace(req.key, *key).first->second;
        auto it = std::find_if(updated.values.begin(), updated.values.end(), [&](const RegValue& v) {
            return names_.compare(v.name, req.name) == 0;
        });
        if (remove) {
            if (it != updated.values.end()) updated.values.erase(it);
            if (hive(req.key)) updated.hidden.push_back(fold(req.name));
        } else {
            if (!updated.hidden.empty()) std::erase(updated.hidden, fold(req.name));
            // A later explicit write, even of identical bytes, is policy.
            bool migrated = req.options == kInternetMigration &&
                            (it == updated.values.end() || it->id == kMigratedDefault);
            if (it == updated.values.end()) {
                auto& v = updated.values.emplace_back();
                v.name = status == st::SUCCESS ? std::move(old.name) : req.name;
                it = updated.values.end() - 1;
            }
            it->id = migrated ? kMigratedDefault : 0;
            it->type = req.type;
            it->data = req.data;
        }
        if (updated.link && names_.compare(req.name, u"SymbolicLinkValue") == 0) {
            updated.target.clear();
            if (!remove && req.type == 6 && !req.data.empty() && req.data.size() % sizeof(char16_t) == 0) {
                updated.target.resize(req.data.size() / sizeof(char16_t));
                std::memcpy(updated.target.data(), req.data.data(), req.data.size());
                if (updated.target.back() == u'\0') updated.target.pop_back();
            }
        }
        updated.time = file_time();
        batch.notify = req.key;
        batch.mask = 4;
        return st::SUCCESS;
    }

    if (req.op != Command::Delete && req.op != Command::Rename) return st::INVALID_PARAMETER;
    auto* base = hive(req.key);
    if (key->mounted || (req.key >> 62) == 3 || (base && base->root() == static_cast<u32>(req.key)))
        return st::CANNOT_DELETE;
    const Delta* parent;
    status = node(key->parent, parent);
    if (status != st::SUCCESS) return status;
    if (req.op == Command::Delete) {
        const Index* visible;
        status = index(req.key, visible);
        if (status != st::SUCCESS) return status;
        if (!visible->children.empty()) return st::KEY_HAS_CHILDREN;
        auto& tombstone = batch.changes[req.key];
        tombstone.parent = key->parent;
        tombstone.name = key->name;
        tombstone.transient = key->transient;
        tombstone.deleted = true;
    } else {
        if (!valid_leaf(req.name)) return st::OBJECT_NAME_INVALID;
        u64 target;
        status = child(key->parent, req.name, target);
        if (status == st::SUCCESS) {
            if (target != req.key) return st::OBJECT_NAME_COLLISION;
        } else if (status != st::OBJECT_NAME_NOT_FOUND) return status;
        batch.changes.emplace(req.key, *key).first->second.name = req.name;
    }
    auto& updated = batch.changes.emplace(key->parent, *parent).first->second;
    updated.children[fold(key->name)] = 0;
    if (req.op == Command::Rename) updated.children[fold(req.name)] = req.key;
    updated.time = batch.changes.at(req.key).time = file_time();
    batch.notify = key->parent;
    batch.mask = 1;
    return st::SUCCESS;
}

void Tree::apply(Batch& batch) {
    // All storage was acquired before the journal commit. Merge transfers new
    // nodes, leaving only replacements (now the old images) in the batch.
    for (auto& [id, image] : batch.changes) {
        cache_.erase(id);
        if (id == session_) ++session_;
        auto it = nodes_.find(id);
        if (it != nodes_.end()) std::swap(it->second, image);
    }
    nodes_.merge(batch.changes);
    batch.changes.clear();
    next_ = batch.next;
}

}  // namespace nt::cm
