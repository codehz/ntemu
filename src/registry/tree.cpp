#include "tree.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sys/stat.h>

namespace nt::cm {
namespace {
constexpr u64 kNamespace = 3ull << 62;
constexpr u64 kRegistry = kNamespace | 1;
constexpr u64 kMachine = kNamespace | 2;
constexpr u64 kUser = kNamespace | 3;
constexpr u64 kDefault = kNamespace | 4;
constexpr u64 kSid = kNamespace | 5;
constexpr u64 kUserSoftware = kNamespace | 6;
constexpr u32 kSymbolicLink = 0x10;
constexpr u32 kRegLink = 6;

void append32(std::vector<u8>& v, u32 x) {
    for (unsigned i = 0; i < 4; ++i) v.push_back(static_cast<u8>(x >> (8 * i)));
}
void append64(std::vector<u8>& v, u64 x) {
    for (unsigned i = 0; i < 8; ++i) v.push_back(static_cast<u8>(x >> (8 * i)));
}
void append_string(std::vector<u8>& v, NameView s) {
    append32(v, static_cast<u32>(s.size()));
    for (char16_t c : s) {
        v.push_back(static_cast<u8>(c));
        v.push_back(static_cast<u8>(c >> 8));
    }
}

std::u16string control_set(u32 value) {
    char text[32];
    std::snprintf(text, sizeof(text), "ControlSet%03u", value);
    std::u16string out;
    for (const char* p = text; *p; ++p) out.push_back(static_cast<char16_t>(*p));
    return out;
}
}  // namespace

std::u16string Tree::fold(NameView name) const {
    std::u16string out;
    out.reserve(name.size());
    for (char16_t c : name) out.push_back(names_.upper(c));
    return out;
}

HiveView* Tree::hive(u64 id) const {
    if (!id || (id >> 62)) return nullptr;
    auto it = hives_.find(static_cast<u32>(id >> 32));
    return it == hives_.end() ? nullptr : it->second.get();
}

NTSTATUS Tree::init(const std::string& root) {
    names_ = Names{};
    auto nls = names_.load(root + "/Windows/System32/l_intl.nls");
    if (!ok(nls)) return nls;

    nodes_.clear();
    baseline_.clear();
    hives_.clear();
    cache_.clear();
    identity.clear();
    next_ = 1ull << 62;
    session_ = 2ull << 62;

    auto add_synthetic = [&](u64 id, u64 parent, NameView name) -> Delta& {
        Delta d;
        d.parent = parent;
        d.name = name;
        return baseline_.emplace(id, std::move(d)).first->second;
    };
    add_synthetic(kRegistry, 0, u"REGISTRY");
    add_synthetic(kMachine, kRegistry, u"MACHINE");
    add_synthetic(kUser, kRegistry, u"USER");
    baseline_.at(kRegistry).children.emplace(fold(u"Machine"), kMachine);
    baseline_.at(kRegistry).children.emplace(fold(u"User"), kUser);

    constexpr u32 identity_version = 1;
    append32(identity, identity_version);
    auto mount = [&](HiveId hive_id, const char* filename, u64 parent, NameView name) -> NTSTATUS {
        std::string path = root + filename;
        struct stat stbuf {};
        if (::stat(path.c_str(), &stbuf) != 0) return st::SUCCESS;
        auto view = std::make_unique<HiveView>(names_);
        auto status = view->mount(path);
        if (!ok(status)) return status;
        u32 cell = view->root();
        u64 id = KeyId::base({hive_id, cell}).value;
        HiveKey descriptor;
        status = view->key(cell, descriptor);
        if (!ok(status)) return status;

        Delta d;
        d.parent = parent;
        d.name = name;
        d.cls = descriptor.class_name;
        d.time = descriptor.meta.last_write;
        if (descriptor.flags & kSymbolicLink) {
            HiveValue link_value;
            if (view->find_value(cell, u"SymbolicLinkValue", link_value) == st::SUCCESS &&
                link_value.type == kRegLink && link_value.data.size() % 2 == 0) {
                d.link = true;
                d.target.resize(link_value.data.size() / 2);
                if (!d.target.empty()) std::memcpy(d.target.data(), link_value.data.data(), link_value.data.size());
                if (!d.target.empty() && d.target.back() == u'\0') d.target.pop_back();
            }
        }
        baseline_.emplace(id, std::move(d));
        baseline_.at(parent).children.emplace(fold(name), id);
        hives_.emplace(static_cast<u32>(hive_id), std::move(view));

        // Fingerprint the source file without eagerly reading its data cells.
        append32(identity, static_cast<u32>(hive_id));
        append_string(identity, name);
        append64(identity, static_cast<u64>(stbuf.st_size));
        append64(identity, static_cast<u64>(stbuf.st_mtim.tv_sec));
        append64(identity, static_cast<u64>(stbuf.st_mtim.tv_nsec));
        append64(identity, static_cast<u64>(stbuf.st_dev));
        append64(identity, static_cast<u64>(stbuf.st_ino));
        std::ifstream in(path, std::ios::binary);
        std::array<u8, 4096> header{};
        if (!in.read(reinterpret_cast<char*>(header.data()), header.size())) return st::NOT_REGISTRY_FILE;
        u64 fingerprint = 1469598103934665603ull;
        for (u8 byte : header) fingerprint = (fingerprint ^ byte) * 1099511628211ull;
        append64(identity, fingerprint);
        return st::SUCCESS;
    };

    auto status = mount(HiveId::System, "/Windows/System32/config/SYSTEM", kMachine, u"SYSTEM");
    if (!ok(status)) return status;
    status = mount(HiveId::Software, "/Windows/System32/config/SOFTWARE", kMachine, u"SOFTWARE");
    if (!ok(status)) return status;
    status = mount(HiveId::Sam, "/Windows/System32/config/SAM", kMachine, u"SAM");
    if (!ok(status)) return status;
    status = mount(HiveId::Security, "/Windows/System32/config/SECURITY", kMachine, u"SECURITY");
    if (!ok(status)) return status;
    status = mount(HiveId::Default, "/Windows/System32/config/DEFAULT", kUser, u".DEFAULT");
    if (!ok(status)) return status;
    status = mount(HiveId::User, "/Users/Default/NTUSER.DAT", kUser, kCurrentUserSid);
    if (!ok(status)) return status;

    const auto& children = baseline_.at(kMachine).children;
    auto system_it = children.find(fold(u"SYSTEM"));
    if (system_it != children.end() && hives_.contains(static_cast<u32>(HiveId::System))) {
        system_ = system_it->second;
        u64 current = 0;
        auto status = child(system_, u"Select", current);
        if (status == st::SUCCESS) {
            RegValue selected;
            if (value(current, u"Current", selected) == st::SUCCESS && selected.data.size() >= sizeof(u32)) {
                u32 number;
                std::memcpy(&number, selected.data.data(), sizeof(number));
                std::u16string target_name = control_set(number);
                u64 target = 0;
                if (child(system_, target_name, target) == st::SUCCESS) {
                    alias_ = kNamespace | 16;
                    Delta link;
                    link.parent = system_;
                    link.name = u"CurrentControlSet";
                    link.link = true;
                    link.target = u"\\REGISTRY\\MACHINE\\SYSTEM\\" + target_name;
                    baseline_.emplace(alias_, std::move(link));
                    baseline_.at(system_).children[fold(u"CurrentControlSet")] = alias_;
                }
            }
        }
    }

    // If the image has no user profile hive, expose a minimal empty Software key.
    if (!hives_.contains(static_cast<u32>(HiveId::User))) {
        auto& sid = add_synthetic(kSid, kUser, kCurrentUserSid);
        sid.children.emplace(fold(u"Software"), kUserSoftware);
        add_synthetic(kUserSoftware, kSid, u"Software");
        baseline_.at(kUser).children[fold(kCurrentUserSid)] = kSid;
    }
    return st::SUCCESS;
}


NTSTATUS Tree::node(u64 id, const Delta*& out) const {
    if (!id) return st::OBJECT_NAME_NOT_FOUND;
    auto current = nodes_.find(id);
    if (current != nodes_.end()) {
        if (current->second.deleted) return st::KEY_DELETED;
        out = &current->second;
        return st::SUCCESS;
    }
    auto cached = baseline_.find(id);
    if (cached != baseline_.end()) {
        if (cached->second.deleted) return st::KEY_DELETED;
        out = &cached->second;
        return st::SUCCESS;
    }
    auto* view = hive(id);
    if (!view) return st::OBJECT_NAME_NOT_FOUND;
    HiveKey key;
    auto status = view->key(static_cast<u32>(id), key);
    if (!ok(status)) return status;
    u32 slot = static_cast<u32>(id >> 32);
    Delta d;
    d.name = std::move(key.name);
    d.cls = std::move(key.class_name);
    d.time = key.meta.last_write;
    d.parent = key.parent == 0xffffffffu ? 0 : KeyId::base({static_cast<HiveId>(slot), key.parent}).value;
    d.link = (key.flags & kSymbolicLink) != 0;
    if (d.link) {
        HiveValue target;
        if (view->find_value(static_cast<u32>(id), u"SymbolicLinkValue", target) == st::SUCCESS &&
            target.type == kRegLink && target.data.size() % 2 == 0) {
            d.target.resize(target.data.size() / 2);
            if (!d.target.empty()) std::memcpy(d.target.data(), target.data.data(), target.data.size());
            if (!d.target.empty() && d.target.back() == u'\0') d.target.pop_back();
        }
    }
    auto [it, inserted] = baseline_.try_emplace(id, std::move(d));
    out = &it->second;
    return st::SUCCESS;
}

NTSTATUS Tree::child(u64 id, NameView name, u64& result) const {
    const Delta* parent;
    auto status = node(id, parent);
    if (!ok(status)) return status;
    auto folded = fold(name);
    if (auto it = parent->children.find(folded); it != parent->children.end()) {
        if (!it->second) return st::OBJECT_NAME_NOT_FOUND;
        const Delta* target;
        status = node(it->second, target);
        if (status == st::KEY_DELETED) return st::OBJECT_NAME_NOT_FOUND;
        if (!ok(status)) return status;
        result = it->second;
        return st::SUCCESS;
    }
    auto* view = hive(id);
    if (!view) return st::OBJECT_NAME_NOT_FOUND;
    u32 offset;
    status = view->find_child(static_cast<u32>(id), name, offset);
    if (status == st::SUCCESS) result = KeyId::base({static_cast<HiveId>(id >> 32), offset}).value;
    return status;
}

NTSTATUS Tree::resolve(u64 root, NameView path, u32 options, u64& id, unsigned depth) const {
    if (depth > 32) return st::OBJECT_PATH_NOT_FOUND;
    bool absolute = !path.empty() && (path.front() == u'\\' || path.front() == u'/');
    u64 current = absolute || !root ? kRegistry : root;
    if (path.empty()) {
        if (!current) return st::OBJECT_NAME_INVALID;
        const Delta* empty;
        auto status = node(current, empty);
        if (ok(status)) id = current;
        return status;
    }
    std::vector<NameView> parts;
    size_t at = 0;
    while (at < path.size()) {
        while (at < path.size() && (path[at] == u'\\' || path[at] == u'/')) ++at;
        size_t end = at;
        while (end < path.size() && path[end] != u'\\' && path[end] != u'/') ++end;
        if (at < end) parts.push_back(path.substr(at, end - at));
        at = end;
    }
    if (current == kRegistry && !parts.empty() && names_.compare(parts.front(), u"Registry") == 0)
        parts.erase(parts.begin());
    if (parts.empty()) {
        if (current == kRegistry) { id = kRegistry; return st::SUCCESS; }
        if (!absolute && root) { id = root; return st::SUCCESS; }
        return st::OBJECT_NAME_INVALID;
    }
    for (size_t i = 0; i < parts.size(); ++i) {
        auto status = child(current, parts[i], current);
        if (status != st::SUCCESS)
            return i + 1 < parts.size() && status == st::OBJECT_NAME_NOT_FOUND ? st::OBJECT_PATH_NOT_FOUND : status;
        const Delta* opened;
        status = node(current, opened);
        if (!ok(status)) return status;
        bool final = i + 1 == parts.size();
        if (opened->link && (!final || !(options & kOpenLink))) {
            if (opened->target.empty()) return st::OBJECT_PATH_NOT_FOUND;
            u64 target;
            status = resolve(0, opened->target, 0, target, depth + 1);
            if (!ok(status)) return status;
            current = target;
        }
    }
    id = current;
    return st::SUCCESS;
}

NTSTATUS Tree::value(u64 id, NameView name, RegValue& result) const {
    const Delta* key;
    auto status = node(id, key);
    if (!ok(status)) return status;
    auto folded = fold(name);
    for (const auto& value : key->values) {
        if (names_.compare(value.name, name) == 0) {
            result = value;
            return st::SUCCESS;
        }
    }
    if (std::find(key->hidden.begin(), key->hidden.end(), folded) != key->hidden.end())
        return st::OBJECT_NAME_NOT_FOUND;
    auto* view = hive(id);
    if (!view) return st::OBJECT_NAME_NOT_FOUND;
    HiveValue native;
    status = view->find_value(static_cast<u32>(id), name, native);
    if (!ok(status)) return status;
    result = {0, std::move(native.name), native.type, {native.data.begin(), native.data.end()}};
    return st::SUCCESS;
}

bool Tree::below(u64 id, u64 ancestor) const {
    for (unsigned depth = 0; id && depth < 128; ++depth) {
        if (id == ancestor) return true;
        const Delta* current;
        if (!ok(node(id, current))) return false;
        id = current->parent;
    }
    return false;
}

}  // namespace nt::cm
