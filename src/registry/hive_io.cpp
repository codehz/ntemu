#include "hive_io.hpp"
#include "key_security.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <set>
#include <unistd.h>

namespace nt::cm {
namespace {
constexpr u32 nil = 0xffffffff, page = 4096, chunk = 16344;
constexpr size_t image_limit = 64 * 1024 * 1024;

// One page-aligned HBIN. Keep cell offsets relative to its start; no pointer
// into the image survives growth. Offsets address the signed size field.
class Image {
    std::vector<u8> bytes = std::vector<u8>(page + 32);
    u32 first_sk = nil, last_sk = nil;

public:
    u32 cell(size_t size, const void* data = nullptr) {
        u32 off = bytes.size() - page;
        u32 total = (size + 11) & ~7u;
        bytes.resize(bytes.size() + total);
        u32 allocated = 0u - total;
        std::memcpy(bytes.data() + page + off, &allocated, 4);
        if (data && size) copy(off, 0, data, size);
        return off;
    }
    void copy(u32 off, u32 pos, const void* data, size_t n) {
        std::memcpy(bytes.data() + page + off + 4 + pos, data, n);
    }
    void put(u32 off, u32 pos, u32 value) { copy(off, pos, &value, 4); }
    void word(u32 off, u32 pos, u16 value) { copy(off, pos, &value, 2); }
    bool room(size_t n) const { return bytes.size() + n <= image_limit; }

    u32 security(const std::vector<u8>& sd) {
        u32 sk = cell(20 + sd.size());
        copy(sk, 0, "sk", 2);
        if (first_sk == nil) first_sk = last_sk = sk;
        put(sk, 4, first_sk);
        put(sk, 8, last_sk);
        put(last_sk, 4, sk);
        put(first_sk, 8, sk);
        last_sk = sk;
        put(sk, 12, 1);
        put(sk, 16, sd.size());
        copy(sk, 20, sd.data(), sd.size());
        return sk;
    }

    u32 value(const RegValue& v) {
        u32 vk = cell(20 + v.name.size() * 2);
        copy(vk, 0, "vk", 2);
        word(vk, 2, v.name.size() * 2);
        copy(vk, 20, v.name.data(), v.name.size() * 2);
        put(vk, 12, v.type);
        u32 size = v.data.size();
        put(vk, 4, size);
        if (size <= 4) {
            put(vk, 4, 0x80000000 | size);
            if (size) copy(vk, 8, v.data.data(), size);
        } else if (size <= chunk) {
            put(vk, 8, cell(size, v.data.data()));
        } else {
            u32 count = (size + chunk - 1) / chunk;
            u32 db = cell(8), list = cell(count * 4);
            copy(db, 0, "db", 2);
            word(db, 2, count);
            put(db, 4, list);
            for (u32 i = 0; i < count; ++i)
                put(list, i * 4, cell(std::min(chunk, size - i * chunk), v.data.data() + i * chunk));
            put(vk, 8, db);
        }
        return vk;
    }

    std::vector<u8> finish(u32 root, u64 time) {
        auto header = [&](u32 pos, u32 value) { std::memcpy(bytes.data() + pos, &value, 4); };
        u32 used = bytes.size();
        bytes.resize((used + page - 1) & ~(page - 1));
        if (bytes.size() != used) header(used, bytes.size() - used);
        std::memcpy(bytes.data() + page, "hbin", 4);
        header(page + 8, bytes.size() - page);
        std::memcpy(bytes.data(), "regf", 4);
        header(4, 1);
        header(8, 1);
        std::memcpy(bytes.data() + 12, &time, 8);
        header(20, 1);
        header(24, 5);
        header(32, 1);
        header(36, root);
        header(40, bytes.size() - page);
        header(44, 1);
        u32 checksum = 0;
        for (u32 pos = 0; pos < 508; pos += 4) {
            u32 x;
            std::memcpy(&x, bytes.data() + pos, 4);
            checksum ^= x;
        }
        header(508, std::clamp(checksum, 1u, nil - 1));
        return std::move(bytes);
    }
};

NTSTATUS backup(const std::u16string& path, const std::vector<u8>& image) {
    if (path.empty() || path.find(u'\0') != path.npos) return st::OBJECT_NAME_INVALID;
    // Publish only a complete image. mkostemp uses O_EXCL; RENAME_NOREPLACE
    // keeps a concurrently created destination intact, including symlinks.
    const auto destination = narrow(path);
    auto temporary = destination + ".XXXXXX";
    int fd = ::mkostemp(temporary.data(), O_CLOEXEC);
    if (fd < 0) return st::REGISTRY_IO_FAILED;
    size_t done = 0;
    while (done < image.size()) {
        auto n = ::write(fd, image.data() + done, image.size() - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        done += n;
    }
    bool success = done == image.size() && !::fsync(fd);
    if (::close(fd)) success = false;
    if (success && !::renameat2(AT_FDCWD, temporary.c_str(), AT_FDCWD,
                                destination.c_str(), RENAME_NOREPLACE)) return st::SUCCESS;
    auto status = success && errno == EEXIST ? st::OBJECT_NAME_COLLISION : st::REGISTRY_IO_FAILED;
    ::unlink(temporary.c_str());
    return status;
}
}  // namespace

NTSTATUS HiveIO::save(Tree& tree, u64 id, std::vector<u8>& result) {
    Image img;
    auto emit = [&](auto&& self, u64 key, u32 parent, u32 depth, u32& nk) -> NTSTATUS {
        if (depth > 512) return st::INSUFFICIENT_RESOURCES;
        const Delta* d;
        auto s = tree.node(key, d);
        if (!ok(s)) return s;
        const Tree::Index* idx;
        s = tree.index(key, idx);
        if (!ok(s)) return s;
        const auto& m = idx->meta;
        auto persistent = [&](u64 child) {
            auto it = tree.nodes_.find(child);
            return it == tree.nodes_.end() || (!it->second.transient && !it->second.mounted);
        };
        const auto count = std::count_if(idx->children.begin(), idx->children.end(), persistent);
        if (count > 65535 || d->name.size() > 32767 || d->cls.size() > 32767)
            return st::NOT_SUPPORTED;
        std::vector<u8> sd;
        if (d->security.empty()) {
            s = query_security(d->security, 7, sd);
            if (!ok(s)) return s;
        }
        const auto& security = sd.empty() ? d->security : sd;
        if (!img.room(192 + security.size() + 2 * (d->name.size() + d->cls.size()) +
                      4 * (count + idx->values.size()))) return st::INSUFFICIENT_RESOURCES;
        nk = img.cell(76 + d->name.size() * 2);
        img.copy(nk, 0, "nk", 2);
        img.word(nk, 2, (parent == nil ? 12 : 0) | (d->link ? 16 : 0));
        img.copy(nk, 4, &d->time, 8);
        img.put(nk, 16, parent);
        img.put(nk, 20, count);
        img.put(nk, 32, nil);
        img.put(nk, 36, m.values);
        img.put(nk, 44, img.security(security));
        img.put(nk, 48, d->cls.empty() ? nil : img.cell(d->cls.size() * 2, d->cls.data()));
        img.put(nk, 52, m.max_name_len);
        img.put(nk, 56, m.max_class_len);
        img.put(nk, 60, m.max_value_name_len);
        img.put(nk, 64, m.max_value_data_len);
        img.word(nk, 72, d->name.size() * 2);
        img.word(nk, 74, d->cls.size() * 2);
        img.copy(nk, 76, d->name.data(), d->name.size() * 2);
        u32 values = m.values ? img.cell(m.values * 4) : nil;
        img.put(nk, 40, values);
        for (u32 i = 0; i < m.values; ++i) {
            RegValue v;
            s = tree.enum_value(key, i, v);
            if (!ok(s)) return s;
            if (v.name.size() > 32767 || !img.room(80 + v.name.size() * 2 + v.data.size() +
                                                  16 * (v.data.size() / chunk + 1)))
                return st::INSUFFICIENT_RESOURCES;
            img.put(values, i * 4, img.value(v));
        }
        u32 children = count ? img.cell(4 + count * 4) : nil;
        img.put(nk, 28, children);
        if (count) {
            img.copy(children, 0, "li", 2);
            img.word(children, 2, count);
            u32 i = 0;
            for (auto id : idx->children) {
                if (!persistent(id)) continue;
                u32 child;
                s = self(self, id, nk, depth + 1, child);
                if (!ok(s)) return s;
                img.put(children, 4 + i++ * 4, child);
            }
        }
        return st::SUCCESS;
    };
    const Delta* d;
    auto s = tree.node(id, d);
    if (!ok(s)) return s;
    u32 root;
    s = emit(emit, id, nil, 0, root);
    if (ok(s)) result = img.finish(root, d->time);
    return s;
}

NTSTATUS HiveIO::prepare(Tree& tree, const Request& req, Batch& batch, Reply& reply) {
    batch = {};
    batch.next = tree.next_;
    reply = {};
    if (req.op == Command::SaveHive) {
        RegValue image;
        auto s = save(tree, req.key, image.data);
        if (ok(s)) reply.values.push_back(std::move(image));
        return s;
    }
    const bool load = req.op == Command::LoadHive, unload = req.op == Command::UnloadHive;
    const bool replace = req.op == Command::ReplaceHive;
    if (!load && !unload && !replace && req.op != Command::RestoreHive) return st::INVALID_PARAMETER;
    u64 root = req.key;
    u64 next_session = tree.session_;
    if (load) {
        Request create;
        create.op = Command::Create;
        create.subject = req.subject;
        create.access = req.access;
        create.key = req.key;
        create.name = req.name;
        create.options = kCreateVolatile;
        auto s = tree.prepare(create, batch, reply);
        if (!ok(s)) return s;
        if (!reply.created) return st::OBJECT_NAME_COLLISION;
        root = reply.key.id;
        ++next_session;
        auto& d = batch.changes.at(root);
        const auto& parent = batch.changes.at(d.parent);
        if (parent.transient || parent.mount_root) return st::NOT_SUPPORTED;
        d.mount_root = root;
        d.transient = false;
        d.mounted = true;
    } else {
        if (unload) {
            auto s = tree.resolve(req.key, req.name, kOpenLink, root);
            if (!ok(s)) return s;
        }
        const Delta* d;
        auto s = tree.node(root, d);
        if (!ok(s)) return s;
        if ((unload || replace) && !d->mounted) return st::ACCESS_DENIED;
        // Never replace a native cell or synthetic namespace node in-place.
        if (!tree.nodes_.contains(root) || tree.hive(root) || (root >> 62) == 3) return st::ACCESS_DENIED;
        std::vector<u64> pending{root};
        while (!pending.empty()) {
            u64 id = pending.back();
            pending.pop_back();
            const Delta* old;
            s = tree.node(id, old);
            if (!ok(s)) return s;
            if (id != root && old->mounted) return st::ACCESS_DENIED;
            for (const auto& [name, child] : old->children) if (child) pending.push_back(child);
            auto& removed = batch.changes[id];
            removed.name = old->name;
            removed.parent = old->parent;
            removed.transient = old->transient;
            removed.mount_root = old->mount_root;
            removed.deleted = true;
        }
        if (unload) {
            reply.key.id = root;
            const Delta* parent;
            s = tree.node(d->parent, parent);
            if (!ok(s)) return s;
            auto& updated = batch.changes.emplace(d->parent, *parent).first->second;
            updated.children[tree.fold(d->name)] = 0;
            batch.notify = d->parent;
            batch.mask = 1;
            return st::SUCCESS;
        }
        batch.changes.at(root).deleted = false;
        batch.changes.at(root).mounted = d->mounted;
        batch.notify = root;
        batch.mask = 15;
    }

    if (req.class_name.empty() || req.class_name.find(u'\0') != req.class_name.npos)
        return st::OBJECT_NAME_INVALID;
    HiveView view(tree.names_);
    auto s = view.mount(narrow(req.class_name));
    if (load && req.type == 1 && s == st::OBJECT_NAME_NOT_FOUND) {
        // Serialize the provisional root, including its inherited descriptor,
        // without publishing anything in the live tree. Never truncate a file.
        Tree empty;
        empty.nodes_.emplace(root, batch.changes.at(root));
        std::vector<u8> image;
        s = save(empty, root, image);
        if (!ok(s)) return s;
        s = backup(req.class_name, image);
        if (!ok(s)) return s;
        s = view.mount(narrow(req.class_name));
    }
    if (!ok(s)) return s;
    if (load) batch.source_identity = view.source_identity();
    std::set<u32> visited;
    size_t budget = image_limit;
    auto read = [&](auto&& self, u32 offset, u64 id, u32 depth) -> NTSTATUS {
        if (depth > 512 || !visited.insert(offset).second) return st::REGISTRY_CORRUPT;
        HiveKey key;
        auto status = view.key(offset, key);
        if (!ok(status)) return status;
        auto& dst = batch.changes.at(id);
        if (id != root) {
            if (key.name.empty() || key.name.size() > 255 || key.name.find(u'\\') != key.name.npos ||
                key.name.find(u'\0') != key.name.npos) return st::REGISTRY_CORRUPT;
            dst.name = std::move(key.name);
        }
        dst.cls = std::move(key.class_name);
        dst.time = key.meta.last_write;
        dst.link = key.flags & 16;
        std::span<const u8> sd;
        status = view.security(offset, sd);
        if (!ok(status) && status != st::OBJECT_NAME_NOT_FOUND) return status;
        size_t cost = sizeof(Delta) + sd.size() + (dst.name.size() + dst.cls.size()) * 2;
        if (cost > budget) return st::INSUFFICIENT_RESOURCES;
        budget -= cost;
        if (!sd.empty()) {
            dst.security.assign(sd.begin(), sd.end());
            if (!valid_security(dst.security)) return st::REGISTRY_CORRUPT;
        }
        std::set<std::u16string> names;
        for (u32 i = 0; i < key.meta.values; ++i) {
            HiveValue v;
            status = view.value(offset, i, v);
            if (!ok(status)) return status;
            cost = sizeof(RegValue) + v.name.size() * 2 + v.data.size();
            if (cost > budget) return st::INSUFFICIENT_RESOURCES;
            budget -= cost;
            if (!names.insert(tree.fold(v.name)).second) return st::REGISTRY_CORRUPT;
            auto& out = dst.values.emplace_back();
            out.name = std::move(v.name);
            out.type = v.type;
            if (!v.storage.empty()) out.data = std::move(v.storage);
            else if (!v.data.empty()) out.data.assign(v.data.begin(), v.data.end());
            if (dst.link && out.type == 6 && tree.fold(out.name) == u"SYMBOLICLINKVALUE") {
                if (out.data.size() % 2) return st::REGISTRY_CORRUPT;
                dst.target.resize(out.data.size() / 2);
                if (!out.data.empty()) std::memcpy(dst.target.data(), out.data.data(), out.data.size());
                while (!dst.target.empty() && !dst.target.back()) dst.target.pop_back();
            }
        }
        for (u32 i = 0; i < key.meta.subkeys; ++i) {
            u32 child;
            status = view.child(offset, i, child);
            if (!ok(status)) return status;
            auto& next = (dst.transient || dst.mount_root) ? next_session : batch.next;
            if ((next >> 62) != ((next + 1) >> 62)) return st::INSUFFICIENT_RESOURCES;
            u64 child_id = next++;
            auto& node = batch.changes[child_id];
            node.parent = id;
            node.transient = dst.transient;
            node.mount_root = dst.mount_root;
            status = self(self, child, child_id, depth + 1);
            if (!ok(status)) return status;
            if (!dst.children.emplace(tree.fold(node.name), child_id).second) return st::REGISTRY_CORRUPT;
        }
        return st::SUCCESS;
    };
    s = read(read, view.root(), root, 0);
    if (!ok(s) || !replace) return s;
    if (req.data.size() % 2 || req.data.empty()) return st::INVALID_PARAMETER;
    std::u16string path(req.data.size() / 2, 0);
    std::memcpy(path.data(), req.data.data(), req.data.size());
    std::vector<u8> previous;
    s = save(tree, root, previous);
    return ok(s) ? backup(path, previous) : s;
}

}  // namespace nt::cm
