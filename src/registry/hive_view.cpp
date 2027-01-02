#include "hive_view.hpp"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace nt::cm {
namespace {
using Bytes = std::span<const u8>;
constexpr NTSTATUS corrupt = st::REGISTRY_CORRUPT;
constexpr size_t page = 4096;
constexpr u32 chunk = 16344;

// Payload-relative offsets. Check the fixed prefix before reading any fields.
namespace node {
constexpr size_t flags = 2, time = 4, parent = 0x10, children = 0x14, index = 0x1c,
                 values = 0x24, list = 0x28, security = 0x2c, klass = 0x30,
                 max_name = 0x34, max_class = 0x38, max_value = 0x3c, max_data = 0x40,
                 name_size = 0x48, class_size = 0x4a, name = 0x4c;
}
namespace val {
constexpr size_t name_size = 2, size = 4, data = 8, type = 12, flags = 16, name = 20;
}

template<class T = u32>
T field(Bytes bytes, size_t pos) {
    T result;
    std::memcpy(&result, bytes.data() + pos, sizeof result);
    return result;
}

bool tag(Bytes bytes, const char (&sig)[3]) {
    return bytes.size() >= 2 && std::memcmp(bytes.data(), sig, 2) == 0;
}

struct Text {
    Bytes bytes;
    bool narrow;

    size_t size() const { return narrow ? bytes.size() : bytes.size() / 2; }
    char16_t at(size_t i) const { return narrow ? bytes[i] : field<u16>(bytes, i * 2); }
    std::u16string decode() const {
        if (narrow) return {bytes.begin(), bytes.end()};
        std::u16string result(size(), 0);
        if (!bytes.empty()) std::memcpy(result.data(), bytes.data(), bytes.size());
        return result;
    }
    int compare(const Names& names, NameView query) const {
        for (size_t i = 0; i < std::min(size(), query.size()); ++i) {
            int diff = names.upper(at(i)) - names.upper(query[i]);
            if (diff) return diff;
        }
        return (size() > query.size()) - (size() < query.size());
    }
};

bool valid_name(Bytes b, size_t start, u16 len, bool narrow) {
    return len <= b.size() - start && (narrow || !(len & 1));
}

Text key_name(Bytes b) {
    return {b.subspan(node::name, field<u16>(b, node::name_size)), (b[node::flags] & 0x20) != 0};
}

struct Index {
    Bytes bytes;
    u32 count{}, stride{};

    bool load(Bytes b, bool allow_root) {
        if (b.size() < 4) return false;
        if (tag(b, "lf") || tag(b, "lh")) stride = 8;
        else if (tag(b, "li") || (allow_root && tag(b, "ri"))) stride = 4;
        else return false;
        bytes = b.subspan(4);
        count = field<u16>(b, 2);
        return count && count <= bytes.size() / stride;
    }
    u32 entry(u32 i) const { return field(bytes, i * stride); }
};
}  // namespace

HiveView::~HiveView() {
    if (!file_.empty()) munmap(const_cast<u8*>(file_.data()), file_.size());
}

NTSTATUS HiveView::mount(const std::string& path) {
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT || errno == ENOTDIR) return st::OBJECT_NAME_NOT_FOUND;
        return errno == EACCES ? st::ACCESS_DENIED : st::UNSUCCESSFUL;
    }
    struct stat info{};
    if (fstat(fd, &info) < 0) {
        close(fd);
        return st::UNSUCCESSFUL;
    }
    if (!S_ISREG(info.st_mode) || info.st_size < static_cast<off_t>(page)) {
        close(fd);
        return corrupt;
    }
    size_t size = info.st_size;
    void* addr = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
    int error = errno;
    close(fd);
    if (addr == MAP_FAILED) return error == ENOMEM ? st::NO_MEMORY : st::UNSUCCESSFUL;

    HiveView next(names_);
    Bytes b(static_cast<const u8*>(addr), size);
    next.file_ = b;
    if (std::memcmp(addr, "regf", 4) || field(b, 0x14) != 1 || field(b, 0x18) < 3) return corrupt;
    u32 length = field(b, 0x28);
    if (length > size - page || length % page) return corrupt;
    // Only visit bin headers. Validate allocated cells within their own bin on demand.
    for (u32 pos = 0; pos < length;) {
        Bytes bin = b.subspan(page + pos);
        u32 n = field(bin, 8);
        if (std::memcmp(bin.data(), "hbin", 4) || field(bin, 4) != pos ||
            !n || n % page || n > length - pos) return corrupt;
        pos += n;
        next.bin_ends_.push_back(pos);
    }
    next.root_ = field(b, 0x24);
    if (next.nk(next.root_).empty()) return corrupt;
    std::swap(file_, next.file_);
    std::swap(root_, next.root_);
    bin_ends_.swap(next.bin_ends_);
    // Bind the overlay to the file actually mapped, not a mount name or a
    // path that can be reused for a different profile.
    source_identity_ = std::to_string(info.st_dev) + "-" + std::to_string(info.st_ino) + "-" +
                       std::to_string(info.st_size) + "-" + std::to_string(info.st_mtim.tv_sec) +
                       "-" + std::to_string(info.st_mtim.tv_nsec);
    return st::SUCCESS;
}

HiveView::Bytes HiveView::cell(u32 offset) const {
    auto end = std::upper_bound(bin_ends_.begin(), bin_ends_.end(), offset);
    if (end == bin_ends_.end() || offset % 8) return {};
    u32 start = end == bin_ends_.begin() ? 0 : end[-1];
    if (offset - start < 32) return {};
    Bytes b = file_.subspan(page + offset, *end - offset);
    u32 raw = field(b, 0);
    u32 total = 0u - raw;
    if (!(raw & 0x80000000u) || total % 8 || total > b.size()) return {};
    return b.subspan(4, total - 4);
}

HiveView::Bytes HiveView::nk(u32 offset) const {
    Bytes b = cell(offset);
    if (b.size() < node::name || !tag(b, "nk") ||
        !valid_name(b, node::name, field<u16>(b, node::name_size), b[node::flags] & 0x20)) return {};
    return b;
}

NTSTATUS HiveView::key(u32 offset, HiveKey& out) const {
    Bytes b = nk(offset);
    if (b.empty()) return corrupt;
    u16 len = field<u16>(b, node::class_size);
    Bytes klass = len ? cell(field(b, node::klass)) : Bytes{};
    if ((len & 1) || len > klass.size()) return corrupt;
    out.name = key_name(b).decode();
    out.class_name = Text{klass.first(len), false}.decode();
    out.flags = field<u16>(b, node::flags);
    out.parent = field(b, node::parent);
    out.meta.last_write = field<u64>(b, node::time);
    out.meta.subkeys = field(b, node::children);
    out.meta.values = field(b, node::values);
    // Modern hives pack virtualization flags into the upper half of MaxNameLen.
    out.meta.max_name_len = field<u16>(b, node::max_name);
    out.meta.max_class_len = field(b, node::max_class);
    out.meta.max_value_name_len = field(b, node::max_value);
    out.meta.max_value_data_len = field(b, node::max_data);
    return st::SUCCESS;
}

NTSTATUS HiveView::security(u32 key, Bytes& out) const {
    Bytes b = nk(key);
    if (b.empty()) return corrupt;
    u32 offset = field(b, node::security);
    if (offset == 0xffffffffu) return st::OBJECT_NAME_NOT_FOUND;
    Bytes sk = cell(offset);
    if (sk.size() < 20 || !tag(sk, "sk")) return corrupt;
    u32 len = field(sk, 16);
    if (len > sk.size() - 20) return corrupt;
    out = sk.subspan(20, len);
    return st::SUCCESS;
}

NTSTATUS HiveView::child(u32 parent, u32 index, u32& offset) const {
    return select_child(parent, index, nullptr, offset);
}

NTSTATUS HiveView::find_child(u32 parent, NameView name, u32& offset) const {
    return select_child(parent, 0, &name, offset);
}

NTSTATUS HiveView::select_child(u32 parent, u32 index, const NameView* name, u32& offset) const {
    Bytes b = nk(parent);
    if (b.empty()) return corrupt;
    u32 total = field(b, node::children);
    if (index >= total) return name ? st::OBJECT_NAME_NOT_FOUND : st::NO_MORE_ENTRIES;
    Bytes list = cell(field(b, node::index));
    Index leaf;
    if (!leaf.load(list, true)) return corrupt;
    if (tag(list, "ri")) {
        Index root = leaf;
        if (root.count > total) return corrupt;
        if (name) {
            // Each leaf covers a sorted range; locate the first upper bound >= name.
            u32 lo = 0, hi = root.count;
            while (lo < hi) {
                u32 mid = (lo + hi) / 2;
                if (!leaf.load(cell(root.entry(mid)), false) || leaf.count > total) return corrupt;
                Bytes last = nk(leaf.entry(leaf.count - 1));
                if (last.empty()) return corrupt;
                if (key_name(last).compare(names_, *name) < 0) lo = mid + 1;
                else hi = mid;
            }
            if (lo == root.count) return st::OBJECT_NAME_NOT_FOUND;
            if (!leaf.load(cell(root.entry(lo)), false)) return corrupt;
        } else {
            for (u32 i = 0; i < root.count; ++i) {
                if (!leaf.load(cell(root.entry(i)), false) || leaf.count > total) return corrupt;
                if (index < leaf.count) break;
                index -= leaf.count;
                total -= leaf.count;
                if (i + 1 == root.count) return corrupt;
            }
        }
    } else if (leaf.count != total) return corrupt;

    if (!name) {
        u32 result = leaf.entry(index);
        if (nk(result).empty()) return corrupt;
        offset = result;
        return st::SUCCESS;
    }
    u32 lo = 0, hi = leaf.count;
    while (lo < hi) {
        u32 mid = (lo + hi) / 2;
        u32 result = leaf.entry(mid);
        Bytes candidate = nk(result);
        if (candidate.empty()) return corrupt;
        int diff = key_name(candidate).compare(names_, *name);
        if (!diff) {
            offset = result;
            return st::SUCCESS;
        }
        if (diff < 0) lo = mid + 1;
        else hi = mid;
    }
    return st::OBJECT_NAME_NOT_FOUND;
}

NTSTATUS HiveView::value(u32 key, u32 index, HiveValue& out) const {
    return select_value(key, index, nullptr, out);
}

NTSTATUS HiveView::find_value(u32 key, NameView name, HiveValue& out) const {
    return select_value(key, 0, &name, out);
}

NTSTATUS HiveView::select_value(u32 key, u32 index, const NameView* name, HiveValue& out) const {
    Bytes b = nk(key);
    if (b.empty()) return corrupt;
    u32 count = field(b, node::values);
    if (index >= count) return name ? st::OBJECT_NAME_NOT_FOUND : st::NO_MORE_ENTRIES;
    Bytes list = cell(field(b, node::list));
    if (count > list.size() / 4) return corrupt;
    // Value lists are unsorted. Read only VK headers and names until a match.
    for (; index < count; ++index) {
        Bytes vk = cell(field(list, index * 4));
        if (vk.size() < val::name || !tag(vk, "vk")) return corrupt;
        u16 len = field<u16>(vk, val::name_size);
        bool narrow = vk[val::flags] & 1;
        if (!valid_name(vk, val::name, len, narrow)) return corrupt;
        Text text{vk.subspan(val::name, len), narrow};
        if (name && (name->size() != text.size() || text.compare(names_, *name))) continue;
        HiveValue result;
        NTSTATUS status = payload(vk, result);
        if (!ok(status)) return status;
        result.name = text.decode();
        result.type = field(vk, val::type);
        out = std::move(result);
        return st::SUCCESS;
    }
    return st::OBJECT_NAME_NOT_FOUND;
}

NTSTATUS HiveView::payload(Bytes vk, HiveValue& out) const {
    u32 size = field(vk, val::size);
    if (size & 0x80000000u) {
        size &= 0x7fffffffu;
        if (size > 4) return corrupt;
        out.data = vk.subspan(val::data, size);
        return st::SUCCESS;
    }
    if (!size) return st::SUCCESS;
    Bytes data = cell(field(vk, val::data));
    if (size <= chunk || field(file_, 0x18) < 5) {
        if (size > data.size()) return corrupt;
        out.data = data.first(size);
        return st::SUCCESS;
    }
    if (data.size() < 8 || !tag(data, "db") || size > file_.size()) return corrupt;
    u32 count = field<u16>(data, 2);
    if (count != (size + chunk - 1) / chunk) return corrupt;
    Bytes list = cell(field(data, 4));
    if (count > list.size() / 4) return corrupt;
    out.storage.reserve(size);
    for (u32 i = 0; i < count; ++i) {
        Bytes part = cell(field(list, i * 4));
        u32 take = std::min(size, chunk);
        if (take > part.size()) return corrupt;
        out.storage.insert(out.storage.end(), part.begin(), part.begin() + take);
        size -= take;
    }
    out.data = out.storage;
    return st::SUCCESS;
}

}  // namespace nt::cm
