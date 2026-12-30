#include "registry_info.hpp"

#include <bit>
#include <cstdint>
#include <cstring>

namespace nt::cm {
namespace {

static_assert(std::endian::native == std::endian::little && sizeof(char16_t) == 2);
using Bytes = std::vector<u8>;

size_t aligned(size_t offset, size_t alignment) {
    return (offset + alignment - 1) & ~(alignment - 1);
}

void put(Bytes& out, size_t offset, u32 word) {
    std::memcpy(out.data() + offset, &word, sizeof(word));
}

void text(Bytes& out, size_t offset, const std::u16string& s) {
    if (!s.empty()) std::memcpy(out.data() + offset, s.data(), s.size() * 2);
}

void payload(Bytes& out, size_t offset, const Bytes& data) {
    if (!data.empty()) std::memcpy(out.data() + offset, data.data(), data.size());
}

}  // namespace

u32 branding_id(const RegValue& policy) {
    // ProductPolicy v1: the record area excludes the trailing data. Only the
    // records are DWORD-aligned; the value immediately follows the UTF-16 name.
    struct Header { u32 size, records, reserved[2], version; } header;
    struct Entry { u16 size, name_bytes, type, data_bytes; u32 reserved[2]; } entry;
    std::span<const u8> bytes = policy.data;
    if (policy.type != 3 || bytes.size() < sizeof(header)) return 0; // REG_BINARY
    std::memcpy(&header, bytes.data(), sizeof(header));
    if (header.size != bytes.size() || header.version != 1 || header.records > bytes.size() - sizeof(header))
        return 0;
    bytes = bytes.subspan(sizeof(header), header.records);
    while (bytes.size() >= sizeof(entry)) {
        std::memcpy(&entry, bytes.data(), sizeof(entry));
        if (entry.size < sizeof(entry) || entry.size > bytes.size() || (entry.size & 3) ||
            (entry.name_bytes & 1) || sizeof(entry) + entry.name_bytes + entry.data_bytes > entry.size)
            return 0;
        const auto* name = bytes.data() + sizeof(entry);
        if (entry.name_bytes == sizeof(branding_info) - sizeof(char16_t) &&
            !std::memcmp(name, branding_info, entry.name_bytes)) {
            u32 id;
            if (entry.type != 4 || entry.data_bytes != sizeof(id)) return 0; // REG_DWORD
            std::memcpy(&id, name + entry.name_bytes, sizeof(id));
            return id;
        }
        bytes = bytes.subspan(entry.size);
    }
    return 0;
}

NTSTATUS key_info(u32 cls, const RegKeyInfo& key, u32 len, Bytes& out) {
    out.clear();
    const size_t name = key.name.size() * 2;
    const size_t klass = key.class_name.size() * 2;
    const size_t path = key.path.size() * 2;
    const size_t sizes[] = {16 + name, 24 + name + klass, 44 + klass, 4 + path, 40, 12, 4, 4, 4};
    if (cls >= sizeof(sizes) / sizeof(sizes[0])) return st::INVALID_INFO_CLASS;
    if (sizes[cls] > UINT32_MAX || (cls == 4 && name > UINT32_MAX)) return st::INVALID_PARAMETER;
    out.resize(sizes[cls]);  // zero TitleIndex, flags and reserved bytes
    if (cls <= 2 || cls == 4) std::memcpy(out.data(), &key.last_write, 8);
    switch (cls) {
    case 0:  // Basic
        put(out, 12, static_cast<u32>(name));
        text(out, 16, key.name);
        break;
    case 1:  // Node
        put(out, 12, klass ? static_cast<u32>(24 + name) : UINT32_MAX);
        put(out, 16, static_cast<u32>(klass));
        put(out, 20, static_cast<u32>(name));
        text(out, 24, key.name);
        text(out, 24 + name, key.class_name);
        break;
    case 2:  // Full
        put(out, 12, klass ? 44 : UINT32_MAX);
        put(out, 16, static_cast<u32>(klass));
        put(out, 20, key.subkeys);
        put(out, 24, key.max_name_len);
        put(out, 28, key.max_class_len);
        put(out, 32, key.values);
        put(out, 36, key.max_value_name_len);
        put(out, 40, key.max_value_data_len);
        text(out, 44, key.class_name);
        break;
    case 3:  // Name
        put(out, 0, static_cast<u32>(path));
        text(out, 4, key.path);
        break;
    case 4:  // Cached
        put(out, 12, key.subkeys);
        put(out, 16, key.max_name_len);
        put(out, 20, key.values);
        put(out, 24, key.max_value_name_len);
        put(out, 28, key.max_value_data_len);
        put(out, 32, static_cast<u32>(name));
        break;
    case 8:  // Trust
        put(out, 0, 1);
        break;
    }
    if (len >= out.size()) return st::SUCCESS;
    return cls == 3 ? st::BUFFER_OVERFLOW : st::BUFFER_TOO_SMALL;
}

NTSTATUS value_info(u32 cls, const RegValue& value, u32 len, Bytes& out) {
    out.clear();
    if (cls > 4) return st::INVALID_INFO_CLASS;
    const size_t name = value.name.size() * 2;
    const bool full = cls == 1 || cls == 3;
    const size_t header = full ? 20 : cls == 4 ? 8 : 12;
    // Both Full classes align the data to eight bytes on native x64.
    const size_t offset = full ? aligned(header + name, 8) : header;
    const size_t size = cls == 0 ? header + name : offset + value.data.size();
    if (size > UINT32_MAX) return st::INVALID_PARAMETER;
    out.resize(size);
    put(out, cls == 4 ? 0 : 4, value.type);
    if (cls == 0) {
        put(out, 8, static_cast<u32>(name));
        text(out, 12, value.name);
    } else {
        if (full) {
            put(out, 8, static_cast<u32>(offset));
            put(out, 16, static_cast<u32>(name));
            text(out, 20, value.name);
        }
        put(out, full ? 12 : header - 4, static_cast<u32>(value.data.size()));
        payload(out, offset, value.data);
    }
    if (len >= size) return st::SUCCESS;
    return len >= header ? st::BUFFER_OVERFLOW : st::BUFFER_TOO_SMALL;
}

NTSTATUS multiple_info(std::span<const RegValue> values, u32 len,
                       std::vector<MultipleEntry>& entries, Bytes& out) {
    entries.clear();
    out.clear();
    if (values.empty() || values.size() > UINT32_MAX) return st::INVALID_PARAMETER;
    entries.reserve(values.size());
    size_t total = 0;
    for (const auto& value : values) {
        const size_t offset = aligned(total, 4);
        total = offset + value.data.size();
        if (total > UINT32_MAX) {
            entries.clear();
            return st::INVALID_PARAMETER;
        }
        entries.push_back({static_cast<u32>(value.data.size()), static_cast<u32>(offset), value.type});
    }
    out.resize(total);
    for (size_t i = 0; i < values.size(); ++i) payload(out, entries[i].data_off, values[i].data);
    return len < total ? st::BUFFER_OVERFLOW : st::SUCCESS;
}

}  // namespace nt::cm
