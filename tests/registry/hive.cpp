#include "hive_view.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <string>
#include <vector>

namespace {
using namespace nt;
using namespace nt::cm;

#define CHECK(expr) do { if (!(expr)) { \
    std::fprintf(stderr, "%s:%d: %s failed\n", __FILE__, __LINE__, #expr); \
    std::exit(1); \
} } while (false)

void real_key(const Names& names, const std::string& path, std::initializer_list<NameView> parts,
              NameView value_name, NameView expected) {
    HiveView hive(names);
    CHECK(hive.mount(path) == st::SUCCESS);
    u32 current = hive.root();
    HiveKey key;
    for (auto part : parts) {
        u32 next;
        CHECK(hive.find_child(current, part, next) == st::SUCCESS);
        CHECK(hive.key(next, key) == st::SUCCESS);
        CHECK(key.parent == current && names.compare(key.name, part) == 0);
        current = next;
    }
    CHECK(key.meta.last_write != 0);
    std::span<const u8> descriptor;
    CHECK(hive.security(current, descriptor) == st::SUCCESS);
    CHECK(descriptor.size() >= 20 && descriptor.front() == 1);

    HiveValue found;
    CHECK(hive.find_value(current, value_name, found) == st::SUCCESS);
    CHECK(found.type == 1 && names.compare(found.name, value_name) == 0);
    CHECK(found.data.size() == (expected.size() + 1) * sizeof(char16_t));
    CHECK(std::memcmp(found.data.data(), expected.data(), expected.size() * 2) == 0);
    CHECK(found.data.back() == 0 && found.data[found.data.size() - 2] == 0);

    u32 offset;
    for (u32 i = 0; i < key.meta.subkeys; ++i) {
        CHECK(hive.child(current, i, offset) == st::SUCCESS);
        HiveKey child;
        CHECK(hive.key(offset, child) == st::SUCCESS);
        CHECK(child.parent == current && child.name.size() * 2 <= key.meta.max_name_len);
        u32 lookup;
        CHECK(hive.find_child(current, child.name, lookup) == st::SUCCESS && lookup == offset);
    }
    CHECK(hive.child(current, key.meta.subkeys, offset) == st::NO_MORE_ENTRIES);
    HiveValue item;
    unsigned matches = 0;
    for (u32 i = 0; i < key.meta.values; ++i) {
        CHECK(hive.value(current, i, item) == st::SUCCESS);
        CHECK(item.name.size() * 2 <= key.meta.max_value_name_len);
        CHECK(item.data.size() <= key.meta.max_value_data_len);
        if (item.name == found.name) {
            ++matches;
            CHECK(item.type == found.type && item.data.size() == found.data.size());
            CHECK(std::memcmp(item.data.data(), found.data.data(), found.data.size()) == 0);
        }
    }
    CHECK(matches == 1);
    CHECK(hive.value(current, key.meta.values, item) == st::NO_MORE_ENTRIES);
}

// One hbin. Builder positions address payloads; on-disk links address cell headers.
struct Fixture {
    static constexpr u32 base = 4096, bin_size = 32768, chunk = 16344;
    std::vector<u8> bytes = std::vector<u8>(base + bin_size);
    u32 cursor = base + 32;
    u32 root, index, list, segments;

    void put(u32 pos, u32 value, unsigned width = 4) {
        for (unsigned i = 0; i < width; ++i) bytes.at(pos + i) = value >> (8 * i);
    }
    static u32 link(u32 payload) { return payload - base - 4; }
    u32 cell(u32 size, const char* signature = "") {
        u32 start = cursor;
        cursor += (size + 4 + 7) & ~7u;
        CHECK(cursor <= bytes.size());
        put(start, start - cursor);
        std::memcpy(bytes.data() + start + 4, signature, std::strlen(signature));
        return start + 4;
    }
    u32 node(const char* name, u32 parent) {
        u32 length = std::strlen(name);
        u32 p = cell(76 + length, "nk");
        put(p + 2, parent == ~0u ? 0x2c : 0x20, 2);
        put(p + 16, parent);
        for (u32 field : {28, 32, 40, 44, 48}) put(p + field, ~0u);
        put(p + 72, length, 2);
        std::memcpy(bytes.data() + p + 76, name, length);
        return p;
    }
    Fixture() {
        std::memcpy(bytes.data(), "regf", 4);
        put(4, 1);
        put(8, 1);
        put(20, 1);
        put(24, 5);
        put(32, 1);
        put(40, bin_size);
        put(44, 1);
        std::memcpy(bytes.data() + base, "hbin", 4);
        put(base + 8, bin_size);
        root = node("ROOT", ~0u);
        put(36, link(root));
        u32 child = node("Leaf", link(root));
        index = cell(8, "li");
        put(index + 2, 1, 2);
        put(index + 4, link(child));
        put(root + 20, 1);
        put(root + 28, link(index));
        put(root + 52, 8);

        list = cell(8);
        put(root + 36, 2);
        put(root + 40, link(list));
        put(root + 60, 6);
        put(root + 64, chunk + 7);
        u32 empty = cell(20, "vk");
        put(list, link(empty));
        put(empty + 8, ~0u);
        put(empty + 12, 3);
        u32 big = cell(23, "vk");
        put(list + 4, link(big));
        put(big + 2, 3, 2);
        put(big + 4, chunk + 7);
        put(big + 12, 3);
        put(big + 16, 1, 2);
        std::memcpy(bytes.data() + big + 20, "Big", 3);
        u32 db = cell(8, "db");
        put(big + 8, link(db));
        put(db + 2, 2, 2);
        segments = cell(8);
        put(db + 4, link(segments));
        u32 first = cell(chunk), last = cell(7);
        put(segments, link(first));
        put(segments + 4, link(last));
        std::memset(bytes.data() + first, 0x55, chunk);
        std::memcpy(bytes.data() + last, "enddata", 7);
        put(cursor, bytes.size() - cursor);
        u32 checksum = 0;
        for (u32 i = 0; i < 508; ++i) checksum ^= u32(bytes[i]) << (8 * (i % 4));
        put(508, checksum);
    }
    void mount(HiveView& hive) const {
        auto file = std::tmpfile();
        CHECK(file);
        CHECK(std::fwrite(bytes.data(), 1, bytes.size(), file) == bytes.size());
        CHECK(std::fflush(file) == 0);
        CHECK(hive.mount("/proc/self/fd/" + std::to_string(fileno(file))) == st::SUCCESS);
        CHECK(std::fclose(file) == 0);
        CHECK(hive.root() == link(root));
    }
};

void synthetic(const Names& names) {
    Fixture fixture;
    HiveView hive(names);
    fixture.mount(hive);
    u32 root = hive.root(), leaf, offset;
    CHECK(hive.child(root, 0, leaf) == st::SUCCESS);
    CHECK(hive.find_child(root, u"LEAF", offset) == st::SUCCESS && offset == leaf);
    CHECK(hive.find_child(root, u"absent", offset) == st::OBJECT_NAME_NOT_FOUND);
    CHECK(hive.child(leaf, 0, offset) == st::NO_MORE_ENTRIES);
    HiveValue value;
    CHECK(hive.find_value(root, u"big", value) == st::SUCCESS);
    CHECK(value.type == 3 && value.data.size() == Fixture::chunk + 7);
    for (u32 i = 0; i < Fixture::chunk; ++i) CHECK(value.data[i] == 0x55);
    CHECK(std::memcmp(value.data.data() + Fixture::chunk, "enddata", 7) == 0);
    CHECK(hive.find_value(root, u"", value) == st::SUCCESS);
    CHECK(value.name.empty() && value.type == 3 && value.data.empty());
    CHECK(hive.find_value(root, u"absent", value) == st::OBJECT_NAME_NOT_FOUND);
    CHECK(hive.find_value(leaf, u"", value) == st::OBJECT_NAME_NOT_FOUND);
    CHECK(hive.value(leaf, 0, value) == st::NO_MORE_ENTRIES);

    HiveView corrupt(names);
    fixture.put(fixture.index, 0xffff, 2);
    fixture.put(fixture.list, Fixture::bin_size);
    fixture.put(fixture.segments + 4, 0xfffffff8);
    fixture.mount(corrupt);
    CHECK(corrupt.child(root, 0, offset) == st::REGISTRY_CORRUPT);
    CHECK(corrupt.find_child(root, u"Leaf", offset) == st::REGISTRY_CORRUPT);
    CHECK(corrupt.value(root, 0, value) == st::REGISTRY_CORRUPT);
    CHECK(corrupt.value(root, 1, value) == st::REGISTRY_CORRUPT);
}
} // namespace

int main() {
    const char* root = std::getenv("NTEMU_ROOT");
    std::string system32 = std::string(root && *root ? root : "rootfs") + "/Windows/System32/";
    Names names;
    CHECK(names.load(system32 + "l_intl.nls") == st::SUCCESS);
    synthetic(names);
    real_key(names, system32 + "config/SYSTEM", {u"controlset001", u"Control", u"Nls", u"CodePage"},
             u"acp", u"936");
    real_key(names, system32 + "config/SOFTWARE", {u"Microsoft", u"Windows NT", u"CurrentVersion"},
             u"SystemRoot", u"X:\\Windows");
    real_key(names, system32 + "config/DEFAULT", {u"Control Panel", u"International"},
             u"sDecimal", u".");
}
