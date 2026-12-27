#include "tree.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>

using namespace nt;
using namespace nt::cm;

#define CHECK(expr) do { if (!(expr)) { \
    std::fprintf(stderr, "%s:%d: %s failed\n", __FILE__, __LINE__, #expr); \
    std::exit(1); \
} } while (false)

static RegKeyInfo open_key(Tree& tree, u64 parent, NameView path, u32 options = 0) {
    Request req;
    req.key = parent;
    req.name = path;
    req.options = options;
    Reply out;
    CHECK(tree.read(req, out) == st::SUCCESS);
    CHECK(out.key.id && out.key.name_bytes == out.key.name.size() * 2);
    return out.key;
}

static void values(Tree& tree, u64 id, NameView name, NameView expected) {
    Request req;
    req.key = id;
    req.op = Command::QueryValue;
    req.name = name;
    Reply out;
    CHECK(tree.read(req, out) == st::SUCCESS && out.values.size() == 1);
    auto found = out.values.front();
    CHECK(found.type == 1 && found.data.size() == (expected.size() + 1) * 2);
    CHECK(std::memcmp(found.data.data(), expected.data(), expected.size() * 2) == 0);

    req.op = Command::QueryKey;
    CHECK(tree.read(req, out) == st::SUCCESS);
    auto key = out.key;
    req.op = Command::EnumValue;
    u32 max_name = 0, max_data = 0, matches = 0;
    for (; req.index < key.values; ++req.index) {
        CHECK(tree.read(req, out) == st::SUCCESS && out.values.size() == 1);
        const auto& v = out.values.front();
        max_name = std::max<u32>(max_name, v.name.size() * 2);
        max_data = std::max<u32>(max_data, v.data.size());
        if (v.name == found.name) {
            CHECK(v.type == found.type && v.data == found.data);
            ++matches;
        }
    }
    CHECK(matches == 1 && key.max_value_name_len == max_name && key.max_value_data_len == max_data);
    CHECK(tree.read(req, out) == st::NO_MORE_ENTRIES && out.values.empty());
}

int main() {
    const char* root = std::getenv("NTEMU_ROOT");
    Tree tree;
    CHECK(tree.init(root && *root ? root : "rootfs") == st::SUCCESS);
    auto software = open_key(tree, 0, u"\\registry\\machine\\software");
    CHECK(software.hive_root && open_key(tree, software.id, u"").id == software.id);
    auto version = open_key(tree, software.id, u"Microsoft\\Windows NT\\CurrentVersion");
    CHECK(version.path == software.path + u"\\Microsoft\\Windows NT\\CurrentVersion");
    values(tree, version.id, u"systemroot", u"X:\\Windows");

    auto system = open_key(tree, 0, u"\\REGISTRY\\MACHINE\\SYSTEM");
    auto alias = open_key(tree, system.id, u"CurrentControlSet", kOpenLink);
    auto target = open_key(tree, system.id, u"currentcontrolset");
    CHECK(alias.id != target.id && alias.name == u"CurrentControlSet");
    auto page = open_key(tree, system.id, u"CurrentControlSet\\Control\\Nls\\CodePage");
    CHECK(page.id == open_key(tree, target.id, u"Control\\Nls\\CodePage").id);
    values(tree, page.id, u"acp", u"936");

    Request req;
    req.op = Command::QueryMultiple;
    req.key = page.id;
    req.names = {u"oemcp", u"acp", u"OEMCP"};
    Reply out;
    CHECK(tree.read(req, out) == st::SUCCESS && out.values.size() == 3);
    CHECK(out.values[0].name == u"OEMCP" && out.values[1].name == u"ACP");
    CHECK(out.values[0].data == out.values[2].data);
    req.names.push_back(u"__missing_ntemu_value");
    CHECK(tree.read(req, out) == st::OBJECT_NAME_NOT_FOUND && out.values.empty());

    req.key = system.id;
    req.op = Command::QueryKey;
    CHECK(tree.read(req, out) == st::SUCCESS);
    auto meta = out.key;
    req.op = Command::EnumKey;
    u32 aliases = 0, max_name = 0;
    for (; req.index < meta.subkeys; ++req.index) {
        CHECK(tree.read(req, out) == st::SUCCESS);
        CHECK(out.key.path == system.path + u"\\" + out.key.name);
        max_name = std::max(max_name, out.key.name_bytes);
        if (out.key.name == alias.name) {
            CHECK(out.key.id == alias.id);
            ++aliases;
        }
        if (out.key.id == target.id) CHECK(out.key.subkeys > 0);
    }
    CHECK(aliases == 1 && max_name == meta.max_name_len);
    CHECK(tree.read(req, out) == st::NO_MORE_ENTRIES);
}
