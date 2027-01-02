#include "tree.hpp"
#include "key_security.hpp"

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

static u64 open_view(Tree& tree, u64 parent, NameView path, u32 access, NTSTATUS expected = st::SUCCESS) {
    Request req;
    req.key = parent;
    req.name = path;
    req.access = access;
    Reply out;
    CHECK(tree.read(req, out) == expected);
    return out.key.id;
}

int main() {
    const char* root = std::getenv("NTEMU_ROOT");
    Tree tree;
    CHECK(tree.init(root && *root ? root : "rootfs") == st::SUCCESS);
    auto software = open_key(tree, 0, u"\\registry\\machine\\software");
    CHECK(software.hive_root && open_key(tree, software.id, u"").id == software.id);
    auto version = open_key(tree, software.id, u"Microsoft\\Windows NT\\CurrentVersion");
    CHECK(version.path == software.path + u"\\Microsoft\\Windows NT\\CurrentVersion");
    values(tree, version.id, u"systemroot", u"C:\\Windows");
    auto thumbnails = open_key(tree, software.id,
        u"Classes\\CLSID\\{50EF4544-AC9F-4A8E-B21B-8A26180DB13F}\\InprocServer32");
    values(tree, thumbnails.id, u"", u"C:\\Windows\\System32\\thumbcache.dll");

    auto system = open_key(tree, 0, u"\\REGISTRY\\MACHINE\\SYSTEM");
    auto alias = open_key(tree, system.id, u"CurrentControlSet", kOpenLink);
    auto target = open_key(tree, system.id, u"currentcontrolset");
    CHECK(alias.id != target.id && alias.name == u"CurrentControlSet");
    auto page = open_key(tree, system.id, u"CurrentControlSet\\Control\\Nls\\CodePage");
    CHECK(page.id == open_key(tree, target.id, u"Control\\Nls\\CodePage").id);
    values(tree, page.id, u"acp", u"936");

    Request req;
    auto redirected32 = open_view(tree, 0, u"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion", 0x200);
    auto redirected64 = open_view(tree, 0, u"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion", 0x100);
    CHECK(redirected32 != redirected64);
    CHECK(open_view(tree, 0, u"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion", 0x300,
                    st::INVALID_PARAMETER) == 0);
    auto software32 = open_view(tree, 0, u"\\Registry\\Machine\\Software", 0x200);
    auto relative32 = open_view(tree, software32, u"Microsoft\\Windows NT\\CurrentVersion", 0x200);
    CHECK(relative32 == redirected32);
    auto shared = open_view(tree, 0, u"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Fonts", 0x200);
    auto shared64 = open_view(tree, 0, u"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Fonts", 0x100);
    CHECK(shared == shared64);
    CHECK(open_view(tree, redirected32, u"Fonts", 0x200) == shared64);
    CHECK(open_view(tree, software32, u"Microsoft\\Windows NT\\CurrentVersion", 0x100) == version.id);
    CHECK(open_view(tree, software.id, u"Wow6432Node", 0x100) == software32);
    CHECK(open_view(tree, software.id, u"Wow6432Node", 0x200) == software32);
    const auto classes = open_view(tree, software32, u"Classes", 0x200);
    CHECK(classes == open_key(tree, software.id, u"Classes").id);
    CHECK(open_view(tree, classes, u"CLSID", 0x200) == open_key(tree, classes, u"Wow6432Node\\CLSID").id);
    CHECK(open_view(tree, classes, u"CLSID", 0x100) != open_view(tree, classes, u"CLSID", 0x200));
    // Before logon the only interactive names are those mounted by clients.
    CHECK(open_key(tree, 0, u"\\Registry\\User\\S-1-5-18").id == open_key(tree, 0, u"\\Registry\\User\\.DEFAULT").id);
    open_view(tree, 0, u"\\Registry\\User\\S-1-5-18_Classes", 0, st::OBJECT_NAME_NOT_FOUND);
    const auto user = std::u16string(u"\\Registry\\User\\") + sid_text(profile_sid()) + u"_Classes";
    Request relative;
    relative.name = user + u"\\Interface\\Example";
    relative.access = 0x200;
    CHECK(tree.view_path(relative).name == user + u"\\Wow6432Node\\Interface\\Example");
    relative.name = user + u"\\InterfaceExtra";
    CHECK(tree.view_path(relative).name == relative.name);
    auto registry = open_key(tree, 0, u"\\Registry");
    CHECK(open_key(tree, registry.id, u"Machine\\Software").id == software.id);
    open_view(tree, 0, u"Machine\\Software", 0, st::OBJECT_PATH_SYNTAX_BAD);
    open_view(tree, 0, u"\\Machine\\Software", 0, st::OBJECT_PATH_NOT_FOUND);
    open_view(tree, registry.id, u"\\Registry", 0, st::OBJECT_PATH_SYNTAX_BAD);
    CHECK(open_view(tree, registry.id, u"Machine\\\\Software", 0) == software.id);
    CHECK(open_view(tree, 0, u"\\Registry\\Machine\\\\\\Software", 0x200) == software32);
    open_view(tree, 0, u"\\\\Registry\\Machine", 0, st::OBJECT_NAME_INVALID);
    CHECK(open_view(tree, 0, u"\\Registry\\Machine\\Software\\Missing\\Child", 0x200,
                    st::OBJECT_PATH_NOT_FOUND) == 0);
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
