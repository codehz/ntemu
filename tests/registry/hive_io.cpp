#include "hive_io.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

using namespace nt;
using namespace nt::cm;

#define CHECK(expr) do { if (!(expr)) { \
    std::fprintf(stderr, "%s:%d: %s failed\n", __FILE__, __LINE__, #expr); \
    std::exit(1); \
} } while (false)

int main() {
    Tree tree;
    const char* root = std::getenv("NTEMU_ROOT");
    CHECK(tree.init(root ? root : "rootfs") == st::SUCCESS);
    char tmp[] = "/tmp/ntemu-hive-XXXXXX";
    CHECK(::mkdtemp(tmp));
    const std::string source = std::string(tmp) + "/source";
    const std::string backup = std::string(tmp) + "/backup";
    auto write_new = [](const std::string& path, const std::vector<u8>& data) {
        int fd = ::open(path.c_str(), O_CREAT | O_EXCL | O_WRONLY, 0600);
        CHECK(fd >= 0);
        CHECK(::write(fd, data.data(), data.size()) == static_cast<ssize_t>(data.size()));
        CHECK(!::close(fd));
    };
    auto mutate = [&](Command op, u64 key, NameView name, const std::vector<u8>& data = {}) {
        Request req;
        req.op = op;
        req.key = key;
        req.name = name;
        req.class_name = u"TestClass";
        req.data = data;
        req.type = 3;
        Batch batch;
        Reply out;
        CHECK(tree.prepare(req, batch, out) == st::SUCCESS);
        tree.apply(batch);
        return out.key.id;
    };
    auto hive = [&](const Request& req, NTSTATUS expected = st::SUCCESS) {
        Batch batch;
        Reply out;
        CHECK(HiveIO::prepare(tree, req, batch, out) == expected);
        if (expected == st::SUCCESS && req.op != Command::SaveHive) tree.apply(batch);
        return out;
    };
    auto read = [&](Command op, u64 key, NameView name, NTSTATUS expected = st::SUCCESS) {
        Request req;
        req.op = op;
        req.key = key;
        req.name = name;
        Reply out;
        CHECK(tree.read(req, out) == expected);
        return out;
    };

    u64 original = mutate(Command::Create, 0, u"\\Registry\\User\\HiveIO_Source");
    u64 sub = mutate(Command::Create, original, u"Child\u03a9");
    std::vector<u8> big(40000);
    for (size_t i = 0; i < big.size(); ++i) big[i] = static_cast<u8>(i * 31);
    const std::vector<u8> small{1, 2, 3};
    mutate(Command::SetValue, sub, u"Data", big);
    mutate(Command::SetValue, original, u"", small);
    mutate(Command::SetValue, original, u"Empty");
    Request save;
    save.op = Command::SaveHive;
    save.key = original;
    auto image = hive(save).values.at(0).data;
    CHECK(image.size() >= 8192 && image.size() % 4096 == 0);
    CHECK(!std::memcmp(image.data(), "regf", 4));
    u32 checksum = 0;
    for (size_t i = 0; i < 512; i += 4) {
        u32 word;
        std::memcpy(&word, image.data() + i, 4);
        checksum ^= word;
    }
    CHECK(!checksum);
    write_new(source, image);
    Request load;
    load.op = Command::LoadHive;
    load.name = u"\\Registry\\User\\HiveIO_Mount";
    load.class_name = widen(source);
    hive(load);
    hive(load, st::OBJECT_NAME_COLLISION);
    u64 mount = read(Command::Open, 0, load.name).key.id;
    CHECK(read(Command::QueryValue, mount, u"").values.at(0).data == small);
    CHECK(read(Command::QueryValue, mount, u"empty").values.at(0).data.empty());
    auto child = read(Command::Open, mount, u"child\u03a9").key;
    CHECK(child.class_name == u"TestClass");
    CHECK(read(Command::QueryValue, child.id, u"DATA").values.at(0).data == big);
    CHECK(mutate(Command::Create, child.id, u"Nested") >> 62 == 2);
    Request remove;
    remove.op = Command::Delete;
    remove.key = mount;
    Batch denied;
    Reply ignored;
    CHECK(tree.prepare(remove, denied, ignored) == st::CANNOT_DELETE);

    mutate(Command::SetValue, mount, u"", big);
    Request restore;
    restore.op = Command::RestoreHive;
    restore.key = mount;
    restore.class_name = load.class_name;
    hive(restore);
    read(Command::QueryKey, child.id, u"", st::KEY_DELETED);
    CHECK(read(Command::QueryValue, mount, u"").values.at(0).data == small);
    mutate(Command::SetValue, mount, u"", big);
    Request replace = restore;
    replace.op = Command::ReplaceHive;
    auto path = widen(backup);
    replace.data.resize(path.size() * 2);
    std::memcpy(replace.data.data(), path.data(), replace.data.size());
    hive(replace);
    CHECK(read(Command::QueryValue, mount, u"").values.at(0).data == small);
    hive(replace, st::OBJECT_NAME_COLLISION);
    restore.class_name = path;
    hive(restore);
    CHECK(read(Command::QueryValue, mount, u"").values.at(0).data == big);
    Request unload;
    unload.op = Command::UnloadHive;
    unload.name = load.name;
    hive(unload);
    read(Command::Open, 0, load.name, st::OBJECT_NAME_NOT_FOUND);
    read(Command::QueryKey, mount, u"", st::KEY_DELETED);
    unload.name = u"\\Registry\\Machine\\SYSTEM";
    hive(unload, st::ACCESS_DENIED);
    hive(load);
    u64 again = read(Command::Open, 0, load.name).key.id;
    CHECK(again != mount);
    CHECK(read(Command::QueryValue, again, u"").values.at(0).data == small);
    CHECK(!::unlink(backup.c_str()));
    CHECK(!::unlink(source.c_str()));
    CHECK(!::rmdir(tmp));
}
