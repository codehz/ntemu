#include "cm_manager.hpp"
#include "overlay_codec.hpp"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <csignal>
#include <sys/resource.h>

namespace fs = std::filesystem;
using namespace nt;
using namespace nt::cm;

#define CHECK(expr) do { if (!(expr)) { \
    std::fprintf(stderr, "%s:%d: %s failed\n", __FILE__, __LINE__, #expr); \
    std::abort(); \
} } while (false)

static Reply run(Manager& manager, Command op, u64 key, NameView name = {}, u32 options = 0,
                 NTSTATUS expected = st::SUCCESS) {
    Request req;
    req.op = op;
    req.key = key;
    req.name = name;
    req.options = options;
    Reply out;
    CHECK(manager.execute(req, out) == expected);
    return out;
}

static void legacy_overlay() {
    // A v1 delta has children immediately after the link target.
    const u8 record[] = {
        1,0,0,0, 1,0,0,0,0,0,0,64,
        7,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,
        0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
        1,0,0,0,0,0,0,0, 1,0,0,0,0,0,0,0, 'X',0, 8,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    };
    Batch b;
    CHECK(ok(decode_overlay(record, b)));
    CHECK(b.changes.at(7).security.empty() && b.changes.at(7).children.at(u"X") == 8);
    auto current = encode_overlay(b.changes, b.next);
    CHECK(ok(decode_overlay(current, b)) && b.changes.at(7).children.at(u"X") == 8);
    current[0] = 3;
    CHECK(decode_overlay(current, b) == st::REGISTRY_CORRUPT);
    CHECK(decode_overlay(std::span(record).first(sizeof(record) - 1), b) == st::REGISTRY_CORRUPT);
}

static void dynamic_hive(const fs::path& base, const fs::path& dir) {
    const auto file = dir / "profile.dat";
    const auto storage = dir / "state";
    Request load;
    load.op = Command::LoadHive;
    load.name = u"\\Registry\\User\\FirstMount";
    load.class_name = file.u16string();
    load.type = 1;
    load.options = 0x800;
    load.access = 1;
    Reply out;
    Request value;
    value.op = Command::SetValue;
    value.type = 3;
    value.name = u"payload";
    value.data.resize(256 * 1024, 42);
    auto contents = [&] {
        std::ifstream in(file, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(in), {});
    };
    std::string original;
    {
        Manager manager;
        CHECK(ok(manager.init(base, storage)));
        CHECK(ok(manager.execute(load, out)) && out.granted == 1 && out.key.name == u"FirstMount");
        auto root = out.key.id;
        original = contents();
        CHECK(original.starts_with("regf"));
        load.type = 0;
        auto other = load;
        other.name = u"\\Registry\\User\\OtherMount";
        CHECK(manager.execute(other, out) == st::SHARING_VIOLATION);
        auto temporary = run(manager, Command::Create, root, u"temporary", kCreateVolatile).key.id;
        run(manager, Command::Create, temporary, u"child", 0, st::CHILD_MUST_BE_VOLATILE);
        value.key = run(manager, Command::Create, root, u"child").key.id;
        for (u8 i = 0; i < 19; ++i) {
            value.data.front() = i;
            CHECK(ok(manager.execute(value, out)));
        }
        run(manager, Command::Rename, value.key, u"saved");
        run(manager, Command::UnloadHive, 0, load.name);
        run(manager, Command::QueryKey, root, {}, 0, st::KEY_DELETED);
        CHECK(ok(manager.execute(other, out)) && out.key.name == u"OtherMount" && out.key.id != root);
        root = out.key.id;
        run(manager, Command::Open, root, u"temporary", 0, st::OBJECT_NAME_NOT_FOUND);
        auto id = run(manager, Command::Open, root, u"saved").key.id;
        CHECK(run(manager, Command::QueryValue, id, value.name).values.at(0).data == value.data);
        run(manager, Command::Create, root, u"cold");
        run(manager, Command::Flush, root);
    }
    {
        Manager manager;
        CHECK(ok(manager.init(base, storage)));
        run(manager, Command::Open, 0, load.name, 0, st::OBJECT_NAME_NOT_FOUND);
        CHECK(ok(manager.execute(load, out)));
        auto root = out.key.id;
        run(manager, Command::Open, root, u"cold");
        run(manager, Command::Open, root, u"temporary", 0, st::OBJECT_NAME_NOT_FOUND);
        auto id = run(manager, Command::Open, root, u"saved").key.id;
        CHECK(run(manager, Command::QueryValue, id, value.name).values.at(0).data == value.data);
        // Force append failure without modifying the source or relying on permissions.
        struct rlimit limit{};
        CHECK(!getrlimit(RLIMIT_FSIZE, &limit));
        auto blocked = limit;
        blocked.rlim_cur = 0;
        auto previous = std::signal(SIGXFSZ, SIG_IGN);
        CHECK(!setrlimit(RLIMIT_FSIZE, &blocked));
        run(manager, Command::Delete, id, {}, 0, st::REGISTRY_IO_FAILED);
        CHECK(!setrlimit(RLIMIT_FSIZE, &limit));
        std::signal(SIGXFSZ, previous);
        run(manager, Command::UnloadHive, 0, load.name, 0, st::REGISTRY_IO_FAILED);
        CHECK(run(manager, Command::Open, root, u"saved").key.id == id);
    }
    CHECK(contents() == original);
}

int main() {
    legacy_overlay();
    const char* source = std::getenv("NTEMU_ROOT");
    auto base = fs::absolute(source && *source ? source : "rootfs");
    char path[] = "/tmp/ntemu-manager-XXXXXX";
    CHECK(mkdtemp(path));
    dynamic_hive(base, path);

    constexpr auto software = u"\\Registry\\Machine\\Software";
    constexpr auto active = u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName";
    u64 durable;
    Request hostname;
    hostname.op = Command::SetValue;
    hostname.name = u"ComputerName";
    hostname.type = 1;
    hostname.data = {'P', 0, 'C', 0, 0, 0};
    Request payload;
    payload.op = Command::SetValue;
    payload.name = u"Blob";
    payload.type = 3;
    payload.data.resize(256 * 1024, 0x55);
    {
        Manager manager;
        CHECK(manager.init(base, path) == st::SUCCESS);
        Reply out;
        hostname.key = run(manager, Command::Open, 0, active).key.id;
        CHECK(manager.execute(hostname, out) == st::SUCCESS);
        auto parent = run(manager, Command::Open, 0, software).key.id;
        // Two private creates can allocate the same ID. A stale commit must
        // neither overwrite the winner nor alias its key through a stale view.
        auto first = run(manager, Command::Begin, 0).object;
        auto second = run(manager, Command::Begin, 0).object;
        Request tx;
        tx.op = Command::Create;
        tx.transaction = first;
        tx.key = parent;
        tx.name = u"Winner";
        CHECK(manager.execute(tx, out) == st::SUCCESS && out.created);
        tx.transaction = second;
        tx.name = u"Loser";
        CHECK(manager.execute(tx, out) == st::SUCCESS && out.created);
        tx = {};
        tx.transaction = first;
        tx.op = Command::Commit;
        CHECK(manager.execute(tx, out) == st::SUCCESS);
        CHECK(manager.execute(tx, out) == st::TRANSACTION_NOT_ACTIVE);
        tx.transaction = second;
        CHECK(manager.execute(tx, out) == st::TRANSACTIONAL_CONFLICT);
        tx.op = Command::Rollback;
        CHECK(manager.execute(tx, out) == st::SUCCESS);
        run(manager, Command::Open, parent, u"Loser", 0, st::OBJECT_NAME_NOT_FOUND);
        auto created = run(manager, Command::Create, parent, u"NtemuPersistenceTest");
        CHECK(created.created);
        durable = created.key.id;
        auto temp = run(manager, Command::Create, durable, u"Temporary", kCreateVolatile);
        CHECK(temp.created);
        payload.key = durable;
        // Force compaction while a volatile child is present, then append more changes.
        for (u8 i = 0; i < 19; ++i) {
            payload.data.front() = i;
            CHECK(manager.execute(payload, out) == st::SUCCESS);
        }
        auto renamed = run(manager, Command::Rename, durable, u"NtemuRenamedTest");
        CHECK(renamed.key.id == durable && renamed.key.name == u"NtemuRenamedTest");
        CHECK(renamed.key.values == 1 && renamed.key.subkeys == 1);
        run(manager, Command::Flush, durable);
    }
    {
        Manager manager;
        CHECK(manager.init(base, path) == st::SUCCESS);
        auto parent = run(manager, Command::Open, 0, software).key.id;
        run(manager, Command::Open, parent, u"Winner");
        run(manager, Command::Open, parent, u"Loser", 0, st::OBJECT_NAME_NOT_FOUND);
        run(manager, Command::Open, parent, u"NtemuPersistenceTest", 0, st::OBJECT_NAME_NOT_FOUND);
        auto reopened = run(manager, Command::Create, parent, u"ntemurenamedtest");
        CHECK(!reopened.created && reopened.key.id == durable && !reopened.key.subkeys);
        run(manager, Command::Open, durable, u"Temporary", 0, st::OBJECT_NAME_NOT_FOUND);
        auto blob = run(manager, Command::QueryValue, durable, u"blob");
        CHECK(blob.values.size() == 1 && blob.values.front().data == payload.data);
        auto host = run(manager, Command::QueryValue, hostname.key, hostname.name);
        CHECK(host.values.size() == 1 && host.values.front().data == hostname.data);
        run(manager, Command::Delete, durable);
    }
    {
        Manager manager;
        CHECK(manager.init(base, path) == st::SUCCESS);
        auto parent = run(manager, Command::Open, 0, software).key.id;
        run(manager, Command::Open, parent, u"NtemuRenamedTest", 0, st::OBJECT_NAME_NOT_FOUND);
        auto replacement = run(manager, Command::Create, parent, u"NtemuRenamedTest");
        CHECK(replacement.created && replacement.key.id != durable && !replacement.key.values);
    }
    fs::remove_all(path);
}
