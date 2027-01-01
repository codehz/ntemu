#include "tree.hpp"

#include <cstdio>
#include <cstdlib>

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
    Reply reply;
    Batch batch;
    auto request = [](Command op, u64 key, NameView name = {}, u32 options = 0) {
        Request req;
        req.op = op;
        req.key = key;
        req.name = name;
        req.options = options;
        return req;
    };
    auto read = [&](Request req) {
        reply = {};
        CHECK(tree.read(req, reply) == st::SUCCESS);
        return reply.key.id;
    };
    auto commit = [&](Request req, u64 notify, u32 mask) {
        CHECK(tree.prepare(req, batch, reply) == st::SUCCESS);
        CHECK(batch.notify == notify && batch.mask == mask);
        tree.apply(batch);
        return reply.key.id;
    };
    {
        auto open = request(Command::Open, 0, u"\\Registry\\Machine");
        open.subject.service_account = 19;
        open.subject.integrity = 0x1000;
        open.subject.restrictions.filtered = true;
        open.subject.restrictions.package.package_sid = {1,8,0,0,0,0,0,15,2,0,0,0,27};
        open.access = 0x20019;
        read(open);
        open.access = 4;
        CHECK(tree.read(open, reply) == st::ACCESS_DENIED);
        open.name = u"\\Registry\\User\\S-1-5-19\\Software";
        open.access = 1;
        CHECK(tree.read(open, reply) == st::ACCESS_DENIED);
    }
    for (u8 rid : {19, 20}) {
        auto open = request(Command::Open, 0, rid == 19 ? u"\\Registry\\User\\S-1-5-19\\Software"
                                                       : u"\\Registry\\User\\S-1-5-20\\Software");
        open.access = 4;
        open.subject.service_account = rid;
        auto root = read(open);
        auto child = request(Command::Create, root, u"Settings");
        child.subject = open.subject;
        commit(child, root, 1);
        open.name += u"\\Settings";
        open.access = 2;
        read(open);
        open.subject.service_account = rid == 19 ? 20 : 19;
        CHECK(tree.read(open, reply) == st::ACCESS_DENIED);
        open.subject.service_account = 0;
        open.subject.system = true;
        read(open);
    }
    const auto software = read(request(Command::Open, 0, u"\\Registry\\Machine\\Software"));
    const auto first = tree.next();
    CHECK(tree.prepare(request(Command::Create, software, u"NtEmuMutation\\Missing"), batch, reply) ==
          st::OBJECT_PATH_NOT_FOUND);
    auto create = request(Command::Create, software, u"NtEmuMutation");
    create.class_name = u"Test";
    CHECK(tree.prepare(create, batch, reply) == st::SUCCESS);
    CHECK(reply.created && reply.key.id == first && reply.key.name == create.name);
    CHECK(batch.next == first + 1 && tree.next() == first);
    CHECK(tree.read(request(Command::Open, software, create.name), reply) == st::OBJECT_NAME_NOT_FOUND);
    CHECK(commit(create, software, 1) == first);
    CHECK(tree.next() == first + 1);
    CHECK(commit(request(Command::Create, software, u"NTEMUMUTATION"), 0, 0) == first);
    CHECK(!reply.created && reply.key.name == create.name);
    read(request(Command::QueryKey, first));
    CHECK(reply.key.class_name == create.class_name && reply.key.last_write != 0);

    auto set = request(Command::SetValue, first, u"Number");
    set.type = 4;
    set.data = {1, 0, 0, 0};
    commit(set, first, 4);
    read(request(Command::QueryKey, first));
    CHECK(reply.key.values == 1 && reply.key.max_value_data_len == 4);
    set.name = u"NUMBER";
    set.data[0] = 2;
    commit(set, first, 4);
    read(request(Command::EnumValue, first));
    CHECK(reply.values.size() == 1 && reply.values[0].data == set.data && reply.values[0].name == u"Number");
    commit(request(Command::DeleteValue, first, u"number"), first, 4);
    read(request(Command::QueryKey, first));
    CHECK(reply.key.values == 0);

    const auto child = commit(request(Command::Create, first, u"Child"), first, 1);
    CHECK(tree.prepare(request(Command::Delete, first), batch, reply) == st::KEY_HAS_CHILDREN);
    commit(request(Command::Rename, first, u"Moved"), software, 1);
    CHECK(read(request(Command::Open, software, u"Moved\\Child")) == child);
    CHECK(tree.read(request(Command::Open, software, create.name), reply) == st::OBJECT_NAME_NOT_FOUND);
    commit(request(Command::Rename, child, u"CHILD"), first, 1);
    CHECK(read(request(Command::EnumKey, first)) == child && reply.key.name == u"CHILD");
    commit(request(Command::Delete, child), first, 1);
    const auto replacement = commit(request(Command::Create, first, u"Child"), first, 1);
    CHECK(replacement != child);
    CHECK(tree.read(request(Command::QueryKey, child), reply) == st::KEY_DELETED);
    CHECK(tree.prepare(request(Command::SetValue, child), batch, reply) == st::KEY_DELETED);

    const auto next = tree.next();
    const auto session = commit(request(Command::Create, first, u"Session", kCreateVolatile), first, 1);
    CHECK(session >> 62 == 2 && batch.next == next);
    CHECK(tree.prepare(request(Command::Create, session, u"Bad"), batch, reply) == st::CHILD_MUST_BE_VOLATILE);
    const auto nested = commit(request(Command::Create, session, u"Good", kCreateVolatile), session, 1);
    CHECK(nested != session && tree.next() == next);
    CHECK(tree.prepare(request(Command::Rename, replacement, u"session"), batch, reply) == st::OBJECT_NAME_COLLISION);

    auto link = request(Command::Create, first, u"Alias", kCreateLink);
    const auto alias = commit(link, first, 1);
    CHECK(alias == next && read(request(Command::Open, first, link.name, kOpenLink)) == alias);
    CHECK(tree.prepare(link, batch, reply) == st::OBJECT_NAME_COLLISION);
    auto target = request(Command::SetValue, alias, u"SymbolicLinkValue");
    target.type = 6;
    NameView path = u"\\Registry\\Machine\\Software\\Moved\\Child";
    auto bytes = reinterpret_cast<const u8*>(path.data());
    target.data.assign(bytes, bytes + path.size() * sizeof(char16_t));
    commit(target, alias, 4);
    CHECK(read(request(Command::Open, first, link.name)) == replacement);
    commit(request(Command::DeleteValue, alias, u"symboliclinkvalue"), alias, 4);
    CHECK(tree.read(request(Command::Open, first, link.name), reply) != st::SUCCESS);
    CHECK(read(request(Command::Open, first, link.name, kOpenLink)) == alias);

    // Shadow an actual SOFTWARE value: the key still has a base hive ID.
    auto version = read(request(Command::Open, software, u"Microsoft\\Windows NT\\CurrentVersion"));
    auto shadow = request(Command::SetValue, version, u"SystemRoot");
    constexpr char16_t guest[] = u"X:\\Windows\\Guest";
    auto data = reinterpret_cast<const u8*>(guest);
    shadow.data.assign(data, data + sizeof(guest));
    for (u32 type : {1u, 2u}) {
        shadow.type = type;
        commit(shadow, version, 4);
        read(request(Command::QueryValue, version, shadow.name));
        CHECK(reply.values.front().type == type && reply.values.front().data == shadow.data);
        read(request(Command::QueryKey, version));
        const auto count = reply.key.values;
        auto enumerate = request(Command::EnumValue, version);
        unsigned matches = 0;
        for (; enumerate.index < count; ++enumerate.index) {
            read(enumerate);
            const auto& v = reply.values.front();
            if (v.name != shadow.name) continue;
            CHECK(v.type == type && v.data == shadow.data);
            ++matches;
        }
        CHECK(matches == 1);
    }
    return 0;
}
