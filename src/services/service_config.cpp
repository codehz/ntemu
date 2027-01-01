#include "service_config.hpp"

#include <cstring>
#include <utility>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "cm_rpc.hpp"
#include "kernel_client.hpp"

namespace nt {
namespace {
constexpr cm::NameView services = u"\\Registry\\Machine\\System\\CurrentControlSet\\Services";
constexpr u32 query_value = 1, enumerate_subkeys = 8;
constexpr u32 missing = 1060, invalid_data = 13, access_denied = 5;
constexpr u32 set_value = 2, create_subkey = 4, delete_key = 0x10000;
constexpr u32 max_keys = 65536;
constexpr size_t max_value_bytes = 65536, max_list_bytes = 32 * 1024 * 1024;

bool valid_name(cm::NameView name) {
    return !name.empty() && name.size() <= 256 && name != u"." && name != u".." &&
           name.find_first_of(u"\\/\0", 0, 3) == cm::NameView::npos;
}

u32 error(NTSTATUS status) {
    switch (status) {
    case st::OBJECT_NAME_NOT_FOUND:
    case st::OBJECT_PATH_NOT_FOUND:
    case st::KEY_DELETED:
    case st::NOT_FOUND: return missing;
    case st::ACCESS_DENIED: return access_denied;
    case st::NO_MEMORY: return 8;
    case st::INVALID_HANDLE: return 6;
    case st::INVALID_PARAMETER: return 87;
    case st::OBJECT_NAME_INVALID: return 123;
    default: return 31;  // ERROR_GEN_FAILURE
    }
}

struct Key {
    u64 object = 0;
    Key() = default;
    Key(const Key&) = delete;
    Key& operator=(const Key&) = delete;
    ~Key() {
        if (object) client().release_object(object);
    }

    u32 open(u64 parent, cm::NameView name, u32 access, std::u16string* canonical = nullptr,
             u64 transaction = 0, bool create = false) {
        cm::Request req;
        req.transaction = transaction;
        if (create) req.op = cm::Command::Create;
        req.key = parent;
        req.name = name;
        req.access = access;
        if (parent) req.options = cm::kOpenLink;
        cm::Reply reply;
        auto s = cm::call(req, reply);
        if (!ok(s)) return error(s);
        object = reply.object;
        if (create && !reply.created) return 1073; // ERROR_SERVICE_EXISTS
        if (canonical) *canonical = std::move(reply.key.name);
        return 0;
    }

    // Absent values leave the caller's defaults intact. Other CM errors are not absence.
    u32 query(cm::NameView name, RegValue& value) const {
        cm::Request req;
        req.op = cm::Command::QueryValue;
        req.key = object;
        req.name = name;
        cm::Reply reply;
        auto s = cm::call(req, reply);
        if (s == st::OBJECT_NAME_NOT_FOUND) return 0;
        if (!ok(s)) return error(s);
        if (reply.values.size() != 1 || reply.values.front().data.size() > max_value_bytes)
            return invalid_data;
        value = std::move(reply.values.front());
        return 0;
    }

    u32 number(cm::NameView name, u32& out) const {
        RegValue value;
        if (auto e = query(name, value)) return e;
        if (value.type == 4 && value.data.size() == sizeof(out))
            std::memcpy(&out, value.data.data(), sizeof(out));
        return 0;
    }

    u32 text(cm::NameView name, std::u16string& out, bool multi = false) const {
        RegValue value;
        if (auto e = query(name, value)) return e;
        if (multi ? value.type != 7 : (value.type != 1 && value.type != 2)) return 0;
        if (value.data.empty() || value.data.size() % sizeof(char16_t)) return 0;
        out.resize(value.data.size() / sizeof(char16_t));
        std::memcpy(out.data(), value.data.data(), value.data.size());
        auto end = multi ? out.find(u"\0\0", 0, 2) : out.find(u'\0');
        if (end != out.npos) out.resize(end);
        if (multi && !out.empty() && out.back() == 0) out.pop_back();
        return 0;
    }
};

// CM propagates the transaction from the root handle to all relative opens.
// Releasing the uncommitted transaction discards partial writes on failure.
struct Mutation {
    Key transaction, root, key;

    u32 begin(cm::NameView name, u32 access, bool create) {
        if (!valid_name(name)) return 123;
        cm::Request req;
        req.op = cm::Command::Begin;
        cm::Reply reply;
        auto status = cm::call(req, reply);
        if (!ok(status)) return error(status);
        transaction.object = reply.object;
        if (auto e = root.open(0, services, create ? create_subkey : 0, nullptr, transaction.object)) return e;
        return key.open(root.object, name, access, nullptr, 0, create);
    }

    u32 commit() const {
        cm::Request req;
        req.op = cm::Command::Commit;
        req.transaction = transaction.object;
        cm::Reply reply;
        auto status = cm::call(req, reply);
        return ok(status) ? 0 : error(status);
    }

    u32 set(cm::NameView name, u32 type, const void* data, size_t size) const {
        cm::Request req;
        req.op = size ? cm::Command::SetValue : cm::Command::DeleteValue;
        req.key = key.object;
        req.name = name;
        req.type = type;
        req.data.resize(size);
        if (size) std::memcpy(req.data.data(), data, size);
        cm::Reply reply;
        auto status = cm::call(req, reply);
        if (!size && status == st::OBJECT_NAME_NOT_FOUND) return 0;
        return ok(status) ? 0 : error(status);
    }

    u32 number(cm::NameView name, u32 value) const {
        return value == ServiceUpdate::unchanged ? 0 : set(name, 4, &value, sizeof(value));
    }

    u32 text(cm::NameView name, const std::u16string& value, u32 type = 1) const {
        return set(name, type, value.c_str(), value.empty() ? 0 : (value.size() + 1) * sizeof(char16_t));
    }
};

u32 delete_tree(const Key& key, unsigned depth) {
    if (depth > 512) return 13;
    cm::Request req;
    req.key = key.object;
    req.op = cm::Command::EnumKey;
    cm::Reply reply;
    for (;;) {
        auto status = cm::call(req, reply);
        if (status == st::NO_MORE_ENTRIES) break;
        if (!ok(status)) return error(status);
        Key child;
        if (auto e = child.open(key.object, reply.key.name, enumerate_subkeys | delete_key)) return e;
        if (auto e = delete_tree(child, depth + 1)) return e;
    }
    req.op = cm::Command::Delete;
    auto status = cm::call(req, reply);
    return ok(status) ? 0 : error(status);
}

u32 load(u64 root, cm::NameView name, ServiceConfig& config, bool summary) {
    Key key;
    if (auto e = key.open(root, name, query_value, &config.name)) return e;
    if (auto e = key.number(u"Type", config.type)) return e;
    // Driver and Win32 base types; user, instance, interactive and package bits are modifiers.
    const u32 base = config.type & 0x3f;
    if (!base || (base & (base - 1)) || (config.type & ~0x3ffu)) return invalid_data;
    if (auto e = key.text(u"DisplayName", config.display)) return e;
    if (config.display.empty()) config.display = config.name;
    if (auto e = key.text(u"Group", config.group)) return e;
    if (summary) return 0;

    if (auto e = key.number(u"Start", config.start)) return e;
    if (auto e = key.number(u"ErrorControl", config.error_control)) return e;
    if (auto e = key.number(u"Tag", config.tag)) return e;
    if (auto e = key.number(u"ServiceSidType", config.sid_type)) return e;
    if (auto e = key.number(u"SvcHostSplitDisable", config.split_disable)) return e;
    if (auto e = key.text(u"ImagePath", config.image)) return e;
    if (auto e = key.text(u"ObjectName", config.account)) return e;
    if (auto e = key.text(u"DependOnService", config.dependencies, true)) return e;
    std::u16string groups;
    if (auto e = key.text(u"DependOnGroup", groups, true)) return e;
    cm::NameView remaining = groups;
    while (!remaining.empty()) {
        auto group = remaining.substr(0, remaining.find(u'\0'));
        if (group.empty()) break;
        if (!config.dependencies.empty()) config.dependencies += u'\0';
        config.dependencies += u'+';
        config.dependencies += group;
        if (group.size() == remaining.size()) break;
        remaining.remove_prefix(group.size() + 1);
    }

    Key parameters;
    auto e = parameters.open(key.object, u"Parameters", query_value);
    if (e && e != missing) return e;
    if (!e) {
        if (auto status = parameters.text(u"ServiceDll", config.dll)) return status;
    }
    if (config.dll.empty()) return key.text(u"ServiceDll", config.dll);
    return 0;
}

// SERVICE_TRIGGER_DATA_TYPE_STRING is stored as binary UTF-16, not REG_SZ.
// Object-qualified interface strings cannot match a nil-object lookup.
bool rpc_uuid(const RegValue& data, RpcTriggers::Uuid& id) {
    char16_t text[37];
    if (data.type != 3 || data.data.size() != sizeof(text)) return false;
    std::memcpy(text, data.data.data(), sizeof(text));
    if (text[36]) return false;
    constexpr u8 order[] = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
    size_t at = 0;
    auto bytes = reinterpret_cast<u8*>(id.data());
    for (u8 index : order) {
        if ((at == 8 || at == 13 || at == 18 || at == 23) && text[at++] != '-') return false;
        u8 value = 0;
        for (int i = 0; i < 2; ++i) {
            auto c = text[at++];
            value <<= 4;
            if (c >= '0' && c <= '9') value |= c - '0';
            else if (c >= 'a' && c <= 'f') value |= c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') value |= c - 'A' + 10;
            else return false;
        }
        bytes[index] = value;
    }
    return true;
}

template<class Visitor>
bool subkeys(u64 root, Visitor visit) {
    cm::Request req;
    req.op = cm::Command::EnumKey;
    req.key = root;
    for (; req.index < max_keys; ++req.index) {
        cm::Reply reply;
        auto s = cm::call(req, reply);
        if (s == st::NO_MORE_ENTRIES) return true;
        if (!ok(s) || !visit(reply.key.name)) return false;
    }
    return false;
}
}  // namespace

void RpcTriggers::clear() {
    if (root_) client().release_object(std::exchange(root_, 0));
    if (watch_ >= 0) ::close(std::exchange(watch_, -1));
    services_.clear();
}

RpcTriggers::~RpcTriggers() { clear(); }

bool RpcTriggers::load() {
    Key root;
    if (root.open(0, services, enumerate_subkeys | 0x10)) return false;
    // Arm before enumerating so changes during the scan invalidate the result.
    int pair[2];
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) return false;
    watch_ = pair[0];
    cm::Request req;
    req.op = cm::Command::Watch;
    req.key = root.object;
    req.type = 1;
    req.index = 1; // subtree
    req.options = 5; // key names and values
    cm::Reply reply;
    auto status = cm::call(req, reply, pair[1]);
    ::close(pair[1]);
    if (!ok(status)) return false;
    root_ = std::exchange(root.object, 0);
    return subkeys(root_, [&](const std::u16string& service) {
        if (!valid_name(service)) return true;
        Key info;
        auto error = info.open(root_, service + u"\\TriggerInfo", enumerate_subkeys);
        if (error) return error == missing || error == access_denied;
        return subkeys(info.object, [&](const std::u16string& name) {
            if (name.empty() || name.find_first_not_of(u"0123456789") != name.npos) return true;
            Key trigger;
            u32 type = 0, action = 0;
            RegValue guid;
            // RPC_INTERFACE_EVENT_GUID, SERVICE_TRIGGER_TYPE_NETWORK_ENDPOINT
            constexpr Uuid rpc{0xbc90d167, 0x41399470, 0x0bbebaa9, 0x4db7f5bb};
            if (trigger.open(info.object, name, query_value) || trigger.number(u"Type", type) || type != 6 ||
                trigger.number(u"Action", action) || action != 1 || trigger.query(u"GUID", guid) ||
                guid.type != 3 || guid.data.size() != sizeof(rpc) ||
                std::memcmp(guid.data.data(), rpc.data(), sizeof(rpc))) return true;
            for (u32 i = 0; i < 64; ++i) {
                auto index = widen(std::to_string(i));
                u32 kind = 0;
                RegValue data;
                if (trigger.number(u"DataType" + index, kind) || !kind) break;
                Uuid id;
                if (kind != 2 || trigger.query(u"Data" + index, data) || !rpc_uuid(data, id)) continue;
                auto [it, inserted] = services_.try_emplace(id, upcase(service));
                if (!inserted && it->second != upcase(service)) it->second.clear(); // ambiguous owner
            }
            return true;
        });
    });
}

std::u16string RpcTriggers::lookup(const Uuid& id) {
    auto changed = [&] {
        pollfd event{watch_, POLLIN, 0};
        return ::poll(&event, 1, 0) != 0;
    };
    if (watch_ >= 0 && changed()) clear();
    if (watch_ < 0 && (!load() || changed())) {
        clear();
        return {};
    }
    auto it = services_.find(id);
    return it == services_.end() ? std::u16string{} : it->second;
}

bool svchost_members(const std::u16string& group, std::vector<std::u16string>& names) {
    // The Svchost group is not the service load-order Group.
    Key key;
    std::u16string members;
    if (key.open(0, u"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Svchost", query_value) ||
        key.text(group, members, true)) return false;
    auto list = upcase(members);
    std::u16string_view rest = list;
    while (!rest.empty()) {
        auto member = rest.substr(0, rest.find(u'\0'));
        if (member.empty()) break;
        names.emplace_back(member);
        if (member.size() == rest.size()) break;
        rest.remove_prefix(member.size() + 1);
    }
    return !names.empty();
}

u32 write_service(const std::u16string& name, const ServiceUpdate& update, bool create) {
    Mutation tx;
    if (auto e = tx.begin(name, set_value, create)) return e;
    if (auto e = tx.number(u"Type", update.type)) return e;
    if (auto e = tx.number(u"Start", update.start)) return e;
    if (auto e = tx.number(u"ErrorControl", update.error_control)) return e;
    if (auto e = tx.number(u"Tag", update.tag)) return e;
    if (update.image) {
        if (auto e = tx.text(u"ImagePath", *update.image, 2)) return e;
    }
    if (update.display) {
        if (auto e = tx.text(u"DisplayName", *update.display)) return e;
    }
    if (update.account) {
        if (auto e = tx.text(u"ObjectName", *update.account)) return e;
    }
    if (update.group) {
        if (auto e = tx.text(u"Group", *update.group)) return e;
    }
    if (update.dependencies) {
        std::u16string names, groups;
        cm::NameView rest = *update.dependencies;
        while (!rest.empty()) {
            auto part = rest.substr(0, rest.find(u'\0'));
            if (part.starts_with(u'+')) groups.append(part.substr(1)) += u'\0';
            else names.append(part) += u'\0';
            if (part.size() == rest.size()) break;
            rest.remove_prefix(part.size() + 1);
        }
        if (auto e = tx.text(u"DependOnService", names, 7)) return e;
        if (auto e = tx.text(u"DependOnGroup", groups, 7)) return e;
    }
    return tx.commit();
}

u32 remove_service(const std::u16string& name) {
    Mutation tx;
    if (auto e = tx.begin(name, delete_key | enumerate_subkeys, false)) return e;
    if (auto e = delete_tree(tx.key, 0)) return e;
    return tx.commit();
}

u32 read_service(std::u16string_view name, ServiceConfig& out) {
    if (!valid_name(name)) return 123;  // ERROR_INVALID_NAME
    Key root;
    if (auto e = root.open(0, services, 0)) return e;
    ServiceConfig config;
    if (auto e = load(root.object, name, config, false)) return e;
    out = std::move(config);
    return 0;
}

u32 list_services(std::vector<ServiceConfig>& out) {
    Key root;
    if (auto e = root.open(0, services, enumerate_subkeys)) return e;
    cm::Request req;
    req.op = cm::Command::EnumKey;
    req.key = root.object;
    std::vector<ServiceConfig> result;
    size_t budget = max_list_bytes;
    for (; req.index <= max_keys; ++req.index) {
        cm::Reply reply;
        auto s = cm::call(req, reply);
        if (s == st::NO_MORE_ENTRIES) {
            out = std::move(result);
            return 0;
        }
        if (!ok(s)) return error(s);
        if (req.index == max_keys) break;
        if (!valid_name(reply.key.name)) continue;
        ServiceConfig config;
        auto e = load(root.object, reply.key.name, config, true);
        if (e == missing || e == invalid_data || e == access_denied) continue;
        if (e) return e;
        size_t bytes = (config.name.size() + config.display.size() + config.group.size()) * sizeof(char16_t);
        if (bytes > budget) break;
        budget -= bytes;
        result.push_back(std::move(config));
    }
    return 234;  // ERROR_MORE_DATA; never report a truncated list as complete.
}

}  // namespace nt
