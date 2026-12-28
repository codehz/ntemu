#include "service_config.hpp"

#include <cstring>
#include <utility>

#include "cm_rpc.hpp"
#include "kernel_client.hpp"

namespace nt {
namespace {
constexpr cm::NameView services = u"\\Registry\\Machine\\System\\CurrentControlSet\\Services";
constexpr u32 query_value = 1, enumerate_subkeys = 8;
constexpr u32 missing = 1060, invalid_data = 13, access_denied = 5;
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

    u32 open(u64 parent, cm::NameView name, u32 access, std::u16string* canonical = nullptr) {
        cm::Request req;
        req.key = parent;
        req.name = name;
        req.access = access;
        if (parent) req.options = cm::kOpenLink;
        cm::Reply reply;
        auto s = cm::call(req, reply);
        if (!ok(s)) return error(s);
        object = reply.object;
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
}  // namespace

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
