#include "service_management.hpp"
#include "scm_rpc.hpp"
#include "service_runtime.hpp"
#include <unordered_set>

namespace nt {
namespace {
constexpr u32 marked = 1072, exists = 1073, duplicate_display = 1078;
constexpr u32 invalid_parameter = 87, unchanged = ServiceUpdate::unchanged;

// Shared by all associations on the SCM endpoint's dispatch loop.
struct Lifetime {
    size_t handles = 0;
    bool deleting = false;
};
std::unordered_map<std::u16string, Lifetime> lifetimes;

u32 check_dependencies(const std::u16string& name, std::u16string_view remaining) {
    while (!remaining.empty()) {
        auto item = remaining.substr(0, remaining.find(u'\0'));
        auto dep = item.starts_with(u'+') ? item.substr(1) : item;
        if (dep.empty() || dep.size() > 256 || dep.find_first_of(u"/\\") != dep.npos) return invalid_parameter;
        if (item == dep && upcase(std::u16string(dep)) == name) return 1059;
        if (item.size() == remaining.size()) break;
        remaining.remove_prefix(item.size() + 1);
    }
    return 0;
}
} // namespace

ScmState::Handle::Handle(std::u16string service, u32 rights, u32 service_type, bool status)
    : name(std::move(service)), access(rights), type(service_type), status_only(status) {
    if (!name.empty() && !status_only) ++lifetimes[upcase(name)].handles;
}

ScmState::Handle::~Handle() {
    if (name.empty() || status_only) return;
    auto it = lifetimes.find(upcase(name));
    if (--it->second.handles) return;
    if (it->second.deleting) finish_service_delete(name);
    else lifetimes.erase(it);
}

void finish_service_delete(const std::u16string& name) {
    auto it = lifetimes.find(upcase(name));
    if (it == lifetimes.end() || !it->second.deleting || it->second.handles) return;
    if (service_runtime().status(name, 0)[1] != 1) return;
    auto error = remove_service(name);
    if (!error || error == 1060) lifetimes.erase(it);
}

u32 check_service_delete(const std::u16string& name) {
    finish_service_delete(name);
    auto it = lifetimes.find(upcase(name));
    return it != lifetimes.end() && it->second.deleting ? marked : 0;
}

u32 mark_service_delete(const std::u16string& name) {
    auto& state = lifetimes.at(upcase(name));
    if (state.deleting) return marked;
    state.deleting = true;
    return 0;
}

u32 configure_service(ServiceConfig& cfg, ServiceUpdate& update, bool create, bool want_tag) {
    if (auto e = check_service_delete(cfg.name)) return e;
    if (cfg.name.empty() || cfg.name == u"." || cfg.name == u".." || cfg.name.size() > 256 ||
        cfg.name.find_first_of(u"/\\") != cfg.name.npos) return 123;
    if (create && (update.type == unchanged || update.start == unchanged || update.error_control == unchanged))
        return invalid_parameter;
    if (update.type != unchanged) cfg.type = update.type;
    if (update.start != unchanged) cfg.start = update.start;
    if (update.error_control != unchanged) cfg.error_control = update.error_control;
    const bool driver = cfg.type == 1 || cfg.type == 2 || cfg.type == 8;
    const auto base = cfg.type & ~0x100u;
    if ((!driver && base != 0x10 && base != 0x20 && update.type != unchanged) ||
        cfg.start > 4 || (!driver && cfg.start < 2) || cfg.error_control > 3 ||
        (update.image && update.image->empty()) || (update.display && update.display->size() > 256))
        return invalid_parameter;
    if (create && !driver && (!update.account || update.account->empty())) update.account = u"LocalSystem";
    if ((cfg.type & 0x100) && upcase(update.account ? *update.account : cfg.account) != u"LOCALSYSTEM")
        return invalid_parameter;
    const auto key = upcase(cfg.name);
    if (update.dependencies) {
        if (auto e = check_dependencies(key, *update.dependencies)) return e;
    }
    const auto& group = update.group ? *update.group : cfg.group;
    if (want_tag && group.empty()) return invalid_parameter;
    if (update.group && upcase(group) != upcase(cfg.group)) cfg.tag = update.tag = 0;
    if (create || update.display || (want_tag && !cfg.tag)) {
        const auto display = update.display && !update.display->empty() ? upcase(*update.display) : key;
        std::vector<ServiceConfig> services;
        if (auto e = list_services(services)) return e;
        std::unordered_set<u32> tags;
        auto group_key = want_tag ? upcase(group) : std::u16string{};
        bool duplicate = false;
        for (auto& service : services) {
            auto other = upcase(service.name);
            if (other == key) {
                if (create) return exists;
                continue;
            }
            if (create || update.display) {
                auto label = upcase(std::move(service.display));
                if (other == display || label == display || label == key) duplicate = true;
            }
            if (want_tag && !cfg.tag && upcase(service.group) == group_key) {
                ServiceConfig member;
                if (auto e = read_service(service.name, member)) return e;
                tags.insert(member.tag);
            }
        }
        if (duplicate) return duplicate_display;
        if (want_tag && !cfg.tag) {
            cfg.tag = 1;
            while (tags.contains(cfg.tag)) ++cfg.tag;
            update.tag = cfg.tag;
        }
    }
    return write_service(cfg.name, update, create);
}
} // namespace nt
