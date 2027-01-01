#pragma once

#include <array>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "nt.hpp"

namespace nt {

struct ServiceConfig {
    std::u16string name, display, image, group, dependencies, account, dll;
    u32 type = 0, start = 3, error_control = 1, tag = 0, sid_type = 0;
    u32 split_disable = 0;
};

struct ServiceUpdate {
    static constexpr u32 unchanged = 0xffffffff;
    u32 type, start, error_control, tag = unchanged;
    std::optional<std::u16string> display, image, group, dependencies, account;
};

u32 write_service(const std::u16string& name, const ServiceUpdate& update, bool create);
u32 remove_service(const std::u16string& name);
u32 read_service(std::u16string_view name, ServiceConfig& out);
bool svchost_members(const std::u16string& group, std::vector<std::u16string>& names);
u32 list_services(std::vector<ServiceConfig>& out);

class RpcTriggers {
public:
    using Uuid = std::array<u32, 4>;
    RpcTriggers() = default;
    RpcTriggers(const RpcTriggers&) = delete;
    RpcTriggers& operator=(const RpcTriggers&) = delete;
    ~RpcTriggers();
    std::u16string lookup(const Uuid& id);
private:
    void clear();
    bool load();
    std::map<Uuid, std::u16string> services_;
    u64 root_ = 0;
    int watch_ = -1;
};

}  // namespace nt
