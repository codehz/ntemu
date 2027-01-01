#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "nt.hpp"

namespace nt {

struct ServiceConfig {
    std::u16string name, display, image, group, dependencies, account, dll;
    u32 type = 0, start = 3, error_control = 1, tag = 0, sid_type = 0;
};

struct ServiceUpdate {
    static constexpr u32 unchanged = 0xffffffff;
    u32 type, start, error_control, tag = unchanged;
    std::optional<std::u16string> display, image, group, dependencies, account;
};

u32 write_service(const std::u16string& name, const ServiceUpdate& update, bool create);
u32 remove_service(const std::u16string& name);
u32 read_service(std::u16string_view name, ServiceConfig& out);
bool svchost_member(const std::u16string& group, const std::u16string& service);
u32 list_services(std::vector<ServiceConfig>& out);

}  // namespace nt
