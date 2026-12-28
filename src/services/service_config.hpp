#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "nt.hpp"

namespace nt {

struct ServiceConfig {
    std::u16string name, display, image, group, dependencies, account, dll;
    u32 type = 0, start = 3, error_control = 1, tag = 0;
};

u32 read_service(std::u16string_view name, ServiceConfig& out);
u32 list_services(std::vector<ServiceConfig>& out);

}  // namespace nt
