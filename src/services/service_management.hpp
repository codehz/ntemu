#pragma once
#include "service_config.hpp"

namespace nt {
u32 check_service_delete(const std::u16string& name);
u32 mark_service_delete(const std::u16string& name);
void finish_service_delete(const std::u16string& name);
u32 configure_service(ServiceConfig& cfg, ServiceUpdate& update, bool create, bool want_tag);
}
