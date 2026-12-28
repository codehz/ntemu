#pragma once
#include "service_config.hpp"

namespace nt {
u32 configure_service(ServiceConfig& cfg, ServiceUpdate& update, bool create, bool want_tag);
}
