#pragma once

#include "nt.hpp"

namespace nt {

u64 system_time_100ns();
u64 interrupt_time_100ns();
u64 perf_counter_100ns();

}  // namespace nt
