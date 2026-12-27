#pragma once
#include "nt.hpp"

namespace nt {
NTSTATUS nsi_ioctl(u32 code, u64 input, u32 length);
}
