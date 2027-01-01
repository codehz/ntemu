#pragma once

#include "nt.hpp"

namespace nt {
struct Call;

namespace wnf {
NTSTATUS create(Call& c);
NTSTATUS query(Call& c, u64 name);
NTSTATUS update(Call& c, u64 name);
NTSTATUS remove(u64 name, bool data_only);
NTSTATUS set_event(u64 handle, u64 object);
NTSTATUS subscribe(u64 name, u32 mask, u32 baseline, u64 id);
NTSTATUS unsubscribe(u64 name);
NTSTATUS receive(u64 output, u32 size);
NTSTATUS complete(Call& c);
NTSTATUS info(Call& c, u64 name);
}  // namespace wnf
}  // namespace nt
