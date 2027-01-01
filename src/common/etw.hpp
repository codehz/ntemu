#pragma once

#include "nt.hpp"
#include <array>

namespace nt {
struct Call;
namespace etw {

using Guid = std::array<u8, 16>;
// Win11 x64 ETW_NOTIFICATION_HEADER followed by an unfiltered enable request.
struct Enable {
    u32 type, size, reserved;
    u8 reply_requested, padding[3];
    u32 timeout, reserved2, registration;
    u8 unused[12];
    Guid provider, source;
    u32 control;
    u8 level, reserved3;
    u16 logger;
    u32 property, reserved4;
    u64 any, all;
    u8 reserved5[12];
    u32 filters;
};
static_assert(sizeof(Enable) == 0x78 && offsetof(Enable, provider) == 0x28 && offsetof(Enable, control) == 0x48);

NTSTATUS register_provider(u32 type, u32 registration, const u8* guid, u64& handle, u8* enable_notification);
NTSTATUS provider_control(Call& c);
NTSTATUS consumer_control(Call& c);

} // namespace etw
} // namespace nt
