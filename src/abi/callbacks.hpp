#pragma once
#include "nt.hpp"

// Current Win11 x64 profile. Reported OS build does not identify individual DLL revisions.
namespace nt::callback_slot {
constexpr u32 FnDword = 2;
constexpr u32 HookMouse = 46;
constexpr u32 HookMessage = 47;
constexpr u32 SetDpiContext = 58;
constexpr u32 PumpGetMessage = 73;
constexpr u32 LoadLibrary = 75;
constexpr u32 LoadMenu = 76;
constexpr u32 PsmTextOut = 78;
constexpr u32 ExtTextOut = 80;
constexpr u32 GetTextExtent = 81;
constexpr u32 ThreadSetup = 84;
constexpr u32 WinEvent = 88;
constexpr u32 PumpWaitMessage = 89;
constexpr u32 CancelScrollbar = 135;
constexpr u32 DrawScrollbar = 137;
constexpr u32 TrackScrollbar = 139;
} // namespace nt::callback_slot
