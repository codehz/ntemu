#pragma once
#include "nt.hpp"

// Current Win11 x64 profile. Reported OS build does not identify individual DLL revisions.
namespace nt {
constexpr u64 kUserSharedData = 0x7FFE0000;

// Offsets from the Windows 11 26H2 x64 _KUSER_SHARED_DATA layout.
namespace kusd {
constexpr u32 TickCountMultiplier = 0x004, InterruptTime = 0x008, SystemTime = 0x014, TimeZoneBias = 0x020,
              ImageNumberLow = 0x02C, ImageNumberHigh = 0x02E, NtSystemRoot = 0x030, TimeZoneId = 0x240,
              NtBuildNumber = 0x260, NtProductType = 0x264, ProductTypeIsValid = 0x268,
              NativeProcessorArchitecture = 0x26A, NtMajorVersion = 0x26C, NtMinorVersion = 0x270,
              ProcessorFeatures = 0x274, SuiteMask = 0x2D0, CyclesPerYield = 0x2D6, ActiveConsoleId = 0x2D8,
              NumberOfPhysicalPages = 0x2E8, QpcFrequency = 0x300, SystemCall = 0x308, TickCount = 0x320,
              Cookie = 0x330, ActiveProcessorCount = 0x3C0, ActiveGroupCount = 0x3C4;
constexpr u32 SharedDataFlags = 0x2f0;
}

namespace teb {
constexpr u32 ExceptionList = 0x0, StackBase = 0x8, StackLimit = 0x10, Self = 0x30, ClientId = 0x40,
              Peb = 0x60, CurrentLocale = 0x108, ActivationStack = 0x290, ActivationContextStackPointer = 0x2C8,
              GdiTebBatch = 0x2F0, RealClientId = 0x7D8, StaticUnicodeString = 0x1258, StaticUnicodeBuffer = 0x1268,
              DeallocationStack = 0x1478, SameTebFlags = 0x17EE;
constexpr u32 ThreadLocalStoragePointer = 0x58;
constexpr u32 LastErrorValue = 0x68;
constexpr u32 Win32ThreadInfo = 0x78;
constexpr u32 ClientInfo = 0x800;
constexpr u32 ExpectedVersion = 0x810;
constexpr u32 DesktopInfo = 0x820;
constexpr u32 DesktopDelta = 0x828;
constexpr u32 CurrentHook = 0x830, HookMask = 0x838, HookData = 0x858;
constexpr u32 CallbackWindow = 0x840; // CLIENTINFO callback HWND, mapped WND and activation context
constexpr u32 InputCache = 0x860;
constexpr u32 KeyStateSerial = 0x870;
constexpr u32 AsyncKeyStateSerial = 0x87c;
constexpr u32 DpiContext = 0x8e8;
constexpr u32 TrackingPointer = 0x918;
constexpr u32 TrackingStorage = 0x920;
constexpr u32 TlsSlots = 0x1480;
constexpr u32 TlsExpansionSlots = 0x1780;
}

// RTL_USER_PROCESS_PARAMETERS offsets (x64).
namespace upp {
constexpr u32 MaximumLength = 0x0, Length = 0x4, Flags = 0x8, DebugFlags = 0xC, ConsoleHandle = 0x10,
              ConsoleFlags = 0x18, StandardInput = 0x20, StandardOutput = 0x28, StandardError = 0x30,
              CurrentDirectory = 0x38, CurrentDirectoryHandle = 0x48, DllPath = 0x50, ImagePathName = 0x60,
              CommandLine = 0x70, Environment = 0x80, StartingX = 0x88, ShowWindowFlags = 0xA8, WindowTitle = 0xB0,
              DesktopInfo = 0xC0, ShellInfo = 0xD0, RuntimeData = 0xE0, EnvironmentSize = 0x3F0,
              ProcessGroupId = 0x408, Size = 0x448;
}

// PEB offsets (x64).
namespace peb {
constexpr u32 Mutant = 0x8, ImageBaseAddress = 0x10, ProcessParameters = 0x20, ApiSetMap = 0x68,
              AnsiCodePageData = 0xA0, OemCodePageData = 0xA8, UnicodeCaseTableData = 0xB0,
              NumberOfProcessors = 0xB8, CriticalSectionTimeout = 0xC0, HeapSegmentReserve = 0xC8,
              HeapSegmentCommit = 0xD0, HeapDeCommitTotalFreeThreshold = 0xD8,
              HeapDeCommitFreeBlockThreshold = 0xE0, MaximumNumberOfHeaps = 0xEC, ProcessHeaps = 0xF0,
              OSMajorVersion = 0x118, OSMinorVersion = 0x11C, OSBuildNumber = 0x120, OSPlatformId = 0x124,
              ImageSubsystem = 0x128, ImageSubsystemMajorVersion = 0x12C, ImageSubsystemMinorVersion = 0x130,
              ActiveProcessAffinityMask = 0x138, SessionId = 0x2C0, ActivationContextData = 0x2F8,
              ActiveCodePage = 0x34C, OemCodePage = 0x34E;
constexpr u32 kHeapsArray = 0x800;
constexpr u32 CrossProcessFlags = 0x50;
constexpr u32 KernelCallbackTable = 0x58;
constexpr u32 GdiSharedHandleTable = 0xf8;
}
} // namespace nt
