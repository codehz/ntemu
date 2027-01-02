// NT types, status codes and public structure layouts used at the user/kernel boundary.
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

namespace nt {

using NTSTATUS = uint32_t;
using u8 = uint8_t;
using u16 = uint16_t;
using u32 = uint32_t;
using u64 = uint64_t;
using i16 = int16_t;
using i32 = int32_t;
using i64 = int64_t;

namespace st {
constexpr NTSTATUS SUCCESS = 0x00000000;
constexpr NTSTATUS WAIT_1 = 0x00000001;
constexpr NTSTATUS ABANDONED = 0x00000080;
constexpr NTSTATUS USER_APC = 0x000000C0;
constexpr NTSTATUS ALERTED = 0x00000101;
constexpr NTSTATUS TIMEOUT = 0x00000102;
constexpr NTSTATUS PENDING = 0x00000103;
constexpr NTSTATUS REPARSE = 0x00000104;
constexpr NTSTATUS MORE_ENTRIES = 0x00000105;
constexpr NTSTATUS NOT_ALL_ASSIGNED = 0x00000106;
constexpr NTSTATUS OBJECT_NAME_EXISTS = 0x40000000;
constexpr NTSTATUS TIMER_RESUME_IGNORED = 0x40000025;
constexpr NTSTATUS NOTIFY_ENUM_DIR = 0x10C;
constexpr NTSTATUS IMAGE_NOT_AT_BASE = 0x40000003;
constexpr NTSTATUS NO_YIELD_PERFORMED = 0x40000024;
constexpr NTSTATUS GUARD_PAGE_VIOLATION = 0x80000001;
constexpr NTSTATUS DATATYPE_MISALIGNMENT = 0x80000002;
constexpr NTSTATUS BREAKPOINT = 0x80000003;
constexpr NTSTATUS SINGLE_STEP = 0x80000004;
constexpr NTSTATUS NO_MORE_FILES = 0x80000006;
constexpr NTSTATUS PARTIAL_COPY = 0x8000000D;
constexpr NTSTATUS NO_MORE_ENTRIES = 0x8000001A;
constexpr NTSTATUS UNSUCCESSFUL = 0xC0000001;
constexpr NTSTATUS NOT_IMPLEMENTED = 0xC0000002;
constexpr NTSTATUS INVALID_INFO_CLASS = 0xC0000003;
constexpr NTSTATUS INFO_LENGTH_MISMATCH = 0xC0000004;
constexpr NTSTATUS TRANSACTIONAL_CONFLICT = 0xC0190001;
constexpr NTSTATUS TRANSACTION_NOT_ACTIVE = 0xC0190003;
constexpr NTSTATUS ACCESS_VIOLATION = 0xC0000005;
constexpr NTSTATUS INVALID_HANDLE = 0xC0000008;
constexpr NTSTATUS INVALID_CID = 0xC000000B;
constexpr NTSTATUS INVALID_PARAMETER = 0xC000000D;
constexpr NTSTATUS NO_SUCH_FILE = 0xC000000F;
constexpr NTSTATUS INVALID_DEVICE_REQUEST = 0xC0000010;
constexpr NTSTATUS DEVICE_NOT_READY = 0xC00000A3;
constexpr NTSTATUS END_OF_FILE = 0xC0000011;
constexpr NTSTATUS NO_MEMORY = 0xC0000017;
constexpr NTSTATUS CONFLICTING_ADDRESSES = 0xC0000018;
constexpr NTSTATUS NOT_MAPPED_VIEW = 0xC0000019;
constexpr NTSTATUS UNABLE_TO_FREE_VM = 0xC000001A;
constexpr NTSTATUS INVALID_SYSTEM_SERVICE = 0xC000001C;
constexpr NTSTATUS ILLEGAL_INSTRUCTION = 0xC000001D;
constexpr NTSTATUS INVALID_VIEW_SIZE = 0xC000001F;
constexpr NTSTATUS SECTION_NOT_EXTENDED = 0xC0000087;
constexpr NTSTATUS ALREADY_COMMITTED = 0xC0000021;
constexpr NTSTATUS NOT_COMMITTED = 0xC000002D;
constexpr NTSTATUS FREE_VM_NOT_AT_BASE = 0xC000009F;
constexpr NTSTATUS MAPPED_ALIGNMENT = 0xC0000220;
constexpr NTSTATUS ACCESS_DENIED = 0xC0000022;
constexpr NTSTATUS BUFFER_TOO_SMALL = 0xC0000023;
constexpr NTSTATUS OBJECT_TYPE_MISMATCH = 0xC0000024;
constexpr NTSTATUS OBJECT_NAME_INVALID = 0xC0000033;
constexpr NTSTATUS OBJECT_NAME_NOT_FOUND = 0xC0000034;
constexpr NTSTATUS OBJECT_NAME_COLLISION = 0xC0000035;
constexpr NTSTATUS OBJECT_PATH_NOT_FOUND = 0xC000003A;
constexpr NTSTATUS OBJECT_PATH_SYNTAX_BAD = 0xC000003B;
constexpr NTSTATUS DATA_ERROR = 0xC000003E;
constexpr NTSTATUS SHARING_VIOLATION = 0xC0000043;
constexpr NTSTATUS FILE_LOCK_CONFLICT = 0xC000'0054;
constexpr NTSTATUS LOCK_NOT_GRANTED = 0xC0000055;
constexpr NTSTATUS RANGE_NOT_LOCKED = 0xC000007E;
constexpr NTSTATUS INVALID_PAGE_PROTECTION = 0xC0000045;
constexpr NTSTATUS MUTANT_NOT_OWNED = 0xC0000046;
constexpr NTSTATUS SEMAPHORE_LIMIT_EXCEEDED = 0xC0000047;
constexpr NTSTATUS SECTION_NOT_IMAGE = 0xC0000049;
constexpr NTSTATUS SUSPEND_COUNT_EXCEEDED = 0xC000004A;
constexpr NTSTATUS THREAD_IS_TERMINATING = 0xC000004B;
constexpr NTSTATUS DELETE_PENDING = 0xC0000056;
constexpr NTSTATUS PRIVILEGE_NOT_HELD = 0xC0000061;
constexpr NTSTATUS PROCEDURE_NOT_FOUND = 0xC000007A;
constexpr NTSTATUS INVALID_IMAGE_FORMAT = 0xC000007B;
constexpr NTSTATUS FLOAT_DENORMAL_OPERAND = 0xC000008D;
constexpr NTSTATUS FLOAT_DIVIDE_BY_ZERO = 0xC000008E;
constexpr NTSTATUS FLOAT_INEXACT_RESULT = 0xC000008F;
constexpr NTSTATUS FLOAT_INVALID_OPERATION = 0xC0000090;
constexpr NTSTATUS FLOAT_OVERFLOW = 0xC0000091;
constexpr NTSTATUS FLOAT_STACK_CHECK = 0xC0000092;
constexpr NTSTATUS FLOAT_UNDERFLOW = 0xC0000093;
constexpr NTSTATUS INTEGER_DIVIDE_BY_ZERO = 0xC0000094;
constexpr NTSTATUS DEVICE_BUSY = 0x80000011;
constexpr NTSTATUS INSUFFICIENT_RESOURCES = 0xC000009A;
constexpr NTSTATUS MEMORY_NOT_ALLOCATED = 0xC00000A0;
constexpr NTSTATUS PIPE_DISCONNECTED = 0xC00000B0;
constexpr NTSTATUS PIPE_NOT_AVAILABLE = 0xC00000AC;
constexpr NTSTATUS PIPE_BUSY = 0xC00000AE;
constexpr NTSTATUS PIPE_CONNECTED = 0xC00000B2;
constexpr NTSTATUS IO_TIMEOUT = 0xC00000B5;
constexpr NTSTATUS NAME_TOO_LONG = 0xC0000106;
constexpr NTSTATUS IMAGE_ALREADY_LOADED = 0xC000010E;
constexpr NTSTATUS TOO_MANY_OPENED_FILES = 0xC000011F;
constexpr NTSTATUS FILE_IS_A_DIRECTORY = 0xC00000BA;
constexpr NTSTATUS INVALID_PARAMETER_1 = 0xC00000EF;
constexpr NTSTATUS BUFFER_OVERFLOW = 0x80000005;
constexpr NTSTATUS NOT_SUPPORTED = 0xC00000BB;
constexpr NTSTATUS NO_TOKEN = 0xC000007C;
constexpr NTSTATUS STACK_OVERFLOW = 0xC00000FD;
constexpr NTSTATUS DIRECTORY_NOT_EMPTY = 0xC0000101;
constexpr NTSTATUS NOT_A_DIRECTORY = 0xC0000103;
constexpr NTSTATUS PROCESS_IS_TERMINATING = 0xC000010A;
constexpr NTSTATUS CANCELLED = 0xC0000120;
constexpr NTSTATUS CANNOT_DELETE = 0xC0000121;
constexpr NTSTATUS DLL_NOT_FOUND = 0xC0000135;
constexpr NTSTATUS ENTRYPOINT_NOT_FOUND = 0xC0000139;
constexpr NTSTATUS INVALID_ADDRESS = 0xC0000141;
constexpr NTSTATUS PIPE_BROKEN = 0xC000014B;
constexpr NTSTATUS REGISTRY_CORRUPT = 0xC000014C;
constexpr NTSTATUS REGISTRY_IO_FAILED = 0xC000014D;
constexpr NTSTATUS NOT_REGISTRY_FILE = 0xC000015C;
constexpr NTSTATUS KEY_DELETED = 0xC000017C;
constexpr NTSTATUS KEY_HAS_CHILDREN = 0xC0000180;
constexpr NTSTATUS CHILD_MUST_BE_VOLATILE = 0xC0000181;
constexpr NTSTATUS NOT_FOUND = 0xC0000225;
constexpr NTSTATUS PORT_NOT_SET = 0xC0000353;
}  // namespace st

inline bool ok(NTSTATUS s) { return static_cast<int32_t>(s) >= 0; }
inline NTSTATUS invalid_param(int n) { return st::INVALID_PARAMETER_1 + static_cast<NTSTATUS>(n - 1); }

// Pseudo handles.
constexpr u64 kCurrentProcess = ~0ull;
constexpr u64 kCurrentThread = ~0ull - 1;
constexpr u64 kCurrentProcessToken = ~0ull - 3;
constexpr u64 kCurrentThreadToken = ~0ull - 4;
constexpr u64 kCurrentThreadEffectiveToken = ~0ull - 5;

// Variable-length NT registry information. Use offsetof, not sizeof, for the prefix.
struct KeyBasicInformation {
    u64 LastWriteTime;
    u32 TitleIndex, NameLength;
    char16_t Name[1];
};
struct KeyNodeInformation {
    u64 LastWriteTime;
    u32 TitleIndex, ClassOffset, ClassLength, NameLength;
    char16_t Name[1];
};
struct KeyFullInformation {
    u64 LastWriteTime;
    u32 TitleIndex, ClassOffset, ClassLength, SubKeys, MaxNameLen, MaxClassLen;
    u32 Values, MaxValueNameLen, MaxValueDataLen;
    char16_t Class[1];
};
struct KeyValueFullInformation {
    u32 TitleIndex, Type, DataOffset, DataLength, NameLength;
    char16_t Name[1];
};
struct KeyValueEntry {
    u64 ValueName;
    u32 DataLength, DataOffset, Type;
};
static_assert(offsetof(KeyBasicInformation, Name) == 16);
static_assert(offsetof(KeyNodeInformation, Name) == 24);
static_assert(offsetof(KeyFullInformation, Class) == 44);
static_assert(offsetof(KeyValueFullInformation, Name) == 20);
static_assert(sizeof(KeyValueEntry) == 24 && offsetof(KeyValueEntry, Type) == 16);

struct UnicodeString {
    u16 Length;
    u16 MaximumLength;
    u32 pad;
    u64 Buffer;
};
static_assert(sizeof(UnicodeString) == 16);

struct ObjectAttributes {
    u32 Length;
    u32 pad0;
    u64 RootDirectory;
    u64 ObjectName;
    u32 Attributes;
    u32 pad1;
    u64 SecurityDescriptor;
    u64 SecurityQualityOfService;
};
static_assert(sizeof(ObjectAttributes) == 0x30);
constexpr u32 OBJ_PROTECT_CLOSE = 0x1;
constexpr u32 OBJ_INHERIT = 0x2;
constexpr u32 OBJ_CASE_INSENSITIVE = 0x40;
constexpr u32 OBJ_OPENIF = 0x80;

struct IoStatusBlock {
    u64 Status;
    u64 Information;
};

struct TimerSettings {
    i64 due;
    u64 routine, context, wake;
    u32 period, tolerance;
    u64 previous;
};
static_assert(sizeof(TimerSettings) == 48);

struct CompletionPacket {
    u64 key, context;
    IoStatusBlock iosb;
};
static_assert(sizeof(CompletionPacket) == 32);

struct ClientId {
    u64 UniqueProcess;
    u64 UniqueThread;
};

// AMD64 CONTEXT (winnt.h).
constexpr u32 CONTEXT_AMD64 = 0x00100000;
constexpr u32 CONTEXT_CONTROL = CONTEXT_AMD64 | 0x1;
constexpr u32 CONTEXT_INTEGER = CONTEXT_AMD64 | 0x2;
constexpr u32 CONTEXT_SEGMENTS = CONTEXT_AMD64 | 0x4;
constexpr u32 CONTEXT_FLOATING_POINT = CONTEXT_AMD64 | 0x8;
constexpr u32 CONTEXT_DEBUG_REGISTERS = CONTEXT_AMD64 | 0x10;
constexpr u32 CONTEXT_FULL = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT;
constexpr u32 CONTEXT_ALL = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS | CONTEXT_FLOATING_POINT | CONTEXT_DEBUG_REGISTERS;


struct alignas(16) Context {
    u64 P1Home, P2Home, P3Home, P4Home, P5Home, P6Home;
    u32 ContextFlags;
    u32 MxCsr;
    u16 SegCs, SegDs, SegEs, SegFs, SegGs, SegSs;
    u32 EFlags;
    u64 Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
    u64 Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi;
    u64 R8, R9, R10, R11, R12, R13, R14, R15;
    u64 Rip;
    u8 FltSave[0x3D0];  // XMM save area, vector registers and friends
};
static_assert(sizeof(Context) == 0x4D0);
static_assert(offsetof(Context, ContextFlags) == 0x30);
static_assert(offsetof(Context, EFlags) == 0x44);
static_assert(offsetof(Context, Rax) == 0x78);
static_assert(offsetof(Context, Rsp) == 0x98);
static_assert(offsetof(Context, R8) == 0xB8);
static_assert(offsetof(Context, Rip) == 0xF8);

struct alignas(16) ThreadControl {
    u32 suspended;
    u32 in_job;
    u32 parked;
    u32 apply;
    u32 terminate;
    Context context;
};
static_assert(sizeof(ThreadControl) <= 0x1000);

constexpr u32 EXCEPTION_MAXIMUM_PARAMETERS = 15;
struct ExceptionRecord {
    u32 ExceptionCode;
    u32 ExceptionFlags;
    u64 ExceptionRecord;
    u64 ExceptionAddress;
    u32 NumberParameters;
    u32 pad;
    u64 ExceptionInformation[EXCEPTION_MAXIMUM_PARAMETERS];
};
static_assert(sizeof(ExceptionRecord) == 0x98);
static_assert(offsetof(ExceptionRecord, ExceptionInformation) == 0x20);
constexpr u32 EXCEPTION_NONCONTINUABLE = 0x1;

// Memory protection and allocation constants.
constexpr u32 PAGE_NOACCESS = 0x01, PAGE_READONLY = 0x02, PAGE_READWRITE = 0x04, PAGE_WRITECOPY = 0x08,
              PAGE_EXECUTE = 0x10, PAGE_EXECUTE_READ = 0x20, PAGE_EXECUTE_READWRITE = 0x40,
              PAGE_EXECUTE_WRITECOPY = 0x80, PAGE_GUARD = 0x100, PAGE_NOCACHE = 0x200,
              PAGE_WRITECOMBINE = 0x400;
constexpr u32 MEM_COMMIT = 0x1000, MEM_RESERVE = 0x2000, MEM_DECOMMIT = 0x4000, MEM_RELEASE = 0x8000,
              MEM_FREE = 0x10000, MEM_PRIVATE = 0x20000, MEM_MAPPED = 0x40000, MEM_RESET = 0x80000,
              MEM_TOP_DOWN = 0x100000, MEM_IMAGE = 0x1000000;
constexpr u32 MEM_RESERVE_PLACEHOLDER = 0x40000, MEM_REPLACE_PLACEHOLDER = 0x4000, MEM_COALESCE_PLACEHOLDERS = 1,
              MEM_PRESERVE_PLACEHOLDER = 2;
constexpr u32 SEC_IMAGE = 0x1000000, SEC_COMMIT = 0x8000000, SEC_RESERVE = 0x4000000;
constexpr u32 SEC_FILE = 0x800000, SEC_IMAGE_NO_EXECUTE = 0x11000000;

constexpr u64 kAllocationGranularity = 0x10000;
constexpr u64 kPage = 0x1000;

inline u64 align_up(u64 v, u64 a) { return (v + a - 1) & ~(a - 1); }
inline u64 align_down(u64 v, u64 a) { return v & ~(a - 1); }

// Guest memory is the host's memory: Windows and the kernel share one address space.
template <typename T>
inline T* gp(u64 addr) { return reinterpret_cast<T*>(addr); }

std::u16string read_ustr(u64 unicode_string_ptr);
std::u16string read_wide(u64 ptr, size_t chars);
std::string narrow(const std::u16string& s);
std::u16string widen(const std::string& s);
std::u16string upcase(std::u16string s);

}  // namespace nt
