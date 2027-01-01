// Wire protocol between ntemu clients and the kernel server process.
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "nt.hpp"
#include "theme_image.hpp"

namespace nt {

struct SessionBitmap {
    u64 section_id, offset;
    i32 width, height;
    u32 bpp;
};

enum class RangeOp : u8 { Shared, Exclusive, Unlock, Read, Write, Cancel };

enum class QueueOp : u32 {
    Post, Quit, Peek, Get, Arm, Status, StatusReadonly, Send, PollSend, ReplySend,
    Invalidate, Validate, UpdateRegion, BeginPaint, SetTimer, KillTimer,
    SetEventHook, UnhookEvent, NotifyEvent
};

// Uncaptured hardware moves only. OLE uses the cookie for a target HWND
// (or UINT64_MAX for a miss), and PostMessage has no input side effects.
constexpr u64 cursor_motion_cookie = UINT64_MAX - 1;

struct PostedMessage {
    u32 message = 0, time = 0;
    u64 wparam = 0, lparam = 0;
    u64 hwnd = 0, cookie = 0;
    i32 x = 0, y = 0; // MSG.pt: screen coordinates at enqueue time
};

struct QueueRequest {
    static constexpr u32 menu_loop = 2; // Get: leave already targeted outside presses for the caller.
    // Send: async requests don't wait in PollSend. Values match ISMEX_*.
    static constexpr u32 notify = 2, callback = 4;
    QueueOp op;
    u32 tid = 0, first = 0, last = 0, flags = 0;
    PostedMessage msg{};
};

// Win11 x64 USER32 KernelCallbackTable[88]. Only the registering thread
// receives its own procedure; event producers supply no callback address.
struct WinEvent {
    u64 procedure, hook;
    u32 event, padding;
    u64 hwnd;
    i32 object, child;
    u32 tid, time;
};
static_assert(sizeof(WinEvent) == 0x30 && offsetof(WinEvent, hwnd) == 0x18);

struct QueueReply {
    static constexpr u32 win_event = 3; // Get/Peek/PollSend: internal callback, not an MSG
    static constexpr u32 notify = 4, callback = 5, callback_result = 6;
    bool internal_message() const { return result > 1; } // Get/Peek only
    NTSTATUS status = st::UNSUCCESSFUL;
    u32 result = 0;
    PostedMessage msg{};
    WinEvent event{};
};

enum class UserOp : u32 {
    OpenStation, CreateStation, GetStation, SetStation, OpenDesktop, CreateDesktop,
    GetDesktop, SetDesktop, InputDesktop, Query, EnumStations, EnumDesktops
};

enum class JobAction : u32 { Create, Open, Assign, Contains, Limits, Query, Terminate, Associate };
namespace proto {

constexpr size_t kMaxMessage = 60000;
// Bump on incompatible changes to a request, response, or shared mapping.
constexpr u32 kAbiProfile = 1; // Win11 x64 shared layouts, independent of OS build number
constexpr u32 kProtocolVersion = 39; // Real-time trace sessions and temporary system WNF names.
constexpr u32 kTemporaryWnfTag = 0x574e5400u;
constexpr u32 kServiceStateTag = 0x53434d00u; // (name >> 32) of an SCM-generated service-state WNF name.
constexpr size_t kMaxServiceStates = 256;
constexpr size_t kMaxServiceStateSubscriptions = 1024;
constexpr size_t kMaxServiceStateSubscriptionsPerProcess = 64;
constexpr u64 kLuidBatch = 256;
constexpr u32 kCompletionBatch = (kMaxMessage - 16) / sizeof(CompletionPacket);

struct CompletionSnapshot {
    u32 depth, active, concurrency;
    u64 generation;
};

enum class FactoryPacket : u32 { Release, Query, Cancel };

enum class Op : u32 {
    NewProcess = 1,
    SetProcessImage = 2,
    OpenProcess = 3,
    OpenThread = 4,
    TerminateThread = 5,
    TerminateProcess = 6,
    ListProcesses = 7,
    LookupName = 8,
    ReleaseObject = 9,
    CreateDirectory = 10,
    ListDirectory = 11,
    CreateEvent = 12, // name, manual, initial, flags, default DACL, optional self-relative SD
    CreateMutant = 17,
    CreateSemaphore = 20,
    CreateSection = 24,
    OpenSection = 25,
    ExtendSection = 26,
    // 27 retired: the Session owns the CSR port.
    ProcessStatus = 28,
    OpenFile = 29,
    SetFileDelete = 30,
    QueryFile = 31,
    RenameFile = 32,
    CreateThread = 33,
    AttachThread = 34,
    QueryThread = 35,
    SetThreadSuspended = 36,
    SetThreadInfo = 37,
    CreateProcess = 38,
    AttachProcess = 39,
    SetProcessReady = 40,
    ProcessState = 41,
    DescribeObject = 42,
    RemoteAlloc = 43,
    RemoteFree = 44,
    RemoteProtect = 45,
    RemoteQuery = 46,
    GetNtsyncDevice = 47,
    GetSyncFd = 48,
    AcquireObject = 49,
    CreatePipe = 50,
    OpenPipe = 51,
    ListenPipe = 80,
    SetPipeMode = 81,
    WaitPipe = 82,
    CreateCompletion = 52,
    PostCompletion = 53,
    RemoveCompletion = 54,
    QueryCompletion = 55,
    CreateWaitPacket = 56,
    AssociateWaitPacket = 57,
    CancelWaitPacket = 58,
    CreateTimer = 59,
    UpdateTimer = 60,
    AttachFactory = 61,
    QueryTimer = 62,
    TakeTimerApc = 63,
    PublishHandle = 64,
    DuplicateHandle = 65,
    LookupHandle = 66,
    ObjectCounts = 67,
    ListTransfers = 68,
    FileCompletion = 69,
    JobControl = 70,
    FileRange = 75,
    Registry = 83,
    CreateLink = 84,
    IpcControl = 85, // Ipc envelope
    HandleEpoch = 86,
    Bootstrap = 87,
    PublishHost = 88,
    // Empty request: status, live listener mask.
    LiveEndpoints = 89,
    // Empty SCM request: status, u32 drain flag, (u32 pid, u64 generation) per endpoint and one eventfd.
    WatchEndpoints = 92,
    LaunchService = 93,     // SCM: name, image, arguments, account RID, SID type, count, extra names -> status, pid, exit fd
    TerminateService = 94,  // SCM: guest pid -> status
    SetConsole = 95,        // caller's socket bytes (empty detaches) -> status
    GetConsole = 96,        // guest pid -> status, socket bytes on success
    UserObject = 97,        // UserOp, server object, access, name, thread id
    UserQueue = 98,
    UserShared = 99,
    CreateMenu = 100,
    DestroyMenu = 101,
    ChangeMenu = 107, // handle, action, item, flags, MENUITEMINFO fields, caption/shortcut widths, text height, label
    Window = 102,
    Surface = 103,
    Atom = 104, // AtomOp, u32 id, name -> status, then id / refs,pinned,name / count,ids
    SystemIcon = 105, // RT_CURSOR / RT_ICON, resource id -> status, USER handle
    DestroyCursor = 106, // u64 HCURSOR or HICON -> status
    CreateCursor = 108, // no payload -> status, u32 private HCURSOR or HICON
    PublishSessionBitmap = 109,
    FetchSessionBitmap = 110,
    ClearSessionBitmap = 111,
    RegisterThemeHook = 112, // u8: 0/1 off/on, 2..6 profiles, 7 + accent (bit 24: frame), 8 + slot + bitmap + rule
    PublishCaptionGlyphs = 114, // u32 bank, CaptionGlyphs -> status
    ConnectFont = 115, // no payload -> status, u64 factory generation, direct client socket
    Hello = 116, // protocol, ABI profile, canonical root -> status, instance generation
    ObserveCompletion = 117, // port -> snapshot and current generation's eventfd
    SetCompletionConcurrency = 118, // port, limit
    CompletionActivity = 119, // current consumer entering or returning from a wait
    FactoryPacket = 120, // port, per-process factory cookie, action -> outstanding count
    PublishCursor = 121, // u64 HCURSOR, u32 width, height, hotspot x, y + sealed ARGB fd
    PublishAnimation = 122, // HCURSOR, frame/step counts, HCURSORs, (index, jiffies) pairs
    KsecMemory = 123, // u32 flags (encrypt=1, impersonated console user=2), data -> status, data
    ObjectSecurity = 124, // id, mode (0=check, 1=query, 2=set), value, subject, [SD] -> status, [granted|SD]
    RegisterSecurityProvider = 125, // no payload -> status
    ConnectKsec = 126, // register the authority with KsecDD
    AllocateLuids = 127,
    IssueLogon = 128,
    ReadLogon = 129,
    EnsureDesktop = 130,
    SetTokenPolicy = 131,
    ServiceDemand = 132, // slot 0: SCM listen; dynamic map triggers are broker-only
    NsiWatch = 133, // NSI device: module/table -> subscription lifetime fd
    PublishServiceState = 134, // SCM only: u64 WNF name, u32 SERVICE_NOTIFY mask -> status
    QueryServiceState = 135, // u64 WNF name (+ optional ntsync event fd via SCM_RIGHTS) -> status, u32 stamp, u32 mask
    UnwatchServiceState = 136, // u64 WNF name -> status
    OpenPipeDirectory = 137, // name, disposition, default DACL, optional SD -> status, id, information
    BindPackage = 138, // 40-byte package SID, six held object IDs -> status; acquire one reference each
    QueryServiceToken = 139, // held process object -> status, primary token snapshot (no handle)
    Trace = 140, // trace command, operation-specific payload -> status, result
    Wnf = 141, // temporary system name: operation, name and payload
};

enum class AtomOp : u32 { Add, Find, Delete, Query, List, RegisterMessage, Pin, AddClass, DeleteClass };
enum class TraceOp : u32 { Start, Stop, Query, Enable, Register, Unregister, Notify, Receive, Write, Open };
enum class WnfOp : u32 { Create, Delete, Query, Update, Subscribe, Unsubscribe, Info, Receive, Complete };

// Byte buffer writer/reader for request and reply bodies (native little endian).
struct BufOut {
    std::vector<u8> b;
    void w8(u8 v) { b.push_back(v); }
    void w32(u32 v) { put_raw(&v, 4); }
    void wi32(i32 v) { put_raw(&v, 4); }
    void w64(u64 v) { put_raw(&v, 8); }
    void wi64(i64 v) { put_raw(&v, 8); }
    void wstr(const std::u16string& s);
    void wbytes(const std::string& s);
    void raw(const void* p, size_t n) { put_raw(p, n); }
    void put_raw(const void* p, size_t n) {
        const auto* q = static_cast<const u8*>(p);
        b.insert(b.end(), q, q + n);
    }
};

struct BufIn {
    const u8* p = nullptr;
    size_t n = 0;
    size_t at = 0;
    bool ok = true;
    BufIn() = default;
    BufIn(const std::vector<u8>& v) : p(v.data()), n(v.size()) {}
    u8 r8() { return static_cast<u8>(take(1, 0)); }
    u32 r32() { return static_cast<u32>(take(4, 0)); }
    i32 ri32() { return static_cast<i32>(take(4, 0)); }
    u64 r64() { return take(8, 0); }
    i64 ri64() { return static_cast<i64>(take(8, 0)); }
    std::u16string rstr();
    std::string rbytes();
    u64 take(size_t len, u64 def);
};

inline void put_bitmap(BufOut& out, const SessionBitmap& b) {
    out.w64(b.section_id);
    out.w64(b.offset);
    out.wi32(b.width);
    out.wi32(b.height);
    out.w32(b.bpp);
}

inline SessionBitmap get_bitmap(BufIn& in) {
    return {in.r64(), in.r64(), in.ri32(), in.ri32(), in.r32()};
}

// Message = fixed header {u32 body_size, u32 op} followed by the body, sent as one
// SOCK_SEQPACKET datagram, with at most one file descriptor in ancillary data.
bool send_message(int sock, Op op, const std::vector<u8>& body, int fd = -1);
bool recv_message(int sock, Op& op, std::vector<u8>& body, int& fd);

}  // namespace proto
}  // namespace nt
