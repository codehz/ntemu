// Wire protocol between ntemu clients and the kernel server process.
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "nt.hpp"

namespace nt {

namespace proto {

constexpr size_t kMaxMessage = 60000;

enum class Op : u32 {
    NewProcess = 1,
    SetProcessImage,
    OpenProcess,
    OpenThread,
    TerminateThread,
    TerminateProcess,
    ListProcesses,
    LookupName,
    ReleaseObject,
    CreateDirectory,
    ListDirectory,
    CreateEvent,
    SetEvent,
    ClearEvent,
    PulseEvent,
    QueryEvent,
    CreateMutant,
    ReleaseMutant,
    QueryMutant,
    CreateSemaphore,
    ReleaseSemaphore,
    QuerySemaphore,
    Wait,
    CreateSection,
    OpenSection,
    ExtendSection,
    CreatePort,
    ProcessStatus,
    OpenFile,
    SetFileDelete,
    QueryFile,
    RenameFile,
    CreateThread,
    AttachThread,
    QueryThread,
    SetThreadSuspended,
    SetThreadInfo,
    CreateProcess,
    AttachProcess,
    SetProcessReady,
    ProcessState,
    DescribeObject,
    RemoteAlloc,
    RemoteFree,
    RemoteProtect,
    RemoteQuery,
};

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

// Message = fixed header {u32 body_size, u32 op} followed by the body, sent as one
// SOCK_SEQPACKET datagram, with at most one file descriptor in ancillary data.
bool send_message(int sock, Op op, const std::vector<u8>& body, int fd = -1);
bool recv_message(int sock, Op& op, std::vector<u8>& body, int& fd);

}  // namespace proto
}  // namespace nt
