#pragma once
#include <fcntl.h>
#include <unistd.h>
#include <cstdio>
#include <string_view>
#include "protocol.hpp"
#include "inherited.hpp"

namespace nt::wire {
using proto::BufIn;
using proto::BufOut;
using proto::Op;

struct Pid { u64 value; };
struct Tid { u64 value; };
struct HostPid { u64 value; };
struct HostTid { u64 value; };
struct Handle { u64 value; };
struct ObjectId { u64 value; };
struct Session { u32 value; };

struct PublishReply {};
struct PublishHandle {
    static constexpr Op op = Op::PublishHandle;
    using Reply = PublishReply;
    Handle handle;
    ObjectId object;
    u32 access, attributes;
    bool update;
};
struct LookupReply { ObjectId object; u32 access, attributes; };
struct LookupHandle {
    static constexpr Op op = Op::LookupHandle;
    using Reply = LookupReply;
    Handle handle;
};
struct DuplicateReply { Handle handle; };
struct DuplicateHandle {
    static constexpr Op op = Op::DuplicateHandle;
    using Reply = DuplicateReply;
    Pid source;
    Handle handle;
    Pid target;
    u32 attributes, access, options;
};

inline void encode(BufOut&, const PublishReply&) {}
inline void decode(BufIn&, PublishReply&) {}
inline void encode(BufOut& o, const PublishHandle& r) {
    o.w64(r.handle.value);
    o.w64(r.object.value);
    o.w32(r.access);
    o.w32(r.attributes);
    o.w8(r.update);
}
inline void decode(BufIn& i, PublishHandle& r) {
    r = {Handle{i.r64()}, ObjectId{i.r64()}, i.r32(), i.r32(), i.r8() != 0};
}
inline void encode(BufOut& o, const LookupHandle& r) { o.w64(r.handle.value); }
inline void decode(BufIn& i, LookupHandle& r) { r.handle = Handle{i.r64()}; }
inline void encode(BufOut& o, const LookupReply& r) {
    o.w64(r.object.value);
    o.w32(r.access);
    o.w32(r.attributes);
}
inline void decode(BufIn& i, LookupReply& r) { r = {ObjectId{i.r64()}, i.r32(), i.r32()}; }
inline void encode(BufOut& o, const DuplicateHandle& r) {
    o.w64(r.source.value);
    o.w64(r.handle.value);
    o.w64(r.target.value);
    o.w32(r.attributes);
    o.w32(r.access);
    o.w32(r.options);
}
inline void decode(BufIn& i, DuplicateHandle& r) {
    r = {Pid{i.r64()}, Handle{i.r64()}, Pid{i.r64()}, i.r32(), i.r32(), i.r32()};
}
inline void encode(BufOut& o, const DuplicateReply& r) { o.w64(r.handle.value); }
inline void decode(BufIn& i, DuplicateReply& r) { r.handle = Handle{i.r64()}; }

inline void encode(BufOut& o, const std::vector<InheritedHandle>& handles) {
    o.w32(static_cast<u32>(handles.size()));
    for (const auto& h : handles) {
        encode(o, LookupHandle{Handle{h.handle}});
        encode(o, LookupReply{ObjectId{h.objid}, h.access, h.attributes});
        o.w8(h.kind);
        o.w8(h.con_kind);
        o.wbytes(h.console_sock);
    }
}
inline void decode(BufIn& i, std::vector<InheritedHandle>& handles) {
    u32 count = i.r32();
    constexpr size_t minimum = 8 + 8 + 4 + 4 + 1 + 1 + 4;
    if (!i.ok || count > (i.n - i.at) / minimum) {
        i.ok = false;
        return;
    }
    handles.resize(count);
    for (auto& h : handles) {
        LookupHandle key;
        LookupReply entry;
        decode(i, key);
        decode(i, entry);
        h = {key.handle.value, entry.object.value, entry.access, entry.attributes, i.r8(), i.r8(), i.rbytes()};
        if (!i.ok) break;
    }
}

template<class Request> Request request(BufIn& i, int fd) {
    Request r{};
    decode(i, r);
    i.ok = i.ok && i.at == i.n && fd < 0;
    return r;
}

template<class Reply> BufOut success(const Reply& r) {
    BufOut o;
    o.w32(st::SUCCESS);
    encode(o, r);
    return o;
}

// The sender owns the original notification eventfd; validate the received copy
// without consuming a pending signal or changing the shared file description.
inline bool ready_event(int fd) {
    if (fd < 0) return false;
    char path[48], target[32];
    // A PE's main thread can exit while its RPC workers keep running.
    // /proc/self/fd is no longer accessible after the group leader exits.
    std::snprintf(path, sizeof(path), "/proc/thread-self/fd/%d", fd);
    auto n = ::readlink(path, target, sizeof(target));
    int flags = ::fcntl(fd, F_GETFL);
    return n > 0 && std::string_view(target, n) == "anon_inode:[eventfd]" && flags >= 0 && (flags & O_NONBLOCK);
}

template<class Reply> struct Result {
    NTSTATUS status = st::UNSUCCESSFUL;
    Reply body{};
    int fd = -1;
};

// Consumes fd. Only an exact successful CreateProcess reply transfers it.
template<class Request> Result<typename Request::Reply> response(const std::vector<u8>& bytes, int fd) {
    BufIn i(bytes);
    Result<typename Request::Reply> result;
    auto status = i.r32();
    if (i.ok && status == st::SUCCESS) {
        decode(i, result.body);
        if (i.ok && i.at == i.n && (Request::op == Op::CreateProcess ? ready_event(fd) : fd < 0)) {
            result.status = status;
            result.fd = fd;
            return result;
        }
    }
    if (fd >= 0) ::close(fd);
    result = {};
    if (i.ok && i.at == i.n && !ok(status)) result.status = status;
    return result;
}
}  // namespace nt::wire
