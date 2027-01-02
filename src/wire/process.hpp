#pragma once
#include <cstring>
#include <optional>
#include <type_traits>
#include "handle.hpp"
#include "logon.hpp"
#include "process_start.hpp"
#include "restrictions_wire.hpp"

namespace nt::wire {
// Outgoing messages borrow variable-length data; incoming messages own it.
template<bool Borrow, class T> using Field = std::conditional_t<Borrow, const T&, T>;

struct ProcessIds {
    Pid pid;
    Tid tid;
    ObjectId proc_obj;
    ObjectId thread_obj;
    u64 auth;
};
inline void encode(BufOut& o, const ProcessIds& r) {
    o.w64(r.pid.value);
    o.w64(r.tid.value);
    o.w64(r.proc_obj.value);
    o.w64(r.thread_obj.value);
    o.w64(r.auth);
}
inline void decode(BufIn& i, ProcessIds& r) {
    r.pid = Pid{i.r64()};
    r.tid = Tid{i.r64()};
    r.proc_obj = ObjectId{i.r64()};
    r.thread_obj = ObjectId{i.r64()};
    r.auth = i.r64();
}

template<bool B = false> struct Console {
    Field<B, std::string> key;
    Handle input;
    Handle output;
    Handle error;
    u32 flags;
    u32 group;
    NewConsole allocation = NewConsole::None;
};
template<bool B> inline void encode(BufOut& o, const Console<B>& r) {
    o.wbytes(r.key);
    o.w64(r.input.value);
    o.w64(r.output.value);
    o.w64(r.error.value);
    o.w32(r.flags);
    o.w32(r.group);
    o.w8(static_cast<u8>(r.allocation));
}
inline void decode(BufIn& i, Console<>& r) {
    r.key = i.rbytes();
    r.input = Handle{i.r64()};
    r.output = Handle{i.r64()};
    r.error = Handle{i.r64()};
    r.flags = i.r32();
    r.group = i.r32();
    r.allocation = static_cast<NewConsole>(i.r8());
    if (r.allocation > NewConsole::Windowed || (r.allocation != NewConsole::None && !r.key.empty())) i.ok = false;
}

inline void encode(BufOut& o, const LogonToken& r) { o.raw(&r, sizeof(r)); }
inline void decode(BufIn& i, LogonToken& r) {
    if (!i.ok || i.n - i.at < sizeof(r)) {
        i.ok = false;
        return;
    }
    std::memcpy(&r, i.p + i.at, sizeof(r));
    i.at += sizeof(r);
}

struct ServiceTokenReply {
    LogonToken logon{};
};
inline void encode(BufOut& o, const ServiceTokenReply& r) { encode(o, r.logon); }
inline void decode(BufIn& i, ServiceTokenReply& r) { decode(i, r.logon); }

struct QueryServiceToken {
    static constexpr Op op = Op::QueryServiceToken;
    using Reply = ServiceTokenReply;
    ObjectId object;
    u32 access;
    u32 request;
};
inline void encode(BufOut& o, const QueryServiceToken& r) {
    o.w64(r.object.value);
    o.w32(r.access);
    o.w32(r.request);
}
inline void decode(BufIn& i, QueryServiceToken& r) {
    r.object = ObjectId{i.r64()};
    r.access = i.r32();
    r.request = i.r32();
}

template<bool B = false> struct NewReply {
    ProcessIds ids;
    Session session;
    Session active;
    Field<B, std::u16string> desktop;
    LogonToken logon{};
};
template<bool B> inline void encode(BufOut& o, const NewReply<B>& r) {
    encode(o, r.ids);
    o.w32(r.session.value);
    o.w32(r.active.value);
    o.wstr(r.desktop);
    encode(o, r.logon);
}
inline void decode(BufIn& i, NewReply<>& r) {
    decode(i, r.ids);
    r.session = Session{i.r32()};
    r.active = Session{i.r32()};
    r.desktop = i.rstr();
    decode(i, r.logon);
}

template<bool B = false> struct NewProcess {
    static constexpr Op op = Op::NewProcess;
    using Reply = NewReply<>;
    HostPid host_pid;
    HostTid host_tid;
    Field<B, std::u16string> image;
    Field<B, std::u16string> cmdline;
};
template<bool B> inline void encode(BufOut& o, const NewProcess<B>& r) {
    o.w64(r.host_pid.value);
    o.w64(r.host_tid.value);
    o.wstr(r.image);
    o.wstr(r.cmdline);
}
inline void decode(BufIn& i, NewProcess<>& r) {
    r.host_pid = HostPid{i.r64()};
    r.host_tid = HostTid{i.r64()};
    r.image = i.rstr();
    r.cmdline = i.rstr();
}

struct CreateReply {
    ProcessIds ids;
    u64 create_time;
    Session session;
};
inline void encode(BufOut& o, const CreateReply& r) {
    encode(o, r.ids);
    o.w64(r.create_time);
    o.w32(r.session.value);
}
inline void decode(BufIn& i, CreateReply& r) {
    decode(i, r.ids);
    r.create_time = i.r64();
    r.session = Session{i.r32()};
}

template<bool B = false> struct CreateProcess {
    static constexpr Op op = Op::CreateProcess;
    using Reply = CreateReply;
    Field<B, std::u16string> image;
    Field<B, std::u16string> cmdline;
    Field<B, std::u16string> cwd;
    Field<B, std::u16string> desktop;
    Field<B, std::u16string> window_title;
    u32 flags;
    Field<B, std::vector<InheritedHandle>> inherited;
    Console<B> console;
    std::optional<ChildFilter> filter;
    DefaultDacl default_dacl{};
    ServicePrimary primary{};
};
template<bool B> inline void encode(BufOut& o, const CreateProcess<B>& r) {
    o.wstr(r.image);
    o.wstr(r.cmdline);
    o.wstr(r.cwd);
    o.wstr(r.desktop);
    o.wstr(r.window_title);
    o.w32(r.flags);
    encode(o, r.inherited);
    encode(o, r.console);
    restrictions_wire::put_dacl(o, r.default_dacl);
    o.w64(r.primary.handle);
    if (r.primary.handle) {
        o.w32(r.primary.privileges);
        o.w32(r.primary.available_privileges);
    }
    o.w8(r.primary.activation ? 2 : r.filter.has_value());
    if (r.primary.activation) o.w32(r.primary.activation);
    if (r.filter) {
        const auto& f = *r.filter;
        o.w32(f.groups);
        o.w32(f.available_groups);
        o.w32(f.privileges);
        o.w32(f.available_privileges);
        o.w32(f.integrity);
        restrictions_wire::put(o, f.restrictions);
        if (f.restrictions.package.active()) for (auto id : f.package_objects) o.w64(id);
    }
}
inline void decode(BufIn& i, CreateProcess<>& r) {
    r.image = i.rstr();
    r.cmdline = i.rstr();
    r.cwd = i.rstr();
    r.desktop = i.rstr();
    r.window_title = i.rstr();
    r.flags = i.r32();
    decode(i, r.inherited);
    decode(i, r.console);
    r.default_dacl = restrictions_wire::get_dacl(i);
    r.primary.handle = i.r64();
    if (r.primary.handle) {
        r.primary.privileges = i.r32();
        r.primary.available_privileges = i.r32();
    }
    auto filtered = i.r8();
    if (filtered && r.primary.handle) { i.ok = false; return; }
    if (!filtered) return;
    if (filtered == 2) {
        r.primary.activation = i.r32();
        if (!r.primary.activation) i.ok = false;
        return;
    }
    auto& f = r.filter.emplace();
    f.groups = i.r32();
    f.available_groups = i.r32();
    f.privileges = i.r32();
    f.available_privileges = i.r32();
    f.integrity = i.r32();
    if (filtered != 1 || !restrictions_wire::get(i, f.restrictions) || !f.restrictions.filtered) i.ok = false;
    if (f.restrictions.package.active()) for (auto& id : f.package_objects) id = i.r64();
}

// The server decides whether the caller is SCM. Leave the optional environment
// fd with the handler for validation and launch, even on decode failure.
template<> inline CreateProcess<> request<CreateProcess<>>(BufIn& i, int) {
    CreateProcess<> r{};
    decode(i, r);
    i.ok = i.ok && i.at == i.n;
    return r;
}

template<bool B = false> struct AttachReply {
    ProcessIds ids;
    Pid parent;
    Session session;
    Session active;
    u64 authentication_id;
    u64 create_time;
    Field<B, std::u16string> image;
    Field<B, std::u16string> cmdline;
    Field<B, std::u16string> cwd;
    Field<B, std::u16string> desktop;
    Field<B, std::u16string> window_title;
    bool suspended;
    Field<B, std::vector<InheritedHandle>> inherited;
    Console<B> console;
    bool local_system;
    bool managed_service;
    u32 account = 0;
    bool has_logon = false;
    LogonToken logon{};
    DefaultDacl default_dacl{};
};
template<bool B> inline void encode(BufOut& o, const AttachReply<B>& r) {
    encode(o, r.ids);
    o.w64(r.parent.value);
    o.w32(r.session.value);
    o.w32(r.active.value);
    o.w64(r.authentication_id);
    o.w64(r.create_time);
    o.wstr(r.image);
    o.wstr(r.cmdline);
    o.wstr(r.cwd);
    o.wstr(r.desktop);
    o.wstr(r.window_title);
    o.w8(r.suspended);
    encode(o, r.inherited);
    encode(o, r.console);
    o.w8(r.local_system);
    o.w8(r.managed_service);
    o.w32(r.account);
    o.w8(r.has_logon ? 1 : 0);
    encode(o, r.logon);
    restrictions_wire::put_dacl(o, r.default_dacl);
}
inline void decode(BufIn& i, AttachReply<>& r) {
    decode(i, r.ids);
    r.parent = Pid{i.r64()};
    r.session = Session{i.r32()};
    r.active = Session{i.r32()};
    r.authentication_id = i.r64();
    r.create_time = i.r64();
    r.image = i.rstr();
    r.cmdline = i.rstr();
    r.cwd = i.rstr();
    r.desktop = i.rstr();
    r.window_title = i.rstr();
    r.suspended = i.r8() != 0;
    decode(i, r.inherited);
    decode(i, r.console);
    r.local_system = i.r8() != 0;
    r.managed_service = i.r8() != 0;
    r.account = i.r32();
    r.has_logon = i.r8() != 0;
    decode(i, r.logon);
    r.default_dacl = restrictions_wire::get_dacl(i);
}

template<bool B = false> struct AttachProcess {
    static constexpr Op op = Op::AttachProcess;
    using Reply = AttachReply<>;
    Pid pid;
    u64 auth;
    HostPid host_pid;
    HostTid host_tid;
    Field<B, std::string> kind;
};
template<bool B> inline void encode(BufOut& o, const AttachProcess<B>& r) {
    o.w64(r.pid.value);
    o.w64(r.auth);
    o.w64(r.host_pid.value);
    o.w64(r.host_tid.value);
    o.wbytes(r.kind);
}
inline void decode(BufIn& i, AttachProcess<>& r) {
    r.pid = Pid{i.r64()};
    r.auth = i.r64();
    r.host_pid = HostPid{i.r64()};
    r.host_tid = HostTid{i.r64()};
    r.kind = i.rbytes();
}

}  // namespace nt::wire
