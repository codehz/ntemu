#include "kernel_client.hpp"

#include <unistd.h>

#include "object.hpp"

namespace nt {

using proto::BufIn;
using proto::BufOut;
using proto::Op;

NameInfo KernelClient::lookup_name(const std::u16string& name) {
    BufOut o;
    o.wstr(name);
    std::vector<u8> rsp;
    call(Op::LookupName, o.b, rsp);
    BufIn in(rsp);
    NameInfo ni;
    ni.status = in.r32();
    if (!ok(ni.status)) return ni;
    ni.objid = in.r64();
    ni.kind = in.r32();
    ni.target = in.rstr();
    ni.aux = in.r32();
    return ni;
}

void KernelClient::release_object(u64 objid) {
    if (!objid) return;
    BufOut o;
    o.w64(objid);
    std::vector<u8> rsp;
    call(Op::ReleaseObject, o.b, rsp);
}

NTSTATUS KernelClient::file_completion(u64 file, u32 cls, u64& port, u64& key) {
    BufOut out;
    out.w64(file);
    out.w32(cls);
    if (cls) {
        out.w64(port);
        out.w64(key);
    }
    std::vector<u8> rsp;
    call(Op::FileCompletion, out.b, rsp);
    BufIn in(rsp);
    auto status = in.r32();
    if (!cls && ok(status)) {
        port = in.r64();
        key = in.r64();
    }
    return status;
}

NTSTATUS KernelClient::object_counts(u64 id, u32& handles, u32& pointers) {
    BufOut o;
    o.w64(id);
    std::vector<u8> rsp;
    call(Op::ObjectCounts, o.b, rsp);
    BufIn in(rsp);
    auto status = in.r32();
    if (ok(status)) {
        handles = in.r32();
        pointers = in.r32();
    }
    return status;
}

std::vector<u64> KernelClient::list_transfers() {
    std::vector<u64> result;
    u64 cursor = 0;
    do {
        BufOut o;
        o.w64(cursor);
        std::vector<u8> rsp;
        call(Op::ListTransfers, o.b, rsp);
        BufIn in(rsp);
        cursor = in.r64();
        while (in.at < in.n && in.ok) result.push_back(in.r64());
    } while (cursor);
    return result;
}

NTSTATUS KernelClient::publish_handle(u64 handle, u64 id, u32 access, u32 attributes, bool update) {
    BufOut o;
    o.w64(handle);
    o.w64(id);
    o.w32(access);
    o.w32(attributes);
    o.w8(update);
    std::vector<u8> rsp;
    call(Op::PublishHandle, o.b, rsp);
    return BufIn(rsp).r32();
}

NTSTATUS KernelClient::duplicate_handle(u64 source_pid, u64 handle, u64 target_pid, u32 attributes,
                                     u32 access, u32 options, u64& result) {
    BufOut o;
    o.w64(source_pid);
    o.w64(handle);
    o.w64(target_pid);
    o.w32(attributes);
    o.w32(access);
    o.w32(options);
    std::vector<u8> rsp;
    call(Op::DuplicateHandle, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS status = in.r32();
    if (ok(status)) result = in.r64();
    return status;
}

NTSTATUS KernelClient::lookup_handle(u64 handle, InheritedHandle& info) {
    BufOut o;
    o.w64(handle);
    std::vector<u8> rsp;
    call(Op::LookupHandle, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS status = in.r32();
    if (ok(status)) {
        info.objid = in.r64();
        info.access = in.r32();
        info.attributes = in.r32();
    }
    return status;
}

NTSTATUS KernelClient::acquire_object(u64 objid) {
    if (!objid) return st::SUCCESS;
    BufOut o;
    o.w64(objid);
    std::vector<u8> rsp;
    call(Op::AcquireObject, o.b, rsp);
    BufIn in(rsp);
    return in.r32();
}

NameInfo KernelClient::create_directory(const std::u16string& name, bool open_if) {
    BufOut o;
    o.wstr(name);
    o.w8(open_if ? 1 : 0);
    std::vector<u8> rsp;
    call(Op::CreateDirectory, o.b, rsp);
    BufIn in(rsp);
    NameInfo ni;
    ni.status = in.r32();
    if (!ok(ni.status)) return ni;
    ni.objid = in.r64();
    ni.kind = static_cast<u32>(ObjType::Directory);
    return ni;
}

std::vector<DirEntry> KernelClient::list_directory(u64 objid, NTSTATUS& status) {
    BufOut o;
    o.w64(objid);
    std::vector<u8> rsp;
    call(Op::ListDirectory, o.b, rsp);
    BufIn in(rsp);
    std::vector<DirEntry> out;
    status = in.r32();
    if (!ok(status)) return out;
    u32 n = in.r32();
    for (u32 i = 0; i < n && in.ok; ++i) {
        DirEntry e;
        e.name = in.rstr();
        e.kind = in.r32();
        out.push_back(std::move(e));
    }
    return out;
}

NameInfo KernelClient::create_port(const std::u16string& name, bool csr, bool open_if, bool acquire) {
    BufOut o;
    o.wstr(name);
    o.w8(csr ? 1 : 0);
    o.w8(open_if ? 1 : 0);
    o.w8(acquire ? 1 : 0);
    std::vector<u8> rsp;
    call(Op::CreatePort, o.b, rsp);
    BufIn in(rsp);
    NameInfo ni;
    ni.status = in.r32();
    if (!ok(ni.status)) return ni;
    ni.objid = in.r64();
    ni.kind = static_cast<u32>(ObjType::Port);
    return ni;
}

DescribeInfo KernelClient::describe_object(u64 objid) {
    BufOut o;
    o.w64(objid);
    std::vector<u8> rsp;
    int fd = -1;
    call(Op::DescribeObject, o.b, rsp, -1, &fd);
    BufIn in(rsp);
    DescribeInfo di;
    di.status = in.r32();
    if (!ok(di.status)) {
        if (fd >= 0) ::close(fd);
        return di;
    }
    di.type = in.r32();
    di.aux = in.r32();
    for (u64& x : di.v) x = in.r64();
    di.s1 = in.rbytes();
    di.u1 = in.rstr();
    di.u2 = in.rstr();
    di.fd = fd;
    return di;
}

}  // namespace nt
