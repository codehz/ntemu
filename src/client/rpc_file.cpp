#include "kernel_client.hpp"

#include <unistd.h>

#include "object.hpp"
#include "key_security.hpp"
#include "restrictions_wire.hpp"

namespace nt {

using proto::BufIn;
using proto::BufOut;
using proto::Op;

FileInfo KernelClient::open_file(const std::string& host_path, const std::u16string& nt_path, u32 access,
                                 u32 disposition, u32 options, u32 share, u32 file_attributes,
                                 const std::vector<u8>& security) {
    BufOut o;
    o.wbytes(host_path);
    o.wstr(nt_path);
    o.w32(access);
    o.w32(disposition);
    o.w32(options);
    o.w32(share);
    o.w32(file_attributes);
    auto subject = cm::effective_subject();
    o.w32(subject.groups);
    o.w32(subject.privileges);
    o.w32(subject.integrity);
    o.w8(subject.system ? 18 : subject.service_account);
    restrictions_wire::put(o, subject.restrictions);
    restrictions_wire::put_dacl(o, subject.default_dacl);
    if (!security.empty()) o.raw(security.data(), security.size());
    std::span<const u8> rsp;
    int rfd = -1;
    call(Op::OpenFile, o.b, rsp, -1, &rfd);
    BufIn in(rsp);
    FileInfo fi;
    fi.status = in.r32();
    fi.fd = rfd;
    if (!ok(fi.status)) {
        if (rfd >= 0) ::close(rfd);
        fi.fd = -1;
        return fi;
    }
    fi.objid = in.r64();
    fi.info = in.r32();
    fi.granted = in.r32();
    fi.directory = in.r8() != 0;
    fi.delete_pending = in.r8() != 0;
    return fi;
}

static PipeInfo parse_pipe(BufIn& in, int fd) {
    PipeInfo pi;
    pi.status = in.r32();
    pi.fd = fd;
    if (!ok(pi.status)) {
        if (fd >= 0) ::close(fd);
        pi.fd = -1;
        return pi;
    }
    pi.objid = in.r64();
    pi.name = in.rstr();
    pi.message = in.r8();
    return pi;
}

PipeInfo KernelClient::create_pipe(const std::u16string& name, u32 options, bool message, bool read_message,
                                   bool exclusive, u32 limit, i64 timeout) {
    BufOut o;
    o.wstr(name);
    o.w32(options);
    o.w8(message);
    o.w8(read_message);
    o.w8(exclusive);
    o.w32(limit);
    o.w64(timeout);
    std::span<const u8> rsp;
    int rfd = -1;
    call(Op::CreatePipe, o.b, rsp, -1, &rfd);
    BufIn in(rsp);
    return parse_pipe(in, rfd);
}

NTSTATUS KernelClient::wait_pipe(const std::u16string& name, int& fd, i64& timeout) {
    BufOut o;
    o.wstr(name);
    std::span<const u8> rsp;
    call(Op::WaitPipe, o.b, rsp, -1, &fd);
    BufIn in(rsp);
    NTSTATUS status = in.r32();
    if (status == st::PENDING) timeout = in.r64();
    return status;
}

FileInfo KernelClient::open_pipe_directory(const std::u16string& path, u32 disposition, const std::vector<u8>& security) {
    BufOut o;
    o.wstr(path);
    o.w32(disposition);
    restrictions_wire::put_dacl(o, cm::effective_subject().default_dacl);
    if (o.b.size() + security.size() > proto::kMaxPayload) return {st::INVALID_PARAMETER};
    if (!security.empty()) o.raw(security.data(), security.size());
    std::span<const u8> rsp;
    call(Op::OpenPipeDirectory, o.b, rsp);
    BufIn in(rsp);
    FileInfo fi{in.r32()};
    if (ok(fi.status)) {
        fi.objid = in.r64();
        fi.info = in.r32();
    }
    return fi;
}

PipeInfo KernelClient::open_pipe(const std::u16string& name, u32 options) {
    BufOut o;
    o.wstr(name);
    o.w32(options);
    std::span<const u8> rsp;
    int rfd = -1;
    call(Op::OpenPipe, o.b, rsp, -1, &rfd);
    BufIn in(rsp);
    return parse_pipe(in, rfd);
}

NTSTATUS KernelClient::set_pipe_mode(u64 id, bool read_message) {
    BufOut o;
    o.w64(id);
    o.w8(read_message);
    std::span<const u8> rsp;
    call(Op::SetPipeMode, o.b, rsp);
    BufIn in(rsp);
    return in.r32();
}

NTSTATUS KernelClient::listen_pipe(u64 objid, int& fd) {
    BufOut o;
    o.w64(objid);
    std::span<const u8> rsp;
    call(Op::ListenPipe, o.b, rsp, -1, &fd);
    BufIn in(rsp);
    return in.r32();
}

NTSTATUS KernelClient::file_range(u64 id, RangeOp op, u64 start, u64 length, u32 key, u64 ticket, int* wait_fd) {
    BufOut o;
    o.w64(id);
    o.w8(static_cast<u8>(op));
    o.w64(start);
    o.w64(length);
    o.w32(key);
    o.w64(ticket);
    std::span<const u8> rsp;
    call(Op::FileRange, o.b, rsp, -1, wait_fd);
    BufIn in(rsp);
    return in.r32();
}

NTSTATUS KernelClient::set_file_delete(u64 objid, bool pending) {
    BufOut o;
    o.w64(objid);
    o.w8(pending ? 1 : 0);
    std::span<const u8> rsp;
    call(Op::SetFileDelete, o.b, rsp);
    BufIn in(rsp);
    return in.r32();
}

NTSTATUS KernelClient::query_file(u64 objid, bool& delete_pending, std::u16string* name) {
    BufOut o;
    o.w64(objid);
    std::span<const u8> rsp;
    call(Op::QueryFile, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (!ok(s)) return s;
    delete_pending = in.r8() != 0;
    if (name) *name = in.rstr();
    return s;
}

NTSTATUS KernelClient::rename_file(u64 objid, const std::string& new_host_path, const std::u16string& new_nt_path,
                                   bool replace) {
    BufOut o;
    o.w64(objid);
    o.wbytes(new_host_path);
    o.wstr(new_nt_path);
    o.w8(replace);
    auto subject = cm::effective_subject();
    o.w32(subject.groups);
    o.w32(subject.privileges);
    o.w32(subject.integrity);
    o.w8(subject.system ? 18 : subject.service_account);
    restrictions_wire::put(o, subject.restrictions);
    std::span<const u8> rsp;
    call(Op::RenameFile, o.b, rsp);
    BufIn in(rsp);
    return in.r32();
}

}  // namespace nt
