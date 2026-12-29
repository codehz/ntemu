#include "kernel_client.hpp"

#include <unistd.h>

#include "object.hpp"

namespace nt {

using proto::BufIn;
using proto::BufOut;
using proto::Op;

static SectionInfo parse_section(BufIn& in, int fd) {
    SectionInfo si;
    si.status = in.r32();
    si.fd = fd;
    if (!ok(si.status)) {
        if (si.status == st::OBJECT_NAME_NOT_FOUND) si.canonical = in.rstr();
        if (fd >= 0) ::close(fd);
        si.fd = -1;
        return si;
    }
    si.objid = in.r64();
    si.image = in.r8() != 0;
    si.attrs = in.r32();
    si.prot = in.r32();
    si.size = in.r64();
    si.nt_path = in.rstr();
    si.host_path = in.rstr();
    si.canonical = in.rstr();
    return si;
}

SectionInfo KernelClient::create_section(const std::u16string& name, bool image, u32 flags, bool acquire, u32 attrs,
                                         u32 prot, u64 size, const std::u16string& nt_path,
                                         const std::u16string& host_path, int fd) {
    BufOut o;
    o.wstr(name);
    o.w8(image ? 1 : 0);
    o.w32(flags);
    o.w8(acquire ? 1 : 0);
    o.w32(attrs);
    o.w32(prot);
    o.w64(size);
    o.wstr(nt_path);
    o.wstr(host_path);
    std::vector<u8> rsp;
    int rfd = -1;
    call(Op::CreateSection, o.b, rsp, fd, &rfd);
    BufIn in(rsp);
    return parse_section(in, rfd);
}

SectionInfo KernelClient::open_section(const std::u16string& name, u32 flags) {
    BufOut o;
    o.wstr(name);
    o.w32(flags);
    std::vector<u8> rsp;
    int rfd = -1;
    call(Op::OpenSection, o.b, rsp, -1, &rfd);
    BufIn in(rsp);
    return parse_section(in, rfd);
}

NTSTATUS KernelClient::set_theme_hook(u8 command, u32 value, ThemeSizeRule rule) {
    BufOut o;
    o.w8(command);
    if (command >= 7) o.w32(value);
    if (command >= 8) {
        o.w32(rule.states);
        o.w32(rule.min_width);
        o.w32(rule.min_height);
        o.w32(rule.min_dpi);
    }
    std::vector<u8> rsp;
    call(Op::RegisterThemeHook, o.b, rsp);
    return BufIn(rsp).r32();
}

NTSTATUS KernelClient::publish_session_bitmap(const SessionBitmap& info, u32& handle) {
    BufOut o;
    put_bitmap(o, info);
    std::vector<u8> rsp;
    call(Op::PublishSessionBitmap, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS status = in.r32();
    if (ok(status)) handle = in.r32();
    return status;
}

NTSTATUS KernelClient::fetch_session_bitmap(u32 handle, SessionBitmap& info) {
    BufOut o;
    o.w32(handle);
    std::vector<u8> rsp;
    call(Op::FetchSessionBitmap, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS status = in.r32();
    if (ok(status)) info = get_bitmap(in);
    return status;
}

SectionInfo KernelClient::open_section(u64 section_id, u32 bitmap) {
    BufOut o;
    o.w32(bitmap);
    o.w64(section_id);
    std::vector<u8> rsp;
    int fd = -1;
    call(Op::FetchSessionBitmap, o.b, rsp, -1, &fd);
    BufIn in(rsp);
    return parse_section(in, fd);
}

NTSTATUS KernelClient::clear_session_bitmap(u32 handle) {
    BufOut o;
    o.w32(handle);
    std::vector<u8> rsp;
    call(Op::ClearSessionBitmap, o.b, rsp);
    return BufIn(rsp).r32();
}

NTSTATUS KernelClient::extend_section(u64 objid, u64 size) {
    BufOut o;
    o.w64(objid);
    o.w64(size);
    std::vector<u8> rsp;
    call(Op::ExtendSection, o.b, rsp);
    BufIn in(rsp);
    return in.r32();
}

RemoteAllocInfo KernelClient::remote_alloc(u64 proc_obj, u64 base, u64 size, u32 type, u32 prot) {
    BufOut o;
    o.w64(proc_obj);
    o.w64(base);
    o.w64(size);
    o.w32(type);
    o.w32(prot);
    std::vector<u8> rsp;
    call(Op::RemoteAlloc, o.b, rsp);
    BufIn in(rsp);
    RemoteAllocInfo ri;
    ri.status = in.r32();
    if (!ok(ri.status)) return ri;
    ri.base = in.r64();
    ri.size = in.r64();
    return ri;
}

NTSTATUS KernelClient::remote_free(u64 proc_obj, u64 base, u64 size, u32 type) {
    BufOut o;
    o.w64(proc_obj);
    o.w64(base);
    o.w64(size);
    o.w32(type);
    std::vector<u8> rsp;
    call(Op::RemoteFree, o.b, rsp);
    BufIn in(rsp);
    return in.r32();
}

NTSTATUS KernelClient::remote_protect(u64 proc_obj, u64 base, u64 size, u32 prot, u32& old_prot) {
    BufOut o;
    o.w64(proc_obj);
    o.w64(base);
    o.w64(size);
    o.w32(prot);
    std::vector<u8> rsp;
    call(Op::RemoteProtect, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    old_prot = in.r32();
    return s;
}

NTSTATUS KernelClient::remote_query(u64 proc_obj, u64 addr, MemInfo& out) {
    BufOut o;
    o.w64(proc_obj);
    o.w64(addr);
    std::vector<u8> rsp;
    call(Op::RemoteQuery, o.b, rsp);
    BufIn in(rsp);
    NTSTATUS s = in.r32();
    if (!ok(s)) return s;
    out.BaseAddress = in.r64();
    out.AllocationBase = in.r64();
    out.RegionSize = in.r64();
    u32 prot = in.r32();
    out.State = in.r32();
    out.Type = in.r32();
    u32 aprot = in.r32();
    out.AllocationProtect = aprot;
    out.Protect = prot;
    out.PartitionId = 0;
    out.pad0 = 0;
    out.pad1 = 0;
    return st::SUCCESS;
}

}  // namespace nt
