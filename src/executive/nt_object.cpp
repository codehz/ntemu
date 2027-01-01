// Object handle duplication and generic object queries.
#include <algorithm>
#include <cstring>
#include <string>

#include "cm_rpc.hpp"
#include "fs.hpp"
#include "kernel_client.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {

namespace {

static NTSTATUS duplicate_endpoint(u64 h, u64& pid) {
    if (h == kCurrentProcess) {
        pid = process().pid;
        return st::SUCCESS;
    }
    HandleEntry e;
    if (!handles().entry(h, e)) return st::INVALID_HANDLE;
    if (e.obj->type != ObjType::Process) return st::OBJECT_TYPE_MISMATCH;
    if (!(e.access & (0x40u | 0x10000000u))) return st::ACCESS_DENIED;
    pid = static_cast<Process&>(*e.obj).pid;
    return st::SUCCESS;
}

static std::u16string object_name(const Object* obj) {
    if (!obj->name.empty()) return obj->name;
    if (obj->type == ObjType::File) {
        const auto* f = static_cast<const File*>(obj);
        return f->dev == File::Dev::Disk ? device_path(f->nt_path) : f->nt_path;
    }
    return std::u16string();
}

static NTSTATUS query_basic(u64 h, const HandleEntry& e, u64 buf, u32 len, u32* ret) {
    constexpr u32 need = 0x38;
    if (ret) *ret = need;
    if (len < need) return st::INFO_LENGTH_MISMATCH;
    if (!buf || !AddressSpace::get().writable(buf, need)) return st::ACCESS_VIOLATION;
    u32 refs = 0, pointers = 0;
    if (transferable(*e.obj)) {
        auto status = client().object_counts(e.obj->server_obj, refs, pointers);
        if (!ok(status)) return status;
    } else {
        handles().local_counts(e.obj, refs, pointers);
    }
    struct Basic {
        u32 Attributes, GrantedAccess, HandleCount, PointerCount, Reserved[10];
    } b{e.attributes, e.access, refs, pointers, {}};
    static_assert(sizeof(Basic) == need);
    std::memcpy(gp<void>(buf), &b, need);
    (void)h;
    return st::SUCCESS;
}

static NTSTATUS query_name(const Object* obj, u64 buf, u32 len, u32* ret) {
    std::u16string name;
    if (obj->type == ObjType::Key) {
        cm::Request request;
        request.op = cm::Command::QueryKey;
        request.key = obj->server_obj;
        cm::Reply reply;
        NTSTATUS status = cm::call(request, reply);
        if (!ok(status)) return status;
        name = std::move(reply.key.path);
    } else {
        name = object_name(obj);
    }
    u32 bytes = static_cast<u32>(name.size() * 2);
    u32 need = sizeof(UnicodeString) + bytes + 2;
    if (ret) *ret = need;
    if (len < need) return st::INFO_LENGTH_MISMATCH;
    if (!buf || !AddressSpace::get().writable(buf, need)) return st::ACCESS_VIOLATION;
    std::memset(gp<void>(buf), 0, need);
    auto* us = gp<UnicodeString>(buf);
    us->Length = static_cast<u16>(bytes);
    us->MaximumLength = static_cast<u16>(bytes + 2);
    us->Buffer = buf + sizeof(UnicodeString);
    if (bytes) std::memcpy(gp<void>(us->Buffer), name.data(), bytes);
    return st::SUCCESS;
}

static NTSTATUS query_type(const Object* obj, u64 buf, u32 len, u32* ret) {
    std::u16string name = widen(type_name(obj->type));
    constexpr u32 fixed = 0x68;
    u32 bytes = static_cast<u32>(name.size() * 2);
    u32 need = fixed + bytes + 2;
    if (ret) *ret = need;
    if (len < need) return st::INFO_LENGTH_MISMATCH;
    if (!buf || !AddressSpace::get().writable(buf, need)) return st::ACCESS_VIOLATION;
    std::memset(gp<void>(buf), 0, need);
    auto* us = gp<UnicodeString>(buf);
    us->Length = static_cast<u16>(bytes);
    us->MaximumLength = static_cast<u16>(bytes + 2);
    us->Buffer = buf + fixed;
    if (bytes) std::memcpy(gp<void>(us->Buffer), name.data(), bytes);
    return st::SUCCESS;
}

}  // namespace

NTSYS(NtDuplicateObject) {
    u64 source_process = c.arg(0);
    u64 source_handle = c.arg(1);
    u64 target_process = c.arg(2);
    u64 target_out = c.arg(3);
    u32 desired_access = c.arg32(4);
    u32 handle_attributes = c.arg32(5);
    u32 options = c.arg32(6);
    constexpr u32 kCloseSource = 0x1, kSameAccess = 0x2, kSameAttributes = 0x4, kNoUpgrade = 0x8;

    u64 src, dst;
    auto status = duplicate_endpoint(source_process, src);
    if (!ok(status)) return status;
    status = duplicate_endpoint(target_process, dst);
    if (!ok(status)) return status;
    if (options & ~(kCloseSource | kSameAccess | kSameAttributes | kNoUpgrade)) return st::NOT_SUPPORTED;
    if (src != process().pid || dst != process().pid) {
        if (!target_out) return st::NOT_SUPPORTED;
        if (!AddressSpace::get().writable(target_out, 8)) return st::ACCESS_VIOLATION;
        return client().duplicate_handle(src, source_handle & ~3ull, dst, handle_attributes,
                                         desired_access, options, *gp<u64>(target_out));
    }
    // A real target process handle can stage a duplicate for another process to take
    // with DUPLICATE_CLOSE_SOURCE. Keep it server-owned until the first local use.
    if (target_process != kCurrentProcess && target_out && !(options & kCloseSource)) {
        auto obj = handles().get(source_handle);
        if (obj && transferable(*obj)) {
            if (!AddressSpace::get().writable(target_out, 8)) return st::ACCESS_VIOLATION;
            return client().duplicate_handle(process().pid, source_handle & ~3ull, process().pid,
                                           handle_attributes, desired_access, options, *gp<u64>(target_out));
        }
    }

    std::shared_ptr<Object> obj;
    HandleEntry source;
    bool source_real_handle = false;
    if (handles().entry(source_handle, source) && source.obj) {
        obj = source.obj;
        source_real_handle = true;
    } else if (source_handle == kCurrentProcess) {
        obj = process_ref();
        source.access = 0x1fffff; // The current-process pseudo handle carries PROCESS_ALL_ACCESS.
    } else if (source_handle == kCurrentThread) {
        obj = thread_ref();
    }
    if (!obj) return st::INVALID_HANDLE;

    bool close_source = (options & kCloseSource) != 0;
    if (close_source && (source.attributes & 1)) return 0xc0000235;
    if (options & kSameAttributes) handle_attributes = source.attributes;
    u32 access = (options & kSameAccess) && (source_real_handle || source_handle == kCurrentProcess)
        ? source.access : desired_access;
    if ((options & kNoUpgrade) && (!source_real_handle || (access & ~source.access))) return st::ACCESS_DENIED;
    if (!(options & kSameAccess) && !duplicate_access(obj->type, source.access, access)) {
        if (obj->type == ObjType::Process && access == 0x100000) {
            // A local wait-only duplicate can get a fresh process grant.
            // Reopen by PID, but never accept a reused PID or NO_UPGRADE.
            auto fresh = client().open_process(static_cast<Process&>(*obj).pid);
            if (!ok(fresh.status)) return fresh.status;
            client().release_object(fresh.objid);
            if (fresh.objid != obj->server_obj) return st::ACCESS_DENIED;
        } else {
            if (obj->type != ObjType::Directory) return st::ACCESS_DENIED;
            status = client().check_object_access(obj->server_obj, desired_access, access);
            if (!ok(status)) return status;
        }
    }
    if (target_out && !AddressSpace::get().writable(target_out, 8)) return st::ACCESS_VIOLATION;

    if (target_out) {
        if (obj->server_obj) {
            NTSTATUS as = client().acquire_object(obj->server_obj);
            if (!nt::ok(as)) return as;
        }
        *gp<u64>(target_out) = handles().insert(obj, access, handle_attributes);
    }
    if (close_source && source_real_handle) {
        u64 id = 0;
        auto status = handles().close(source_handle, id);
        if (!ok(status)) return status;
        if (id) client().release_object(id);
    }
    return st::SUCCESS;
}

NTSYS(NtSetInformationObject) {
    if (c.arg32(1) != 4) return st::INVALID_INFO_CLASS;
    if (c.arg32(3) != 2) return st::INFO_LENGTH_MISMATCH;
    if (!AddressSpace::get().readable(c.arg(2), 2)) return st::ACCESS_VIOLATION;
    auto flags = gp<const u8>(c.arg(2));
    return handles().set_flags(c.arg(0), flags[0], flags[1]);
}

NTSYS(NtQueryObject) {
    u64 h = c.arg(0);
    u32 cls = c.arg32(1);
    u64 buf = c.arg(2);
    u32 len = c.arg32(3);
    u64 ret_ptr = c.arg(4);
    HandleEntry e;
    if (!handles().entry(h, e) || !e.obj) return st::INVALID_HANDLE;
    u32 ret = 0;
    NTSTATUS s = st::INVALID_INFO_CLASS;
    switch (cls) {
        case 0:  // ObjectBasicInformation
            s = query_basic(h, e, buf, len, &ret);
            break;
        case 1:  // ObjectNameInformation
            s = query_name(e.obj.get(), buf, len, &ret);
            break;
        case 2:  // ObjectTypeInformation
            s = query_type(e.obj.get(), buf, len, &ret);
            break;
        case 4: {  // ObjectHandleFlagInformation
            ret = 2;
            if (len < 2) {
                s = st::INFO_LENGTH_MISMATCH;
            } else if (!buf || !AddressSpace::get().writable(buf, 2)) {
                s = st::ACCESS_VIOLATION;
            } else {
                gp<u8>(buf)[0] = (e.attributes & OBJ_INHERIT) ? 1 : 0;
                gp<u8>(buf)[1] = e.attributes & 1;
                s = st::SUCCESS;
            }
            break;
        }
        default:
            break;
    }
    if (ret_ptr && AddressSpace::get().writable(ret_ptr, 4)) *gp<u32>(ret_ptr) = ret;
    return s;
}

}  // namespace nt
