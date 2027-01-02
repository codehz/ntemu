// Virtual memory services.
#include "image.hpp"
#include <sys/mman.h>
#include <sys/uio.h>
#include <cerrno>
#include <unistd.h>
#include "kernel_client.hpp"
#include <cstring>

#include "fs.hpp"
#include "log.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {

static bool is_self(u64 h) {
    if (h == kCurrentProcess) return true;
    auto o = handles().get(h);
    return o && o.get() == &process();
}

static std::shared_ptr<Process> target_process(u64 h, bool& self) {
    self = false;
    if (h == kCurrentProcess) {
        self = true;
        return process_ref();
    }
    auto o = handles().get(h);
    if (!o || o->type != ObjType::Process) return nullptr;
    if (o.get() == &process()) {
        self = true;
        return process_ref();
    }
    return std::static_pointer_cast<Process>(o);
}

static bool in_job() {
    return t_self && t_self->suspend_gate && __atomic_load_n(&t_self->suspend_gate->in_job, __ATOMIC_ACQUIRE);
}

NTSYS(NtAllocateVirtualMemory) {
    bool self = false;
    auto p = target_process(c.arg(0), self);
    u64* base = out_ptr<u64>(c.arg(1));
    u64* size = out_ptr<u64>(c.arg(3));
    if (!base || !size) return st::ACCESS_VIOLATION;
    if (!p) return st::INVALID_HANDLE;
    u64 b = *base, s = *size;
    if (self) {
        VmPlacement where;
        where.zero_bits = c.arg(2);
        NTSTATUS r = AddressSpace::get().allocate(b, s, c.arg32(4), c.arg32(5), where, in_job());
        if (nt::ok(r)) {
            *base = b;
            *size = s;
        }
        LOG_TRACE("[vm] allocate self base %llx size %llx type %x prot %x -> %x", (unsigned long long)*base,
                  (unsigned long long)*size, c.arg32(4), c.arg32(5), r);
        return r;
    }
    if (!p->server_obj) return st::INVALID_HANDLE;
    auto ri = client().remote_alloc(p->server_obj, b, s, c.arg32(4), c.arg32(5));
    if (nt::ok(ri.status)) {
        *base = ri.base;
        *size = ri.size;
    }
    LOG_TRACE("[vm] allocate pid %llu base %llx size %llx -> %x (%llx, %llx)", (unsigned long long)p->pid,
              (unsigned long long)b, (unsigned long long)s, ri.status, (unsigned long long)ri.base,
              (unsigned long long)ri.size);
    return ri.status;
}

NTSYS(NtAllocateVirtualMemoryEx) {
    bool self = false;
    auto p = target_process(c.arg(0), self);
    u64* base = out_ptr<u64>(c.arg(1));
    u64* size = out_ptr<u64>(c.arg(2));
    if (!base || !size) return st::ACCESS_VIOLATION;
    if (!p) return st::INVALID_HANDLE;
    u64 b = *base, s = *size;
    if (self) {
        VmPlacement where;
        u64 ext = c.arg(5);
        u32 next = c.arg32(6);
        for (u32 i = 0; ext && i < next; ++i) {
            u64 type = *gp<u64>(ext + 16ull * i) & 0xFF;
            u64 val = *gp<u64>(ext + 16ull * i + 8);
            if (type == 1 && val) {  // MemExtendedParameterAddressRequirements
                where.lowest = *gp<u64>(val);
                where.highest = *gp<u64>(val + 8);
                where.alignment = *gp<u64>(val + 16);
            }
        }
        NTSTATUS r = AddressSpace::get().allocate(b, s, c.arg32(3), c.arg32(4), where, in_job());
        if (nt::ok(r)) {
            *base = b;
            *size = s;
        }
        return r;
    }
    if (!p->server_obj) return st::INVALID_HANDLE;
    auto ri = client().remote_alloc(p->server_obj, b, s, c.arg32(3), c.arg32(4));
    if (nt::ok(ri.status)) {
        *base = ri.base;
        *size = ri.size;
    }
    return ri.status;
}

NTSYS(NtFreeVirtualMemory) {
    bool self = false;
    auto p = target_process(c.arg(0), self);
    u64* base = out_ptr<u64>(c.arg(1));
    u64* size = out_ptr<u64>(c.arg(2));
    if (!base || !size) return st::ACCESS_VIOLATION;
    if (!p) return st::INVALID_HANDLE;
    u64 b = *base, s = *size;
    NTSTATUS r;
    // A receiver can release a buffer allocated by another process. The
    // broker tracks those blocks; the arena itself is one permanent VAD.
    if (self && b - p->arena_base >= p->arena_size) {
        r = AddressSpace::get().free(b, s, c.arg32(3));
        if (nt::ok(r)) {
            *base = b;
            *size = s;
        }
    } else {
        if (!p->server_obj) return st::INVALID_HANDLE;
        r = client().remote_free(p->server_obj, b, s, c.arg32(3));
    }
    LOG_TRACE("[vm] free %s base %llx size %llx type %x -> %x", self ? "self" : "remote",
              (unsigned long long)b, (unsigned long long)s, c.arg32(3), r);
    return r;
}

NTSYS(NtProtectVirtualMemory) {
    bool self = false;
    auto p = target_process(c.arg(0), self);
    u64* base = out_ptr<u64>(c.arg(1));
    u64* size = out_ptr<u64>(c.arg(2));
    u32* old = out_ptr<u32>(c.arg(4));
    if (!base || !size || !old) return st::ACCESS_VIOLATION;
    if (!p) return st::INVALID_HANDLE;
    u64 b = *base, s = *size;
    u32 o = 0;
    NTSTATUS r;
    if (self) {
        r = AddressSpace::get().protect(b, s, c.arg32(3), o);
        if (nt::ok(r)) {
            *base = b;
            *size = s;
            *old = o;
        }
    } else {
        if (!p->server_obj) return st::INVALID_HANDLE;
        r = client().remote_protect(p->server_obj, b, s, c.arg32(3), o);
        if (nt::ok(r)) *old = o;
    }
    LOG_TRACE("[vm] protect %s %llx+%llx new %x old %x -> %x", self ? "self" : "remote",
              (unsigned long long)b, (unsigned long long)s, c.arg32(3), o, r);
    return r;
}

NTSYS(NtQueryVirtualMemory) {
    bool self = false;
    auto p = target_process(c.arg(0), self);
    if (!p) return st::INVALID_HANDLE;
    u64 addr = c.arg(1);
    u32 cls = c.arg32(2);
    u64 buf = c.arg(3), len = c.arg32(4);
    u64* ret = out_ptr<u64>(c.arg(5));
    if (!self) {
        if (cls != 0 && cls != 8) return st::NOT_SUPPORTED;
        if (!p->server_obj) return st::INVALID_HANDLE;
        MemInfo mi{};
        NTSTATUS rs = client().remote_query(p->server_obj, addr, mi);
        if (!nt::ok(rs)) return rs;
        if (len < sizeof(MemInfo)) {
            if (ret) *ret = sizeof(MemInfo);
            return st::INFO_LENGTH_MISMATCH;
        }
        std::memcpy(gp<void>(buf), &mi, sizeof(mi));
        if (ret) *ret = sizeof(mi);
        return st::SUCCESS;
    }
    auto& as = AddressSpace::get();
    switch (cls) {
        case 0:
        case 8: {  // MemoryBasicInformation
            if (len < sizeof(MemInfo)) return st::INFO_LENGTH_MISMATCH;
            MemInfo mi;
            if (!as.query(addr, mi)) return st::INVALID_PARAMETER;
            std::memcpy(gp<void>(buf), &mi, sizeof(mi));
            if (ret) *ret = sizeof(mi);
            return st::SUCCESS;
        }
        case 2: {  // MemoryMappedFilenameInformation
            auto sec = as.section_at(addr);
            if (!sec || sec->nt_path.empty()) return st::INVALID_ADDRESS;
            std::u16string name = device_path(sec->nt_path);
            u64 need = sizeof(UnicodeString) + name.size() * 2 + 2;
            if (ret) *ret = need;
            if (len < need) return st::BUFFER_OVERFLOW;
            auto* us = gp<UnicodeString>(buf);
            us->Length = static_cast<u16>(name.size() * 2);
            us->MaximumLength = static_cast<u16>(name.size() * 2 + 2);
            us->Buffer = buf + sizeof(UnicodeString);
            std::memcpy(gp<void>(us->Buffer), name.data(), name.size() * 2);
            *gp<char16_t>(us->Buffer + name.size() * 2) = 0;
            return st::SUCCESS;
        }
        case 3: {  // MemoryRegionInformation
            if (len < 0x20) return st::INFO_LENGTH_MISMATCH;
            MemInfo mi;
            if (!as.query(addr, mi) || mi.State == MEM_FREE) return st::INVALID_ADDRESS;
            std::memset(gp<void>(buf), 0, 0x20);
            *gp<u64>(buf) = mi.AllocationBase;
            *gp<u32>(buf + 8) = mi.AllocationProtect;
            *gp<u32>(buf + 12) = mi.Type == MEM_PRIVATE ? 1 : mi.Type == MEM_MAPPED ? 2 : 4;
            u64 size = 0;
            for (u64 a = mi.AllocationBase;;) {
                MemInfo r;
                if (!as.query(a, r) || r.AllocationBase != mi.AllocationBase) break;
                size += r.RegionSize;
                a += r.RegionSize;
            }
            *gp<u64>(buf + 16) = size;
            *gp<u64>(buf + 24) = size;
            if (ret) *ret = 0x20;
            return st::SUCCESS;
        }
        case 4: {  // MemoryWorkingSetExInformation
            for (u64 at = buf; at + 16 <= buf + len; at += 16) {
                MemInfo mi;
                u64 attrs = 0;
                if (as.query(*gp<u64>(at), mi) && mi.State == MEM_COMMIT)
                    attrs = 1 | (static_cast<u64>(mi.Protect & 0x7FF) << 4) | (mi.Type != MEM_PRIVATE ? (1ull << 15) : 0);
                *gp<u64>(at + 8) = attrs;
            }
            if (ret) *ret = len;
            return st::SUCCESS;
        }
        case 6: {  // MemoryImageInformation
            if (len < 0x18) return st::INFO_LENGTH_MISMATCH;
            auto sec = as.section_at(addr);
            if (!sec || !sec->image) return st::INVALID_ADDRESS;
            MemInfo mi;
            as.query(addr, mi);
            *gp<u64>(buf) = mi.AllocationBase;
            *gp<u64>(buf + 8) = sec->img.size_of_image;
            *gp<u32>(buf + 16) = 0;
            *gp<u32>(buf + 20) = 0;
            if (ret) *ret = 0x18;
            return st::SUCCESS;
        }
        case 14: {  // MemoryImageExtensionInformation
            if (len < 0x18) return st::INFO_LENGTH_MISMATCH;
            *gp<u32>(buf + 4) = 0;
            *gp<u64>(buf + 8) = 0;
            *gp<u64>(buf + 16) = 0;
            if (ret) *ret = 0x18;
            return st::SUCCESS;
        }
    }
    LOG_INFO("[vm] NtQueryVirtualMemory class %u not supported", cls);
    return st::INVALID_INFO_CLASS;
}

NTSYS(NtFlushVirtualMemory) {
    if (!is_self(c.arg(0))) return st::NOT_SUPPORTED;
    u64* base = out_ptr<u64>(c.arg(1));
    u64* size = out_ptr<u64>(c.arg(2));
    if (!base || !size) return st::ACCESS_VIOLATION;
    u64 b = align_down(*base, 0x1000), e = align_up(*base + *size, 0x1000);
    MemInfo mi;
    if (!AddressSpace::get().query(b, mi) || mi.Type != MEM_MAPPED || mi.State != MEM_COMMIT) return st::NOT_MAPPED_VIEW;
    u64 end = mi.BaseAddress + mi.RegionSize;
    if (!*size || e > end) e = end;
    *base = b;
    *size = e - b;
    put_iosb(c.arg(3), st::SUCCESS, 0);
    return st::SUCCESS;
}

NTSYS(NtFlushInstructionCache) {
    u64 a = c.arg(1), n = c.arg(2);
    if (is_self(c.arg(0)) && a && n && AddressSpace::get().readable(a, n)) __builtin___clear_cache(gp<char>(a), gp<char>(a + n));
    return st::SUCCESS;
}

static NTSTATUS do_read_vm(u64 ph, u64 base, u64 buf, u64 n, u64 out_ptr) {
    bool self = false;
    auto p = target_process(ph, self);
    if (!p || !p->server_obj) return st::INVALID_HANDLE;
    if (self) {
        if (n && !AddressSpace::get().readable(base, n)) {
            if (out_ptr) *gp<u64>(out_ptr) = 0;
            return st::PARTIAL_COPY;
        }
        if (n && !AddressSpace::get().writable(buf, n)) return st::ACCESS_VIOLATION;
        if (n) std::memcpy(gp<void>(buf), gp<void>(base), n);
        if (out_ptr) *gp<u64>(out_ptr) = n;
        return st::SUCCESS;
    }
    if (!p->host_pid) return st::PARTIAL_COPY;
    if (n && !AddressSpace::get().writable(buf, n)) return st::ACCESS_VIOLATION;
    if (n == 0) {
        if (out_ptr) *gp<u64>(out_ptr) = 0;
        return st::SUCCESS;
    }
    iovec local{gp<void>(buf), static_cast<size_t>(n)};
    iovec remote{gp<void>(base), static_cast<size_t>(n)};
    ssize_t rv = ::process_vm_readv(static_cast<pid_t>(p->host_pid), &local, 1, &remote, 1, 0);
    if (rv < 0) {
        if (out_ptr) *gp<u64>(out_ptr) = 0;
        return st::PARTIAL_COPY;
    }
    if (out_ptr) *gp<u64>(out_ptr) = static_cast<u64>(rv);
    return rv == static_cast<ssize_t>(n) ? st::SUCCESS : st::PARTIAL_COPY;
}

static NTSTATUS do_write_vm(u64 ph, u64 base, u64 buf, u64 n, u64 out_ptr) {
    bool self = false;
    auto p = target_process(ph, self);
    if (!p || !p->server_obj) return st::INVALID_HANDLE;
    if (self) {
        if (n && !AddressSpace::get().writable(base, n)) {
            if (out_ptr) *gp<u64>(out_ptr) = 0;
            return st::PARTIAL_COPY;
        }
        if (n && !AddressSpace::get().readable(buf, n)) return st::ACCESS_VIOLATION;
        if (n) std::memcpy(gp<void>(base), gp<void>(buf), n);
        if (out_ptr) *gp<u64>(out_ptr) = n;
        return st::SUCCESS;
    }
    if (!p->host_pid) return st::PARTIAL_COPY;
    if (n && !AddressSpace::get().readable(buf, n)) return st::ACCESS_VIOLATION;
    if (n == 0) {
        if (out_ptr) *gp<u64>(out_ptr) = 0;
        return st::SUCCESS;
    }
    iovec local{gp<void>(buf), static_cast<size_t>(n)};
    iovec remote{gp<void>(base), static_cast<size_t>(n)};
    ssize_t rv = ::process_vm_writev(static_cast<pid_t>(p->host_pid), &local, 1, &remote, 1, 0);
    if (rv < 0) {
        if (out_ptr) *gp<u64>(out_ptr) = 0;
        return st::PARTIAL_COPY;
    }
    if (out_ptr) *gp<u64>(out_ptr) = static_cast<u64>(rv);
    return rv == static_cast<ssize_t>(n) ? st::SUCCESS : st::PARTIAL_COPY;
}

NTSYS(NtReadVirtualMemory) {
    return do_read_vm(c.arg(0), c.arg(1), c.arg(2), c.arg(3), c.arg(4));
}

NTSYS(NtReadVirtualMemoryEx) {
    return do_read_vm(c.arg(0), c.arg(1), c.arg(2), c.arg(3), c.arg(4));
}

NTSYS(NtWriteVirtualMemory) {
    return do_write_vm(c.arg(0), c.arg(1), c.arg(2), c.arg(3), c.arg(4));
}

NTSYS(NtGetWriteWatch) {
    u64 base = c.arg(2) & ~4095ull, count = (c.arg(3) + 4095) / 4096;
    if (!c.arg(4) || !c.arg(5)) return st::INVALID_PARAMETER;
    count = std::min<u64>(count, *gp<u64>(c.arg(5)));
    for (u64 i = 0; i < count; ++i) gp<u64>(c.arg(4))[i] = base + i * 4096;
    *gp<u64>(c.arg(5)) = count;
    if (c.arg(6)) *gp<u32>(c.arg(6)) = 4096;
    return st::SUCCESS;
}
NTSYS(NtResetWriteWatch) { return st::SUCCESS; }
NTSYS(NtLockVirtualMemory) { return st::SUCCESS; }
NTSYS(NtUnlockVirtualMemory) { return st::SUCCESS; }
NTSYS(NtSetInformationVirtualMemory) { return st::SUCCESS; }

}  // namespace nt
