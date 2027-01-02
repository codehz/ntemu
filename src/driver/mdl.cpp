#include "kernel.hpp"
#include <algorithm>
#include <list>
#include <new>
#include <sys/uio.h>
#include <unistd.h>

namespace nt::driver {
namespace {
#define NTAPI __attribute__((ms_abi))
constexpr u64 page_size = 4096;
constexpr u64 page_mask = page_size - 1;
constexpr u64 user_limit = 0x7fffffff0000ull; // MmUserProbeAddress
constexpr u16 mapped = 0x1, locked = 0x2, nonpaged = 0x4, write_operation = 0x80;

// Only IoAllocateMdl descriptors belong here. Neither an IRP's embedded
// descriptor nor the driver's Next links determine allocation ownership.
std::list<Mdl> allocations;

void describe(Mdl& mdl, void* data, u32 size) {
    auto va = reinterpret_cast<u64>(data);
    mdl = {};
    mdl.size = sizeof(Mdl); // Local virtual mappings need no PFN array.
    mdl.start = reinterpret_cast<void*>(va & ~page_mask);
    mdl.offset = va & page_mask;
    mdl.bytes = size;
}

u64 address(const Mdl& mdl) {
    return reinterpret_cast<u64>(mdl.start) + mdl.offset;
}

// The issuing thread retains the captured buffers through completion. Test
// one byte inside each page without dereferencing a possibly bad pointer.
// Writing that same byte back is safe only under this single-thread contract.
void probe(u64 va, u64 bytes, u32 alignment, bool writable) {
    if (!bytes) return;
    require(alignment && !(alignment & (alignment - 1)) && !(va & (alignment - 1)),
            "misaligned buffer probe");
    require(va && va < user_limit && bytes <= user_limit - va, "invalid buffer range");
    auto pid = getpid();
    auto end = va + bytes;
    u8 byte;
    iovec local{&byte, 1};
    for (; va < end; va = (va & ~page_mask) + page_size) {
        iovec remote{reinterpret_cast<void*>(va), 1};
        require(process_vm_readv(pid, &local, 1, &remote, 1, 0) == 1, "buffer read probe failed");
        if (writable)
            require(process_vm_writev(pid, &local, 1, &remote, 1, 0) == 1, "buffer write probe failed");
    }
}

void NTAPI ProbeForWrite(void* data, u64 bytes, u32 alignment) {
    probe(reinterpret_cast<u64>(data), bytes, alignment, true);
}

Mdl* NTAPI IoAllocateMdl(void* data, u32 bytes, u8 secondary, u8 charge_quota, Irp* irp) {
    // Quota belongs to this single trusted driver host, not to a guest token.
    if (!bytes || bytes > UINT32_MAX - page_mask || (secondary && !irp))
        return nullptr;
    Mdl* mdl;
    try {
        mdl = &allocations.emplace_back();
    } catch (const std::bad_alloc&) {
        return nullptr;
    }
    describe(*mdl, data, bytes);
    if (irp) {
        auto** link = &irp->mdl;
        if (secondary) {
            while (*link) link = &(*link)->next;
        }
        *link = mdl;
    }
    return mdl;
}

void NTAPI IoFreeMdl(Mdl* mdl) {
    auto it = std::find_if(allocations.begin(), allocations.end(),
                           [mdl](Mdl& entry) { return &entry == mdl; });
    require(it != allocations.end(), "freeing unknown MDL");
    require(!(mdl->flags & locked), "freeing locked MDL");
    allocations.erase(it); // IoFreeMdl releases only this link, not its successors.
}

void NTAPI MmBuildMdlForNonPagedPool(Mdl* mdl) {
    require(mdl && !(mdl->flags & (locked | nonpaged | mapped)), "invalid nonpaged MDL");
    auto va = address(*mdl);
    probe(va, mdl->bytes, 1, false);
    mdl->mapped = reinterpret_cast<void*>(va);
    mdl->flags |= nonpaged;
}

void NTAPI MmProbeAndLockPages(Mdl* mdl, u8 mode, u32 operation) {
    require(mdl && !(mdl->flags & (locked | nonpaged | mapped)), "invalid MDL lock");
    require(mode <= 1 && operation <= 2, "invalid MDL probe mode or operation");
    // IoWriteAccess and IoModifyAccess both require writable pages.
    probe(address(*mdl), mdl->bytes, 1, operation != 0);
    mdl->process = kernel().thread.process;
    mdl->flags |= locked;
    if (operation) mdl->flags |= write_operation;
}

void* NTAPI MmMapLockedPagesSpecifyCache(Mdl* mdl, u8 mode, u32 cache, void* requested,
                                         u32 bugcheck, u32 /*priority*/) {
    require(mdl && (mdl->flags & (locked | nonpaged)), "mapping unlocked MDL");
    // Only a cached system mapping of the original local storage is available.
    require(!mode, "user MDL mappings unsupported");
    if (cache != 1 || requested) {
        require(!bugcheck, "unsupported MDL mapping");
        return nullptr;
    }
    if (!(mdl->flags & (mapped | nonpaged))) {
        mdl->mapped = reinterpret_cast<void*>(address(*mdl));
        mdl->flags |= mapped;
    }
    return mdl->mapped;
}

void NTAPI MmUnlockPages(Mdl* mdl) {
    require(mdl && (mdl->flags & locked) && !(mdl->flags & nonpaged), "invalid MDL unlock");
    mdl->flags &= ~(locked | mapped | write_operation);
    mdl->mapped = nullptr;
    mdl->process = nullptr;
}
#undef NTAPI
} // namespace

void init_mdl(Mdl& mdl, void* data, u32 size, bool writable) {
    describe(mdl, data, size);
    mdl.flags = locked | mapped | (writable ? write_operation : 0);
    mdl.process = kernel().thread.process;
    mdl.mapped = data;
}

void check_memory() {
    require(allocations.empty(), "driver leaked MDLs");
}

u64 resolve_memory(std::string_view name) {
#define EXPORT(symbol) if (name == #symbol) return reinterpret_cast<u64>(&symbol)
    EXPORT(IoAllocateMdl);
    EXPORT(IoFreeMdl);
    EXPORT(MmBuildMdlForNonPagedPool);
    EXPORT(MmMapLockedPagesSpecifyCache);
    EXPORT(MmProbeAndLockPages);
    EXPORT(MmUnlockPages);
    EXPORT(ProbeForWrite);
#undef EXPORT
    return 0;
}
} // namespace nt::driver
