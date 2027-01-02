#pragma once
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "nt.hpp"

namespace nt {

struct SectionImage;

// MEMORY_BASIC_INFORMATION, 64-bit.
struct MemInfo {
    u64 BaseAddress;
    u64 AllocationBase;
    u32 AllocationProtect;
    u16 PartitionId;
    u16 pad0;
    u64 RegionSize;
    u32 State;
    u32 Protect;
    u32 Type;
    u32 pad1;
};
static_assert(sizeof(MemInfo) == 0x30);

struct VmPlacement {
    u64 zero_bits = 0;
    u64 lowest = 0;
    u64 highest = 0;
    u64 alignment = 0;
};

void* map_at(u64 at, u64 size, int prot, int flags, int fd = -1, u64 offset = 0);
int host_prot(u32 win_prot);
bool valid_protection(u32 prot);

// The Windows view of the process address space. Every range Windows code can see was
// reserved through this class, which keeps Windows' bookkeeping and applies it to the host.
class AddressSpace {
public:
    static AddressSpace& get();

    void init();
    u64 limit() const { return limit_; }
    static constexpr u64 kHighestUserAddress = 0x7FFFFFFEFFFF;
    u64 highest_user_address() const { return kHighestUserAddress; }

    using Placement = VmPlacement;
    // Explicit guest private commits participate in the calling process's jobs.
    NTSTATUS allocate(u64& base, u64& size, u32 type, u32 prot, const VmPlacement& where = VmPlacement(),
                      bool charge_job = false);
    NTSTATUS free(u64& base, u64& size, u32 type);
    NTSTATUS protect(u64& base, u64& size, u32 prot, u32& old_prot);
    bool query(u64 addr, MemInfo& out);

    NTSTATUS map_view(u64& base, u64 size, u32 type, u32 prot, int fd, u64 offset, bool shared,
                      std::shared_ptr<SectionImage> section, u64 zero_bits = 0, u64 committed = 0);
    NTSTATUS unmap_view(u64 base, bool leave_placeholder = false);
    std::shared_ptr<SectionImage> section_at(u64 addr);
    std::vector<std::shared_ptr<SectionImage>> sections();

    bool readable(u64 addr, u64 len);
    bool writable(u64 addr, u64 len);
    NTSTATUS guard_fault(u64 addr, u64 stack_alloc, u64& limit);

private:
    struct Region {
        u64 end;
        u64 alloc_base;
        u32 alloc_prot;
        u32 state;
        u32 prot;
        u32 type;
        bool job_charged = false;
    };
    struct Alloc {
        u64 size;
        u32 type;
        std::shared_ptr<SectionImage> section;
        u64 offset = 0;
        bool placeholder = false;
    };

    void release_charge(u64 start, u64 end);
    Alloc* placeholder_at(u64 base, u64 size);
    void to_placeholder(u64 start, u64 size);
    NTSTATUS cut_placeholder(u64 start, u64 size);
    NTSTATUS join_placeholders(u64 start, u64 size);

    u64 find_free(u64 size, u64 lowest, u64 limit, u64 align, bool top_down);
    bool range_free(u64 base, u64 size) const;
    void split_at(u64 addr);
    void apply(u64 start, u64 end, u32 state, u32 prot);
    void reload_host_ranges();
    void avoid(u64 base, u64 size);
    bool host_overlaps(u64 base, u64 size) const;

    std::mutex mu_;
    u64 limit_ = 1ull << 47;
    std::map<u64, Region> regions_;
    std::map<u64, Alloc> allocs_;
    std::vector<std::pair<u64, u64>> host_;
};

}  // namespace nt
