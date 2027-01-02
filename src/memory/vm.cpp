#include "vm.hpp"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <vector>

#include "image.hpp"
#include "kernel_client.hpp"
#include "log.hpp"

namespace nt {

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

// Fixed-address mmap that never silently replaces an existing mapping.
void* map_at(u64 at, u64 size, int prot, int flags, int fd, u64 offset) {
    void* p = mmap(reinterpret_cast<void*>(at), size, prot, flags | MAP_FIXED_NOREPLACE, fd, static_cast<off_t>(offset));
    if (p == MAP_FAILED) return MAP_FAILED;
    if (reinterpret_cast<u64>(p) == at) return p;
    munmap(p, size);
    errno = EEXIST;
    return MAP_FAILED;
}

AddressSpace& AddressSpace::get() {
    static AddressSpace as;
    return as;
}

// PAGE_TARGETS_INVALID (allocate) / PAGE_TARGETS_NO_UPDATE (protect)
// controls CFG metadata, not page access. We don't maintain a CFG bitmap.
static u32 page_access(u32 prot) {
    constexpr u32 targets = 0x40000000;
    return (prot & 0xf0) ? prot & ~targets : prot;
}

bool valid_protection(u32 prot) {
    u32 base = prot & 0xFF;
    return base && !(base & (base - 1)) && !(prot & ~0x7FFu);
}

int host_prot(u32 p) {
    if (p & PAGE_GUARD) return PROT_NONE;
    switch (p & 0xFF) {
        case PAGE_NOACCESS: return PROT_NONE;
        case PAGE_READONLY: return PROT_READ;
        case PAGE_READWRITE:
        case PAGE_WRITECOPY: return PROT_READ | PROT_WRITE;
        case PAGE_EXECUTE: return PROT_EXEC | PROT_READ;
        case PAGE_EXECUTE_READ: return PROT_EXEC | PROT_READ;
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY: return PROT_EXEC | PROT_READ | PROT_WRITE;
    }
    return PROT_NONE;
}

void AddressSpace::init() {
    const u64 stack = reinterpret_cast<u64>(__builtin_frame_address(0));
    // On x86_64 Linux user space is 47 bits; verify a high page can be mapped.
    limit_ = 1ull << 47;
    if (stack >> 46) {
        void* p = map_at(limit_ - 2 * kPage, kPage, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS);
        if (p != MAP_FAILED) munmap(p, kPage);
        else limit_ = 1ull << 46;
    }
    reload_host_ranges();
    LOG_INFO("[vm] user address space limit 0x%llx", static_cast<unsigned long long>(limit_));
}

void AddressSpace::reload_host_ranges() {
    host_.clear();
    FILE* f = std::fopen("/proc/self/maps", "re");
    if (!f) return;
    char line[512];
    while (std::fgets(line, sizeof(line), f)) {
        unsigned long long a, b;
        if (std::sscanf(line, "%llx-%llx", &a, &b) == 2) host_.emplace_back(a, b);
    }
    std::fclose(f);
}

bool AddressSpace::host_overlaps(u64 base, u64 size) const {
    for (auto& [a, b] : host_) {
        if (a < base + size && base < b) return true;
    }
    return false;
}

void AddressSpace::avoid(u64 base, u64 size) {
    reload_host_ranges();
    if (!host_overlaps(base, size)) host_.emplace_back(base, base + size);
}

bool AddressSpace::range_free(u64 base, u64 size) const {
    auto it = regions_.upper_bound(base);
    if (it != regions_.begin()) {
        auto prev = std::prev(it);
        if (prev->second.end > base) return false;
    }
    return it == regions_.end() || it->first >= base + size;
}

u64 AddressSpace::find_free(u64 size, u64 lowest, u64 limit, u64 align, bool top_down) {
    if (align < kAllocationGranularity) align = kAllocationGranularity;
    lowest = std::max(align_up(lowest, align), kAllocationGranularity);
    auto conflict = [&](u64 cand, u64& lo) -> bool {
        auto it = regions_.upper_bound(cand);
        if (it != regions_.begin()) {
            auto prev = std::prev(it);
            if (prev->second.end > cand) {
                lo = prev->second.alloc_base;
                return true;
            }
        }
        if (it != regions_.end() && it->first < cand + size) {
            lo = it->first;
            return true;
        }
        for (auto& [a, b] : host_) {
            if (a < cand + size && cand < b) {
                lo = a;
                return true;
            }
        }
        return false;
    };
    if (!top_down) {
        u64 cand = lowest;
        for (int attempts = 0; attempts < 100000; ++attempts) {
            cand = align_up(cand, align);
            if (cand + size > limit || cand + size < cand) return 0;
            u64 lo;
            if (!conflict(cand, lo)) return cand;
            u64 next = cand;
            auto it = regions_.upper_bound(cand + size - 1);
            if (it != regions_.begin() && std::prev(it)->second.end > cand) next = std::prev(it)->second.end;
            for (auto& [a, b] : host_)
                if (a < cand + size && cand < b) next = std::max(next, b);
            cand = next > cand ? next : cand + align;
        }
        return 0;
    }
    if (limit < size) return 0;
    u64 cand = align_down(limit - size, align);
    for (int attempts = 0; attempts < 100000; ++attempts) {
        if (cand < lowest) return 0;
        u64 lo;
        if (!conflict(cand, lo)) return cand;
        if (lo < size) return 0;
        u64 next = align_down(lo - size, align);
        cand = next < cand ? next : cand - align;
    }
    return 0;
}

void AddressSpace::split_at(u64 addr) {
    auto it = regions_.upper_bound(addr);
    if (it == regions_.begin()) return;
    --it;
    if (it->first == addr || it->second.end <= addr) return;
    Region tail = it->second;
    it->second.end = addr;
    regions_.emplace(addr, tail);
}

void AddressSpace::apply(u64 start, u64 end, u32 state, u32 prot) {
    split_at(start);
    split_at(end);
    for (auto it = regions_.lower_bound(start); it != regions_.end() && it->first < end; ++it) {
        it->second.state = state;
        it->second.prot = prot;
    }
}

static u64 zero_bits_limit(u64 zero_bits, u64 limit) {
    if (!zero_bits) return limit;
    if (zero_bits < 32) return std::min<u64>(limit, (~0ull >> (zero_bits + 32)) + 1);
    u64 l = 1;
    while (l <= zero_bits && l) l <<= 1;
    return std::min<u64>(limit, l);
}

static void* host_reserve(u64 base, u64 size) {
    return map_at(base, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE);
}

AddressSpace::Alloc* AddressSpace::placeholder_at(u64 base, u64 size) {
    auto a = allocs_.find(base);
    return a != allocs_.end() && a->second.placeholder && a->second.size == size ? &a->second : nullptr;
}

// Split regions retain their charge bit. Releasing an uncharged allocation
// (for example one made before assignment) must not return another VAD's quota.
void AddressSpace::release_charge(u64 start, u64 end) {
    u64 bytes = 0;
    for (auto it = regions_.lower_bound(start); it != regions_.end() && it->first < end; ++it) {
        if (!it->second.job_charged) continue;
        bytes += it->second.end - it->first;
        it->second.job_charged = false;
    }
    if (bytes) client().job_memory(bytes, true);
}

void AddressSpace::to_placeholder(u64 start, u64 size) {
    mmap(reinterpret_cast<void*>(start), size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0);
    release_charge(start, start + size);
    regions_.erase(regions_.lower_bound(start), regions_.lower_bound(start + size));
    regions_[start] = Region{start + size, start, PAGE_NOACCESS, MEM_RESERVE, 0, MEM_PRIVATE};
    allocs_[start] = Alloc{size, MEM_PRIVATE, nullptr, 0, true};
}

NTSTATUS AddressSpace::cut_placeholder(u64 start, u64 size) {
    auto it = allocs_.upper_bound(start);
    if (it == allocs_.begin()) return st::MEMORY_NOT_ALLOCATED;
    --it;
    u64 ab = it->first, end = ab + it->second.size;
    if (start >= end) return st::MEMORY_NOT_ALLOCATED;
    if (!size && start == ab) size = end - ab;
    if (it->second.type != MEM_PRIVATE || !size || ((start | size) & (kPage - 1)) || start + size > end)
        return st::UNABLE_TO_FREE_VM;
    if (it->second.placeholder && start == ab && size == end - ab) return st::CONFLICTING_ADDRESSES;
    split_at(start);
    split_at(start + size);
    if (start + size < end) {
        Alloc rest = it->second;
        rest.size = end - start - size;
        allocs_[start + size] = rest;
        for (auto r = regions_.lower_bound(start + size); r != regions_.end() && r->first < end; ++r)
            r->second.alloc_base = start + size;
    }
    if (start > ab) it->second.size = start - ab;
    to_placeholder(start, size);
    return st::SUCCESS;
}

NTSTATUS AddressSpace::join_placeholders(u64 start, u64 size) {
    u64 end = start + size;
    int n = 0;
    for (u64 at = start; at < end; ++n) {
        auto a = allocs_.find(at);
        if (a == allocs_.end() || !a->second.placeholder || at + a->second.size > end) return st::CONFLICTING_ADDRESSES;
        at += a->second.size;
    }
    if (n < 2) return st::CONFLICTING_ADDRESSES;
    allocs_.erase(allocs_.lower_bound(start), allocs_.lower_bound(end));
    to_placeholder(start, size);
    return st::SUCCESS;
}

NTSTATUS AddressSpace::allocate(u64& base, u64& size, u32 type, u32 prot, const VmPlacement& where, bool charge_job) {
    if (!size) return invalid_param(4);
    if (!(type & (MEM_COMMIT | MEM_RESERVE | MEM_RESET))) return invalid_param(5);
    prot = page_access(prot);
    if (!valid_protection(prot)) return st::INVALID_PAGE_PROTECTION;
    if (type & MEM_RESET) return st::SUCCESS;
    std::lock_guard lk(mu_);
    if ((type & MEM_COMMIT) && !base) type |= MEM_RESERVE;
    auto commit_pages = [&](u64 start, u64 length, u64 charge) -> NTSTATUS {
        if (charge) {
            auto status = client().job_memory(charge, false);
            if (!ok(status)) return status;
        }
        if (!mprotect(reinterpret_cast<void*>(start), length, host_prot(prot))) return st::SUCCESS;
        if (charge) client().job_memory(charge, true);
        return st::NO_MEMORY;
    };

    if (type & MEM_REPLACE_PLACEHOLDER) {
        Alloc* there = placeholder_at(base, align_up(size, kPage));
        if (!(type & MEM_RESERVE) || !there) return st::CONFLICTING_ADDRESSES;
        size = there->size;
        if (type & MEM_COMMIT) {
            auto status = commit_pages(base, size, charge_job ? size : 0);
            if (!ok(status)) return status;
        }
        there->placeholder = false;
        bool commit = type & MEM_COMMIT;
        regions_[base] = Region{base + size, base, prot, commit ? MEM_COMMIT : MEM_RESERVE,
                                commit ? prot : 0, MEM_PRIVATE, commit && charge_job};
        return st::SUCCESS;
    }
    if (type & MEM_RESERVE_PLACEHOLDER && (type & MEM_COMMIT || !(type & MEM_RESERVE) || prot != PAGE_NOACCESS))
        return invalid_param(5);

    if (type & MEM_RESERVE) {
        u64 start, len;
        if (base) {
            start = align_down(base, kAllocationGranularity);
            len = align_up(base + size, kPage) - start;
            if (start + len > limit_) return st::INVALID_PARAMETER;
            if (!range_free(start, len)) return st::CONFLICTING_ADDRESSES;
            if (host_reserve(start, len) == MAP_FAILED) return st::CONFLICTING_ADDRESSES;
        } else {
            len = align_up(size, kPage);
            u64 lim = zero_bits_limit(where.zero_bits, limit_ - kAllocationGranularity);
            if (where.highest) lim = std::min(lim, where.highest + 1);
            for (int tries = 0;; ++tries) {
                start = find_free(len, where.lowest, lim, where.alignment, type & MEM_TOP_DOWN);
                if (!start) return st::NO_MEMORY;
                if (host_reserve(start, len) != MAP_FAILED) break;
                if (tries > 8) return st::NO_MEMORY;
                avoid(start, len);
            }
        }
        bool commit = type & MEM_COMMIT;
        if (commit) {
            auto status = commit_pages(start, len, charge_job ? len : 0);
            if (!ok(status)) {
                munmap(reinterpret_cast<void*>(start), len);
                return status;
            }
        }
        regions_[start] = Region{start + len, start, prot, commit ? MEM_COMMIT : MEM_RESERVE,
                                 commit ? prot : 0, MEM_PRIVATE, commit && charge_job};
        allocs_[start] = Alloc{len, MEM_PRIVATE, nullptr, 0, (type & MEM_RESERVE_PLACEHOLDER) != 0};
        base = start;
        size = len;
        return st::SUCCESS;
    }

    // Commit inside an existing reservation.
    if (!base) return invalid_param(2);
    u64 start = align_down(base, kPage);
    u64 end = align_up(base + size, kPage);
    auto it = regions_.upper_bound(start);
    if (it == regions_.begin()) return st::CONFLICTING_ADDRESSES;
    --it;
    if (it->second.end <= start) return st::CONFLICTING_ADDRESSES;
    u64 ab = it->second.alloc_base;
    if (end <= start || end > ab + allocs_.at(ab).size) return st::CONFLICTING_ADDRESSES;
    u64 charge = 0;
    for (auto j = it; j != regions_.end() && j->first < end; ++j) {
        if (j->second.alloc_base != ab) return st::CONFLICTING_ADDRESSES;
        if (charge_job && j->second.type == MEM_PRIVATE && j->second.state == MEM_RESERVE)
            charge += std::min(end, j->second.end) - std::max(start, j->first);
    }
    if (allocs_.at(ab).placeholder) return st::CONFLICTING_ADDRESSES;
    auto status = commit_pages(start, end - start, charge);
    if (!ok(status)) return status;
    if (charge) {
        split_at(start);
        split_at(end);
        for (auto j = regions_.lower_bound(start); j != regions_.end() && j->first < end; ++j)
            if (j->second.state == MEM_RESERVE) j->second.job_charged = true;
    }
    apply(start, end, MEM_COMMIT, prot);
    base = start;
    size = end - start;
    return st::SUCCESS;
}

NTSTATUS AddressSpace::free(u64& base, u64& size, u32 type) {
    std::lock_guard lk(mu_);
    if (type == (MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER)) return cut_placeholder(base, size);
    if (type == (MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS)) return join_placeholders(base, size);
    auto it = regions_.upper_bound(base);
    if (it == regions_.begin()) return st::MEMORY_NOT_ALLOCATED;
    --it;
    if (it->second.end <= base) return st::MEMORY_NOT_ALLOCATED;
    u64 ab = it->second.alloc_base;
    auto& alloc = allocs_.at(ab);

    if (type & MEM_RELEASE) {
        if (alloc.type != MEM_PRIVATE) return st::UNABLE_TO_FREE_VM;
        if (base != ab || (size && size != alloc.size)) {
            return size ? st::UNABLE_TO_FREE_VM : st::FREE_VM_NOT_AT_BASE;
        }
        munmap(reinterpret_cast<void*>(ab), alloc.size);
        size = alloc.size;
        release_charge(ab, ab + alloc.size);
        regions_.erase(regions_.lower_bound(ab), regions_.lower_bound(ab + alloc.size));
        allocs_.erase(ab);
        return st::SUCCESS;
    }
    if (type & MEM_DECOMMIT) {
        u64 start = align_down(base, kPage);
        u64 end = size ? align_up(base + size, kPage) : ab + alloc.size;
        if (end > ab + alloc.size) return st::UNABLE_TO_FREE_VM;
        void* p = reinterpret_cast<void*>(start);
        madvise(p, end - start, MADV_DONTNEED);
        mprotect(p, end - start, PROT_NONE);
        apply(start, end, MEM_RESERVE, 0);
        release_charge(start, end);
        base = start;
        size = end - start;
        return st::SUCCESS;
    }
    return invalid_param(4);
}

NTSTATUS AddressSpace::protect(u64& base, u64& size, u32 prot, u32& old_prot) {
    prot = page_access(prot);
    if (!valid_protection(prot)) return st::INVALID_PAGE_PROTECTION;
    std::lock_guard lk(mu_);
    u64 start = align_down(base, kPage);
    u64 end = align_up(base + size, kPage);
    auto it = regions_.upper_bound(start);
    if (it == regions_.begin()) return st::CONFLICTING_ADDRESSES;
    --it;
    if (it->second.end <= start) return st::CONFLICTING_ADDRESSES;
    u64 ab = it->second.alloc_base;
    old_prot = it->second.prot;
    for (auto j = it; j != regions_.end() && j->first < end; ++j) {
        if (j->second.alloc_base != ab || j->second.state != MEM_COMMIT) return st::NOT_COMMITTED;
    }
    if (mprotect(reinterpret_cast<void*>(start), end - start, host_prot(prot)) != 0) return st::INVALID_PAGE_PROTECTION;
    apply(start, end, MEM_COMMIT, prot);
    base = start;
    size = end - start;
    return st::SUCCESS;
}

bool AddressSpace::query(u64 addr, MemInfo& out) {
    std::lock_guard lk(mu_);
    std::memset(&out, 0, sizeof(out));
    u64 page = align_down(addr, kPage);
    out.BaseAddress = page;
    auto it = regions_.upper_bound(page);
    if (it != regions_.begin() && std::prev(it)->second.end > page) {
        --it;
        const Region& r = it->second;
        out.AllocationBase = r.alloc_base;
        out.AllocationProtect = r.alloc_prot;
        out.State = r.state;
        out.Protect = r.state == MEM_COMMIT ? r.prot : 0;
        out.Type = r.type;
        u64 end = r.end;
        for (auto j = std::next(it); j != regions_.end() && j->first == end; ++j) {
            if (j->second.alloc_base != r.alloc_base || j->second.state != r.state ||
                (r.state == MEM_COMMIT && j->second.prot != r.prot))
                break;
            end = j->second.end;
        }
        out.RegionSize = end - page;
        return true;
    }
    if (page > kHighestUserAddress) return false;
    u64 last = limit_ - kAllocationGranularity;
    if (page >= last) {
        out.AllocationBase = last;
        out.AllocationProtect = PAGE_NOACCESS;
        out.State = MEM_RESERVE;
        out.Type = MEM_PRIVATE;
        out.RegionSize = kHighestUserAddress + 1 - page;
        return true;
    }
    u64 next = it == regions_.end() ? last : it->first;
    out.State = MEM_FREE;
    out.Protect = PAGE_NOACCESS;
    out.RegionSize = next > page ? next - page : kPage;
    return true;
}

NTSTATUS AddressSpace::map_view(u64& base, u64 size, u32 type, u32 prot, int fd, u64 offset, bool shared,
                                std::shared_ptr<SectionImage> section, u64 zero_bits, u64 committed) {
    std::lock_guard lk(mu_);
    u64 len = align_up(size, kPage);
    int flags = (shared ? MAP_SHARED : MAP_PRIVATE) | (fd < 0 ? MAP_ANONYMOUS : 0);
    u64 start = base;
    if (type & MEM_REPLACE_PLACEHOLDER) {
        type &= ~MEM_REPLACE_PLACEHOLDER;
        if (!placeholder_at(start, len)) return st::CONFLICTING_ADDRESSES;
        if (mmap(reinterpret_cast<void*>(start), len, host_prot(prot), flags | MAP_FIXED, fd, offset) == MAP_FAILED)
            return to_placeholder(start, len), st::NO_MEMORY;
    } else if (start) {
        if (start & (kAllocationGranularity - 1)) return st::MAPPED_ALIGNMENT;
        if (!range_free(start, len)) return st::CONFLICTING_ADDRESSES;
        if (map_at(start, len, host_prot(prot), flags, fd, offset) == MAP_FAILED) return st::CONFLICTING_ADDRESSES;
    } else {
        u64 lim = zero_bits_limit(zero_bits, limit_ - kAllocationGranularity);
        for (int tries = 0;; ++tries) {
            start = find_free(len, 0, lim, 0, false);
            if (!start) return st::NO_MEMORY;
            if (map_at(start, len, host_prot(prot), flags, fd, offset) != MAP_FAILED) break;
            if (tries > 8) return st::NO_MEMORY;
            avoid(start, len);
        }
    }
    regions_[start] = Region{start + len, start, prot, MEM_COMMIT, prot, type};
    allocs_[start] = Alloc{len, type, std::move(section), offset};
    if (committed && committed < len) {
        mprotect(reinterpret_cast<void*>(start + committed), len - committed, PROT_NONE);
        apply(start + committed, start + len, MEM_RESERVE, 0);
    }
    base = start;
    return st::SUCCESS;
}

NTSTATUS AddressSpace::unmap_view(u64 base, bool leave_placeholder) {
    std::lock_guard lk(mu_);
    auto it = regions_.upper_bound(base);
    if (it == regions_.begin()) return st::NOT_MAPPED_VIEW;
    --it;
    if (it->second.end <= base) return st::NOT_MAPPED_VIEW;
    u64 ab = it->second.alloc_base;
    auto a = allocs_.find(ab);
    if (a == allocs_.end() || a->second.type == MEM_PRIVATE) return st::NOT_MAPPED_VIEW;
    if (leave_placeholder) return to_placeholder(ab, a->second.size), st::SUCCESS;
    munmap(reinterpret_cast<void*>(ab), a->second.size);
    regions_.erase(regions_.lower_bound(ab), regions_.lower_bound(ab + a->second.size));
    allocs_.erase(a);
    return st::SUCCESS;
}

std::shared_ptr<SectionImage> AddressSpace::section_at(u64 addr) {
    std::lock_guard lk(mu_);
    auto it = regions_.upper_bound(addr);
    if (it == regions_.begin()) return nullptr;
    --it;
    if (it->second.end <= addr) return nullptr;
    auto a = allocs_.find(it->second.alloc_base);
    return a == allocs_.end() ? nullptr : a->second.section;
}

std::vector<std::shared_ptr<SectionImage>> AddressSpace::sections() {
    std::lock_guard lk(mu_);
    std::vector<std::shared_ptr<SectionImage>> out;
    for (auto& [base, a] : allocs_)
        if (a.section) out.push_back(a.section);
    return out;
}

static bool access_ok(u32 prot, bool write) {
    if (prot & PAGE_GUARD) return false;
    switch (prot & 0xFF) {
        case PAGE_READONLY:
        case PAGE_EXECUTE:
        case PAGE_EXECUTE_READ: return !write;
        case PAGE_READWRITE:
        case PAGE_WRITECOPY:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY: return true;
    }
    return false;
}

bool AddressSpace::readable(u64 addr, u64 len) {
    std::lock_guard lk(mu_);
    u64 end = addr + (len ? len : 1);
    if (end < addr) return false;
    auto it = regions_.upper_bound(addr);
    if (it == regions_.begin()) return false;
    --it;
    for (u64 cur = addr; cur < end;) {
        if (it == regions_.end() || it->first > cur || it->second.end <= cur) return false;
        if (it->second.state != MEM_COMMIT || !access_ok(it->second.prot, false)) return false;
        cur = it->second.end;
        ++it;
    }
    return true;
}

bool AddressSpace::writable(u64 addr, u64 len) {
    std::lock_guard lk(mu_);
    u64 end = addr + (len ? len : 1);
    if (end < addr) return false;
    auto it = regions_.upper_bound(addr);
    if (it == regions_.begin()) return false;
    --it;
    for (u64 cur = addr; cur < end;) {
        if (it == regions_.end() || it->first > cur || it->second.end <= cur) return false;
        if (it->second.state != MEM_COMMIT || !access_ok(it->second.prot, true)) return false;
        cur = it->second.end;
        ++it;
    }
    return true;
}

NTSTATUS AddressSpace::guard_fault(u64 addr, u64 stack_alloc, u64& limit) {
    std::lock_guard lk(mu_);
    u64 page = align_down(addr, kPage);
    auto it = regions_.upper_bound(page);
    if (it == regions_.begin()) return st::ACCESS_VIOLATION;
    --it;
    const auto& region = it->second;
    if (region.end <= page || region.state != MEM_COMMIT || !(region.prot & PAGE_GUARD))
        return st::ACCESS_VIOLATION;
    bool stack = region.alloc_base == stack_alloc && page + kPage == limit;
    u32 prot = it->second.prot & ~PAGE_GUARD;
    if (mprotect(reinterpret_cast<void*>(page), kPage, host_prot(prot))) return st::ACCESS_VIOLATION;
    apply(page, page + kPage, MEM_COMMIT, prot);
    if (!stack) return st::GUARD_PAGE_VIOLATION;

    limit = page;
    // Leave the bottom page inaccessible and room for the exception dispatcher.
    bool overflow = page <= stack_alloc + 4 * kPage;
    u64 start = overflow ? stack_alloc + kPage : page - kPage;
    if (start >= page) return st::STACK_OVERFLOW;
    auto below = regions_.upper_bound(start);
    if (below == regions_.begin()) return st::STACK_OVERFLOW;
    --below;
    if (below->second.alloc_base != stack_alloc || below->second.state != MEM_RESERVE || below->second.end < page)
        return st::STACK_OVERFLOW;
    // Reserved pages already have PROT_NONE, just like a fresh guard.
    if (!overflow) {
        apply(start, page, MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD);
        return st::SUCCESS;
    }
    if (!mprotect(reinterpret_cast<void*>(start), page - start, PROT_READ | PROT_WRITE)) {
        apply(start, page, MEM_COMMIT, PAGE_READWRITE);
        limit = start;
    }
    return st::STACK_OVERFLOW;
}

}  // namespace nt
