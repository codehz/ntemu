// System information, time, locale, NLS and the object directory.
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>

#include "boot.hpp"
#include "fs.hpp"
#include "kernel.hpp"
#include "log.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {

template <typename T>
static NTSTATUS put_fixed(u64 buf, u32 len, u32* ret, const T& v) {
    if (ret) *ret = sizeof(T);
    if (len < sizeof(T)) return st::INFO_LENGTH_MISMATCH;
    std::memcpy(gp<void>(buf), &v, sizeof(T));
    return st::SUCCESS;
}

struct SystemBasicInformation {
    u32 Reserved, TimerResolution, PageSize, NumberOfPhysicalPages, LowestPhysicalPageNumber,
        HighestPhysicalPageNumber, AllocationGranularity, pad;
    u64 MinimumUserModeAddress, MaximumUserModeAddress, ActiveProcessorsAffinityMask;
    u8 NumberOfProcessors;
    u8 pad2[7];
};
static_assert(sizeof(SystemBasicInformation) == 0x40);

static SystemBasicInformation basic_info() {
    SystemBasicInformation b{};
    b.TimerResolution = 156250;
    b.PageSize = 4096;
    u64 pages = static_cast<u64>(sysconf(_SC_PHYS_PAGES)) * (sysconf(_SC_PAGESIZE) / 4096);
    b.NumberOfPhysicalPages = static_cast<u32>(pages);
    b.LowestPhysicalPageNumber = 1;
    b.HighestPhysicalPageNumber = static_cast<u32>(pages);
    b.AllocationGranularity = 0x10000;
    b.MinimumUserModeAddress = 0x10000;
    b.MaximumUserModeAddress = AddressSpace::get().highest_user_address();
    b.ActiveProcessorsAffinityMask = (1ull << g_config.cpus) - 1;
    b.NumberOfProcessors = static_cast<u8>(g_config.cpus);
    return b;
}

static const char* base_name_of(const std::u16string& path) {
    static thread_local std::string out;
    auto s = narrow(path);
    auto p = s.find_last_of('\\');
    out = p == std::string::npos ? s : s.substr(p + 1);
    return out.c_str();
}

// One process with one thread, in SYSTEM_PROCESS_INFORMATION layout.
static NTSTATUS process_list(u64 buf, u32 len, u32* ret, bool extended) {
    const u32 per_thread = extended ? 0x88 : 0x50;
    std::string name = base_name_of(process().image_path);
    u32 size = static_cast<u32>((0x100 + per_thread + (name.size() + 1) * 2 + 7) & ~7ull);
    if (ret) *ret = size;
    if (len < size) return st::INFO_LENGTH_MISMATCH;
    std::memset(gp<void>(buf), 0, size);
    u64 p = buf;
    u64 created = system_time_100ns() - interrupt_time_100ns();
    *gp<u32>(p) = 0;                                 // NextEntryOffset
    *gp<u32>(p + 4) = 1;                             // NumberOfThreads
    *gp<u32>(p + 0x14) = 1;                          // NumberOfThreadsHighWatermark
    *gp<u64>(p + 0x20) = created;                    // CreateTime
    u64 text = p + 0x100 + per_thread;
    std::memcpy(gp<void>(text), name.data(), name.size());
    auto* us = gp<UnicodeString>(p + 0x38);
    us->Length = static_cast<u16>(name.size() * 2);
    us->MaximumLength = static_cast<u16>(name.size() * 2 + 2);
    us->Buffer = text;
    *gp<u32>(p + 0x48) = 8;                          // BasePriority
    *gp<u64>(p + 0x50) = process().pid;
    *gp<u64>(p + 0x58) = process().parent_pid;
    *gp<u32>(p + 0x60) = static_cast<u32>(handles().size());  // HandleCount
    *gp<u32>(p + 0x64) = 1;                          // SessionId
    u64 t = p + 0x100;
    *gp<u64>(t + 0x10) = created;                    // CreateTime
    *gp<u64>(t + 0x28) = process().pid;              // UniqueProcess
    *gp<u64>(t + 0x30) = t_self ? t_self->tid : 0;   // UniqueThread
    *gp<i32>(t + 0x38) = 8;                          // BasePriority
    *gp<u32>(t + 0x44) = 2;                          // ThreadState = Running
    *gp<u32>(t + 0x48) = 0;                          // WaitReason
    return st::SUCCESS;
}

static NTSTATUS system_info(u32 cls, u64 buf, u32 len, u32* ret) {
    switch (cls) {
        case 0x00:
        case 0x3E:  // SystemEmulationBasicInformation
            return put_fixed(buf, len, ret, basic_info());
        case 0x01:
        case 0x3F: {  // SystemProcessorInformation
            struct {
                u16 Architecture, Level, Revision, MaximumProcessors;
                u32 FeatureBits;
            } p{9, 0x0D, 0x0001, static_cast<u16>(g_config.cpus), 0};
            return put_fixed(buf, len, ret, p);
        }
        case 0x02: {  // SystemPerformanceInformation
            constexpr u32 n = 0x158;
            if (ret) *ret = n;
            if (len < n) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, n);
            u64 total = static_cast<u64>(sysconf(_SC_PHYS_PAGES)) * (sysconf(_SC_PAGESIZE) / 4096);
            u64 avail = static_cast<u64>(sysconf(_SC_AVPHYS_PAGES)) * (sysconf(_SC_PAGESIZE) / 4096);
            *gp<u32>(buf + 0x2C) = static_cast<u32>(avail);
            *gp<u32>(buf + 0x30) = static_cast<u32>(total - avail);
            *gp<u32>(buf + 0x34) = static_cast<u32>(total * 2);
            return st::SUCCESS;
        }
        case 0x03: {  // SystemTimeOfDayInformation
            struct {
                u64 BootTime, CurrentTime, TimeZoneBias;
                u32 TimeZoneId, Reserved;
                u64 BootTimeBias, SleepTimeBias;
            } t{};
            t.CurrentTime = system_time_100ns();
            t.BootTime = t.CurrentTime - interrupt_time_100ns();
            return put_fixed(buf, len, ret, t);
        }
        case 0x05: return process_list(buf, len, ret, false);
        case 0x39: return process_list(buf, len, ret, true);
        case 0xFC: return process_list(buf, len, ret, false);
        case 0x08: {  // SystemProcessorPerformanceInformation
            if (len < 0x30) {
                if (ret) *ret = 0x30;
                return st::INFO_LENGTH_MISMATCH;
            }
            std::memset(gp<void>(buf), 0, 0x30);
            *gp<u64>(buf) = interrupt_time_100ns();  // IdleTime
            if (ret) *ret = 0x30;
            return st::SUCCESS;
        }
        case 0x0F:  // SystemProcessorPerformanceInformation? alias not used
            return st::INVALID_INFO_CLASS;
        case 0x1C: {  // SystemTimeAdjustmentInformation
            if (len < 12) return st::INFO_LENGTH_MISMATCH;
            gp<u32>(buf)[0] = gp<u32>(buf)[1] = 156250;
            gp<u32>(buf)[2] = 1;
            if (ret) *ret = 12;
            return st::SUCCESS;
        }
        case 0x23:  // SystemKernelDebuggerInformation
            return put_fixed<u16>(buf, len, ret, 0x0100);
        case 0x24: {  // SystemExceptionInformation
            u32 v[4] = {};
            return put_fixed(buf, len, ret, v);
        }
        case 0x2C:  // SystemCurrentTimeZoneInformation
        case 0x66: {  // SystemDynamicTimeZoneInformation
            u32 n = cls == 0x2C ? 0xAC : 0x1B0;
            if (ret) *ret = n;
            if (len < n) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, n);
            return st::SUCCESS;
        }
        case 0x32:  // SystemRangeStartInformation
            return put_fixed<u64>(buf, len, ret, 0xFFFF080000000000ull);
        case 0x37:  // SystemNumaProcessorMap
        case 0x3C: {  // SystemNumaAvailableMemory
            constexpr u32 n = 0x408;
            if (ret) *ret = n;
            if (len < n) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, n);
            *gp<u32>(buf) = 0;
            if (cls == 0x37) *gp<u64>(buf + 8) = (1ull << g_config.cpus) - 1;
            else *gp<u64>(buf + 8) = static_cast<u64>(sysconf(_SC_PHYS_PAGES)) * sysconf(_SC_PAGESIZE);
            return st::SUCCESS;
        }
        case 0x3A:  // SystemRecommendedSharedDataAlignment
            return put_fixed<u32>(buf, len, ret, 64);
        case 0x53: {  // SystemProcessorIdleCycleTimeInformation
            if (ret) *ret = 8;
            if (len < 8) return st::BUFFER_TOO_SMALL;
            *gp<u64>(buf) = interrupt_time_100ns() * 2;
            return st::SUCCESS;
        }
        case 0x5A: {  // SystemBootEnvironmentInformation
            struct {
                u8 id[16];
                u32 firmware, pad;
                u64 flags;
            } b{{0x50, 0x4E, 0x54}, 2, 0, 0};
            return put_fixed(buf, len, ret, b);
        }
        case 0x67: {  // SystemCodeIntegrityInformation
            u32 v[2] = {8, 0};
            return put_fixed(buf, len, ret, v);
        }
        case 0x69: {  // SystemProcessorBrandString
            const char brand[] = "x86_64 Processor (ntemu)";
            if (ret) *ret = sizeof(brand);
            if (len < sizeof(brand)) return st::INFO_LENGTH_MISMATCH;
            std::memcpy(gp<void>(buf), brand, sizeof(brand));
            return st::SUCCESS;
        }
        case 0xA4:  // SystemCodeIntegrityPolicyInformation
            if (len < 0x20) return st::INFO_LENGTH_MISMATCH;
            std::memset(gp<void>(buf), 0, 0x20);
            if (ret) *ret = 0x20;
            return st::SUCCESS;
        case 0xB6: {  // SystemMemoryUsageInformation
            u64 total = static_cast<u64>(sysconf(_SC_PHYS_PAGES)) * sysconf(_SC_PAGESIZE);
            u64 free = static_cast<u64>(sysconf(_SC_AVPHYS_PAGES)) * sysconf(_SC_PAGESIZE);
            struct {
                u64 TotalPhysical, Available, ResidentAvailable, Committed, SharedCommitted, CommitLimit, PeakCommitment;
            } m{total, free, free, total - free, 0, total * 2, total - free};
            return put_fixed(buf, len, ret, m);
        }
    }
    LOG_TRACE("[system] NtQuerySystemInformation class 0x%x not supported", cls);
    return st::INVALID_INFO_CLASS;
}

NTSYS(NtQuerySystemInformation) { return system_info(c.arg32(0), c.arg(1), c.arg32(2), out_ptr<u32>(c.arg(3))); }

NTSYS(NtQuerySystemInformationEx) {
    u32 cls = c.arg32(0);
    u64 buf = c.arg(3);
    u32 len = c.arg32(4);
    u32* ret = out_ptr<u32>(c.arg(5));
    if (cls == 0xB5 || cls == 0xE6) {  // SystemSupportedProcessorArchitectures
        if (ret) *ret = 8;
        if (len < 8) return st::BUFFER_TOO_SMALL;
        std::memset(gp<void>(buf), 0, 8);
        *gp<u16>(buf) = 9;  // PROCESSOR_ARCHITECTURE_AMD64
        return st::SUCCESS;
    }
    if (cls == 0x6B) {  // SystemLogicalProcessorAndGroupInformation
        u32 rel = *gp<u32>(c.arg(1));
        constexpr u32 kCore = 0x30, kNode = 0x30, kGroup = 0x50;
        u32 n = g_config.cpus;
        u64 all_cpus = (1ull << n) - 1;
        bool all = rel == 0xFFFF;
        bool cores = all || rel == 0, package = all || rel == 3, node = all || rel == 1 || rel == 6,
             group = all || rel == 4;
        u32 need = (cores ? kCore * n : 0) + (package ? kCore : 0) + (node ? kNode : 0) + (group ? kGroup : 0);
        if (ret) *ret = need;
        if (len < need) return st::INFO_LENGTH_MISMATCH;
        std::memset(gp<void>(buf), 0, need);
        u64 at = buf;
        auto processor = [&](u32 relation, u64 mask) {
            *gp<u32>(at) = relation;
            *gp<u32>(at + 4) = kCore;
            *gp<u16>(at + 0x1E) = 1;
            *gp<u64>(at + 0x20) = mask;
            at += kCore;
        };
        if (cores)
            for (u32 i = 0; i < n; ++i) processor(0, 1ull << i);
        if (package) processor(3, all_cpus);
        if (node) {
            *gp<u32>(at) = rel == 6 ? 6 : 1;
            *gp<u32>(at + 4) = kNode;
            *gp<u32>(at + 8) = 0;
            *gp<u16>(at + 0x1E) = 1;
            *gp<u64>(at + 0x20) = all_cpus;
            at += kNode;
        }
        if (group) {
            *gp<u32>(at) = 4;
            *gp<u32>(at + 4) = kGroup;
            *gp<u16>(at + 8) = 1;
            *gp<u16>(at + 10) = 1;
            gp<u8>(at + 0x20)[0] = static_cast<u8>(n);
            gp<u8>(at + 0x20)[1] = static_cast<u8>(n);
            *gp<u64>(at + 0x48) = all_cpus;
        }
        return st::SUCCESS;
    }
    return system_info(cls, buf, len, ret);
}

NTSYS(NtSetSystemInformation) { return st::SUCCESS; }

// ---- time ----------------------------------------------------------------------------------

NTSYS(NtQuerySystemTime) {
    if (!c.arg(0)) return st::ACCESS_VIOLATION;
    *gp<u64>(c.arg(0)) = system_time_100ns();
    return st::SUCCESS;
}

NTSYS(NtQueryPerformanceCounter) {
    if (c.arg(0)) *gp<u64>(c.arg(0)) = perf_counter_100ns();
    if (c.arg(1)) *gp<u64>(c.arg(1)) = 10000000;
    return st::SUCCESS;
}

NTSYS(NtQueryTimerResolution) {
    *gp<u32>(c.arg(0)) = 156250;
    *gp<u32>(c.arg(1)) = 5000;
    *gp<u32>(c.arg(2)) = 156250;
    return st::SUCCESS;
}

NTSYS(NtSetTimerResolution) {
    if (c.arg(2)) *gp<u32>(c.arg(2)) = c.arg32(0);
    return st::SUCCESS;
}

NTSYS(NtAllocateLocallyUniqueId) {
    static u64 next = 0x1000;
    if (!c.arg(0)) return st::ACCESS_VIOLATION;
    *gp<u64>(c.arg(0)) = next++;
    return st::SUCCESS;
}

// ---- locale --------------------------------------------------------------------------------

NTSYS(NtQueryDefaultLocale) {
    if (c.arg(1)) *gp<u32>(c.arg(1)) = g_config.lcid;
    return st::SUCCESS;
}
NTSYS(NtSetDefaultLocale) { return st::SUCCESS; }
NTSYS(NtQueryDefaultUILanguage) {
    if (c.arg(0)) *gp<u16>(c.arg(0)) = static_cast<u16>(g_config.lcid);
    return st::SUCCESS;
}
NTSYS(NtQueryInstallUILanguage) {
    if (c.arg(0)) *gp<u16>(c.arg(0)) = static_cast<u16>(g_config.lcid);
    return st::SUCCESS;
}
NTSYS(NtSetDefaultUILanguage) { return st::SUCCESS; }

static u64 map_system32_file(const std::string& name, u64* size_out) {
    ResolvedPath rp;
    if (!nt::ok(resolve_nt_path(u"\\??\\C:\\Windows\\System32\\" + widen(name), rp)) || !rp.exists) return 0;
    int fd = ::open(rp.host.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    struct stat sb;
    fstat(fd, &sb);
    u64 base = 0;
    NTSTATUS s = AddressSpace::get().map_view(base, static_cast<u64>(sb.st_size), MEM_MAPPED, PAGE_READONLY, fd, 0,
                                              false, nullptr);
    ::close(fd);
    if (!nt::ok(s)) return 0;
    if (size_out) *size_out = static_cast<u64>(sb.st_size);
    return base;
}

NTSYS(NtInitializeNlsFiles) {
    u64 size = 0;
    u64 base = map_system32_file("locale.nls", &size);
    if (!base) return st::OBJECT_NAME_NOT_FOUND;
    if (c.arg(0)) *gp<u64>(c.arg(0)) = base;
    if (c.arg(1)) *gp<u32>(c.arg(1)) = g_config.lcid;
    if (c.arg(2)) *gp<u64>(c.arg(2)) = 0;
    return st::SUCCESS;
}

NTSYS(NtGetNlsSectionPtr) {
    u32 type = c.arg32(0), id = c.arg32(1);
    std::string name;
    if (type == 11) {
        name = "C_" + std::to_string(id) + ".NLS";
    } else if (type == 9) {
        name = "SortDefault.nls";
    } else if (type == 12) {
        name = "normnfc.nls";
        if (id == 2) name = "normnfd.nls";
        if (id == 5) name = "normnfkc.nls";
        if (id == 6) name = "normnfkd.nls";
        if (id == 13) name = "normidna.nls";
    } else {
        LOG_INFO("[nls] section type %u id %u not supported", type, id);
        return st::OBJECT_NAME_NOT_FOUND;
    }
    u64 size = 0;
    u64 base = map_system32_file(name, &size);
    if (!base) {
        LOG_INFO("[nls] %s not found", name.c_str());
        return st::OBJECT_NAME_NOT_FOUND;
    }
    if (c.arg(3)) *gp<u64>(c.arg(3)) = base;
    if (c.arg(4)) *gp<u64>(c.arg(4)) = size;
    return st::SUCCESS;
}

NTSYS(NtGetMUIRegistryInfo) { return st::OBJECT_NAME_NOT_FOUND; }

// ---- object directory ----------------------------------------------------------------------

static void ensure_namespace() {
    static bool done = false;
    if (done) return;
    done = true;
    auto& ns = kernel().ns();
    for (const char16_t* path : {u"\\KnownDlls", u"\\BaseNamedObjects", u"\\KernelObjects", u"\\??", u"\\GLOBAL??"}) {
        std::shared_ptr<Object> existing;
        auto d = std::make_shared<Object>(ObjType::Directory);
        ns.insert(path, d, existing);
    }
    std::shared_ptr<Object> existing;
    ns.insert(u"\\KnownDlls\\KnownDllPath", std::make_shared<SymbolicLink>(u"C:\\Windows\\System32"), existing);
}

NTSYS(NtOpenDirectoryObject) {
    ensure_namespace();
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!nt::ok(s)) return s;
    auto o = kernel().ns().lookup(path);
    if (!o) {
        LOG_INFO("[object] directory %s not found", narrow(path).c_str());
        return st::OBJECT_NAME_NOT_FOUND;
    }
    if (o->type != ObjType::Directory) return st::OBJECT_TYPE_MISMATCH;
    *gp<u64>(c.arg(0)) = handles().insert(o, c.arg32(1), 0);
    return st::SUCCESS;
}

NTSYS(NtCreateDirectoryObject) {
    ensure_namespace();
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!nt::ok(s)) return s;
    auto d = std::make_shared<Object>(ObjType::Directory);
    if (!path.empty()) {
        std::shared_ptr<Object> existing;
        if (!kernel().ns().insert(path, d, existing)) {
            if (!(handle_attributes(c.arg(2)) & OBJ_OPENIF)) return st::OBJECT_NAME_COLLISION;
            d = std::static_pointer_cast<Object>(existing);
        }
    }
    *gp<u64>(c.arg(0)) = handles().insert(d, c.arg32(1), 0);
    return st::SUCCESS;
}
NTSYS(NtCreateDirectoryObjectEx) { return sys_NtCreateDirectoryObject(c); }

// NtOpenDirectoryObject exposes directories; enumeration of their entries is done on demand.
NTSYS(NtQueryDirectoryObject) {
    NTSTATUS s;
    auto d = ref_as<Object>(c.arg(0), ObjType::Directory, s);
    if (!d) return s;
    u64 buf = c.arg(1);
    u32 len = c.arg32(2);
    bool single = c.flag(3);
    bool restart = c.flag(4);
    u64 ctx_ptr = c.arg(5);
    u64* ret_len = out_ptr<u64>(c.arg(6));
    u32 index = (restart || !ctx_ptr) ? 0 : static_cast<u32>(*gp<u64>(ctx_ptr) & 0xFFFFFFFFu);
    auto entries = kernel().ns().list(d->name);
    if (index >= entries.size()) {
        if (ret_len) *ret_len = 0;
        return st::NO_MORE_ENTRIES;
    }
    u64 at = buf;
    u32 produced = 0;
    for (; index < entries.size() && at + 0x20 <= buf + len; ++index) {
        const auto& [name, obj] = entries[index];
        const char* tname = type_name(obj->type);
        u32 name_bytes = static_cast<u32>(name.size() * 2), tbytes = static_cast<u32>(std::strlen(tname) * 2);
        u32 need = 0x20 + name_bytes + 2 + tbytes + 2;
        need = (need + 7) & ~7u;
        if (at + need > buf + len) {
            if (produced == 0) return st::BUFFER_TOO_SMALL;
            break;
        }
        std::memset(gp<void>(at), 0, need);
        auto* us = gp<UnicodeString>(at);
        us->Length = static_cast<u16>(name_bytes);
        us->MaximumLength = static_cast<u16>(name_bytes + 2);
        us->Buffer = at + 0x20;
        std::memcpy(gp<void>(at + 0x20), name.data(), name_bytes);
        auto* ts = gp<UnicodeString>(at + 0x10);
        u64 tbuf = at + 0x20 + align_up(name_bytes + 2, 2);
        ts->Length = static_cast<u16>(tbytes);
        ts->MaximumLength = static_cast<u16>(tbytes + 2);
        ts->Buffer = tbuf;
        std::memcpy(gp<void>(tbuf), tname, tbytes);
        at += need;
        ++produced;
        if (single) {
            ++index;
            break;
        }
    }
    if (ctx_ptr) *gp<u64>(ctx_ptr) = index;
    if (ret_len) *ret_len = at - buf;
    if (index >= entries.size()) return st::SUCCESS;
    return st::MORE_ENTRIES;
}

NTSYS(NtOpenSymbolicLinkObject) {
    ensure_namespace();
    std::u16string path;
    NTSTATUS s = object_path(c.arg(2), path);
    if (!nt::ok(s)) return s;
    auto o = kernel().ns().lookup(path);
    if (!o) return st::OBJECT_NAME_NOT_FOUND;
    if (o->type != ObjType::SymbolicLink && o->type != ObjType::Directory) return st::OBJECT_TYPE_MISMATCH;
    *gp<u64>(c.arg(0)) = handles().insert(o, c.arg32(1), handle_attributes(c.arg(2)));
    return st::SUCCESS;
}

NTSYS(NtQuerySymbolicLinkObject) {
    NTSTATUS s;
    auto o = ref_as<SymbolicLink>(c.arg(0), ObjType::SymbolicLink, s);
    if (!o) return s;
    u64 us_ptr = c.arg(1);
    if (!us_ptr) return st::ACCESS_VIOLATION;
    auto* us = gp<UnicodeString>(us_ptr);
    const std::u16string& target = o->target;
    u32 need = static_cast<u32>(target.size() * 2 + 2);
    if (c.arg(2)) *gp<u32>(c.arg(2)) = need;
    if (!us->Buffer || us->MaximumLength < need) {
        us->Length = static_cast<u16>(target.size() * 2);
        return st::BUFFER_TOO_SMALL;
    }
    std::memcpy(gp<void>(us->Buffer), target.data(), target.size() * 2);
    *gp<char16_t>(us->Buffer + target.size() * 2) = 0;
    us->Length = static_cast<u16>(target.size() * 2);
    return st::SUCCESS;
}

NTSYS(NtDeletePrivateNamespace) { return st::SUCCESS; }

// ---- miscellaneous -------------------------------------------------------------------------

NTSYS(NtDisplayString) {
    auto* us = gp<const UnicodeString>(c.arg(0));
    if (us && us->Buffer) LOG_INFO("[nt] %s", narrow(std::u16string(gp<const char16_t>(us->Buffer), us->Length / 2)).c_str());
    return st::SUCCESS;
}

NTSYS(NtQueryLicenseValue) { return st::OBJECT_NAME_NOT_FOUND; }
NTSYS(NtQuerySystemEnvironmentValueEx) { return st::OBJECT_NAME_NOT_FOUND; }
NTSYS(NtSetSystemEnvironmentValueEx) { return st::SUCCESS; }
NTSYS(NtFlushProcessWriteBuffers) {
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    return st::SUCCESS;
}
NTSYS(NtQueryWnfStateData) { return st::NOT_IMPLEMENTED; }
NTSYS(NtManageHotPatch) { return st::SUCCESS; }
NTSYS(NtCreateIoCompletion) { return st::NOT_SUPPORTED; }
NTSYS(NtCreateWaitCompletionPacket) { return st::NOT_SUPPORTED; }
NTSYS(NtApphelpCacheControl) { return st::SUCCESS; }
NTSYS(NtQuerySecurityAttributesToken) { return st::NOT_SUPPORTED; }
NTSYS(NtIsUILanguageComitted) { return st::SUCCESS; }
NTSYS(NtQuerySecurityObject) { return st::ACCESS_DENIED; }
NTSYS(NtCreateEventPair) { return st::NOT_IMPLEMENTED; }

}  // namespace nt
