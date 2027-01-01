// System information, time, locale, NLS and the object directory.
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <atomic>
#include <mutex>
#include <unordered_map>
#include <vector>

#include "boot.hpp"
#include "etw.hpp"
#include "wnf_system.hpp"
#include "fs.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "object.hpp"
#include "ntsync.hpp"
#include "syscall.hpp"
#include "vm.hpp"

#include "cm_rpc.hpp"
#include "file_security.hpp"
#include "policy_algorithm.hpp"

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

// SYSTEM_PROCESS_INFORMATION entries for all live processes known to the server.
static NTSTATUS process_list(u64 buf, u32 len, u32* ret, bool extended) {
    const u32 per_thread = extended ? 0x88 : 0x50;
    auto procs = client().list_processes();
    struct Entry {
        const ProcessInfo* pi;
        std::string name;
        u32 nthreads;
        u32 size;
    };
    std::vector<Entry> entries;
    u32 total = 0;
    for (auto& pi : procs) {
        Entry e;
        e.pi = &pi;
        e.name = base_name_of(pi.image_path);
        e.nthreads = pi.threads.empty() ? 1 : static_cast<u32>(pi.threads.size());
        u64 raw = 0x100 + u64(per_thread) * e.nthreads + (e.name.size() + 1) * 2;
        e.size = static_cast<u32>((raw + 7) & ~7ull);
        total += e.size;
        entries.push_back(std::move(e));
    }
    if (ret) *ret = total;
    if (len < total) return st::INFO_LENGTH_MISMATCH;
    std::memset(gp<void>(buf), 0, total);
    u64 p = buf;
    for (size_t idx = 0; idx < entries.size(); ++idx) {
        Entry& e = entries[idx];
        const ProcessInfo& pi = *e.pi;
        bool last = idx + 1 == entries.size();
        *gp<u32>(p + 0) = last ? 0 : e.size;  // NextEntryOffset
        *gp<u32>(p + 4) = e.nthreads;         // NumberOfThreads
        *gp<u32>(p + 0x14) = e.nthreads;      // NumberOfThreadsHighWatermark
        *gp<u64>(p + 0x20) = pi.create_time;  // CreateTime
        u64 text = p + 0x100 + u64(per_thread) * e.nthreads;
        std::memcpy(gp<void>(text), e.name.data(), e.name.size());
        auto* us = gp<UnicodeString>(p + 0x38);
        us->Length = static_cast<u16>(e.name.size() * 2);
        us->MaximumLength = static_cast<u16>(e.name.size() * 2 + 2);
        us->Buffer = text;
        *gp<u32>(p + 0x48) = 8;                          // BasePriority
        *gp<u64>(p + 0x50) = pi.pid;
        *gp<u64>(p + 0x58) = pi.parent_pid;
        *gp<u32>(p + 0x60) = pi.pid == process().pid ? static_cast<u32>(handles().size()) : 0;
        *gp<u32>(p + 0x64) = pi.session_id;
        for (u32 k = 0; k < e.nthreads; ++k) {
            u64 t = p + 0x100 + u64(k) * per_thread;
            u64 tid = k < pi.threads.size() ? pi.threads[k] : 0;
            *gp<u64>(t + 0x10) = pi.create_time;         // CreateTime
            *gp<u64>(t + 0x28) = pi.pid;                 // UniqueProcess
            *gp<u64>(t + 0x30) = tid;                    // UniqueThread
            *gp<i32>(t + 0x38) = 8;                      // BasePriority
            *gp<u32>(t + 0x44) = 2;                      // ThreadState = Running
            *gp<u32>(t + 0x48) = 0;                      // WaitReason
        }
        p += e.size;
    }
    return st::SUCCESS;
}
// SystemPolicyInformation (0x86). The kernel only frames the request: it probes
// the SYSTEM_POLICY_INFORMATION, walks three length-prefixed records and hands
// the payload to the policy service implemented in policy_algorithm.cpp.

static NTSTATUS system_policy(u64 buf, u32 len, u32* ret) {
    struct PolicyInfo {
        u64 input, output;
        u32 input_size, output_size, version;
    };
    static_assert(sizeof(PolicyInfo) == 0x20);
    // The dispatcher probes the caller's buffer before comparing the length: a
    // null or invalid frame is an access violation whatever the size, while a
    // null ReturnLength reports the size as required.
    if (!buf || !AddressSpace::get().writable(buf, sizeof(PolicyInfo))) return st::ACCESS_VIOLATION;
    // A null ReturnLength is not an error: the frame is self-describing and the
    // answer buffer is sized by the caller's own frame, so the query is served
    // anyway.
    if (len != sizeof(PolicyInfo)) {
        if (ret) *ret = sizeof(PolicyInfo);
        return st::INFO_LENGTH_MISMATCH;
    }
    PolicyInfo pi;
    std::memcpy(&pi, gp<void>(buf), sizeof(pi));
    if (ret) *ret = sizeof(PolicyInfo);
    if (!pi.input || !pi.input_size) return st::BUFFER_TOO_SMALL;
    // Records are read from a probed buffer: an unmapped input range is an
    // access violation, as the kernel's probe would report.
    if (!AddressSpace::get().readable(pi.input, pi.input_size)) return st::ACCESS_VIOLATION;
    // The kernel walks exactly three length-prefixed records and then requires
    // the buffer to end exactly there. Every record must be non-empty, but its
    // size is not otherwise constrained: winbrand sends a variable first record
    // (policy name plus digest) followed by its cipher table and per-request
    // seed. An unaligned record still reaches the policy service, which refuses
    // it, so only the walk itself reports a framing error.
    const u8* in = gp<u8>(pi.input);
    u32 left = pi.input_size;
    u32 block = 0, sizes[3] = {};
    while (left) {
        if (left < 4 || block == 3) return st::DATA_ERROR;
        u32 n;
        std::memcpy(&n, in, sizeof(n));
        if (!n || n > left - 4) return st::DATA_ERROR;
        if (n & 3) return st::UNSUCCESSFUL;  // reaches the service, which refuses it
        sizes[block++] = n;
        in += 4 + n;
        left -= 4 + n;
    }
    if (block != 3 || !sizes[0] || !sizes[1] || !sizes[2]) return st::DATA_ERROR;
    u8 answer[0xfc];
    u32 made = policy::build_answer(answer, sizeof(answer), gp<u8>(pi.input), pi.input_size);
    if (!made) return st::BUFFER_TOO_SMALL;
    if (pi.output) {
        if (pi.output_size < made) return st::BUFFER_TOO_SMALL;
        if (!AddressSpace::get().writable(pi.output, made)) return st::ACCESS_VIOLATION;
        std::memcpy(gp<void>(pi.output), answer, made);
    }
    *gp<u32>(buf + 0x14) = made;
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
        case 0x86:  // SystemPolicyInformation
            return system_policy(buf, len, ret);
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

namespace {
NTSTATUS power_notification_name(u64 input, u32 size, u64 output, u32 capacity);
}

NTSYS(NtPowerInformation) {
    if (c.arg32(0) == 58) // PowerSettingRegisterNotificationName
        return power_notification_name(c.arg(1), c.arg32(2), c.arg(3), c.arg32(4));
    if (c.arg32(0) == 59) { // PowerSettingValue
        static constexpr u32 source[] = {0x5d3e9a59, 0x4b00e9d5, 0x34ffbda6, 0x486551ff};
        if (c.arg32(2) != sizeof(source)) return st::INVALID_PARAMETER;
        if (!AddressSpace::get().readable(c.arg(1), sizeof(source))) return st::ACCESS_VIOLATION;
        if (std::memcmp(gp<void>(c.arg(1)), source, sizeof(source))) return st::NOT_SUPPORTED;
        // GUID_ACDC_POWER_SOURCE: the guest has no battery and runs on AC.
        struct Setting { u32 version, type, length, value; } setting{1, 4, 4, 0};
        if (c.arg32(4) < sizeof(setting)) return st::BUFFER_TOO_SMALL;
        if (!AddressSpace::get().writable(c.arg(3), sizeof(setting))) return st::ACCESS_VIOLATION;
        std::memcpy(gp<void>(c.arg(3)), &setting, sizeof(setting));
        return st::SUCCESS;
    }
    if (c.arg32(0) != 4) return st::NOT_SUPPORTED; // SystemPowerCapabilities
    if (c.arg(1) || c.arg32(2)) return st::INVALID_PARAMETER;
    // SYSTEM_POWER_CAPABILITIES describes the guest, not the Linux machine.
    // No ACPI sleep states, wake sources, batteries or connected standby.
    struct Capabilities {
        u8 flags[32];
        u32 battery_scale[3][2];
        u32 wake_states[5]; // PowerSystemUnspecified
    } caps{};
    static_assert(sizeof(caps) == 76);
    if (c.arg32(4) < sizeof(caps)) return st::BUFFER_TOO_SMALL;
    if (!AddressSpace::get().writable(c.arg(3), sizeof(caps))) return st::ACCESS_VIOLATION;
    std::memcpy(gp<void>(c.arg(3)), &caps, sizeof(caps));
    return st::SUCCESS;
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

namespace {

// Win11 x64 ntdll installs one threadpool notification event per process
// before registering providers. Retain the object, not a reusable handle slot.
std::atomic<std::shared_ptr<Object>> etw_notification_event;

struct EtwRegisterPacket {
    u8 guid[16];
    u32 notification_type;
    u32 registration_id;
    u64 handle;
    u64 callback;
    u8 enable_notification[0x78];
};
static_assert(offsetof(EtwRegisterPacket, handle) == 0x18);
static_assert(offsetof(EtwRegisterPacket, enable_notification) == 0x28);
static_assert(sizeof(EtwRegisterPacket) == 0xa0);

NTSTATUS etw_register(Call& c) {
    auto& vm = AddressSpace::get();
    const u64 input = c.arg(1), output = c.arg(3), returned = c.arg(5);
    if (returned && !vm.writable(returned, sizeof(u32))) return st::ACCESS_VIOLATION;
    auto set_length = [&](u32 length) {
        if (returned) std::memcpy(gp<void>(returned), &length, sizeof(length));
    };

    if (c.arg32(0) == 0x1b) {  // EtwRegisterNotificationEvent
        if (c.arg32(2) != sizeof(u32) || c.arg32(4)) return st::INVALID_PARAMETER;
        if (!vm.readable(input, sizeof(u32))) return st::ACCESS_VIOLATION;
        u32 handle;
        std::memcpy(&handle, gp<void>(input), sizeof(handle));
        HandleEntry entry;
        if (!handles().entry(handle, entry)) return st::INVALID_HANDLE;
        if (entry.obj->type != ObjType::Event) return st::OBJECT_TYPE_MISMATCH;
        if (!(entry.access & 2)) return st::ACCESS_DENIED;  // EVENT_MODIFY_STATE
        proto::BufOut out;
        out.w32(static_cast<u32>(proto::TraceOp::Notify));
        std::vector<u8> response;
        auto status = client().trace(out, response, entry.obj->sync_fd);
        if (!ok(status)) return status;
        etw_notification_event.store(std::move(entry.obj));
        set_length(0);
        return st::SUCCESS;
    }

    // EtwRegisterGuids: ntdll uses the same buffer for input and output.
    if (c.arg32(2) != sizeof(EtwRegisterPacket)) return st::INVALID_PARAMETER;
    if (!vm.readable(input, sizeof(EtwRegisterPacket))) return st::ACCESS_VIOLATION;
    if (c.arg32(4) < sizeof(EtwRegisterPacket)) {
        set_length(sizeof(EtwRegisterPacket));
        return st::BUFFER_TOO_SMALL;
    }
    if (!vm.writable(output, sizeof(EtwRegisterPacket))) return st::ACCESS_VIOLATION;
    EtwRegisterPacket packet{};
    std::memcpy(&packet, gp<void>(input), offsetof(EtwRegisterPacket, enable_notification));
    if (packet.notification_type != 2 && packet.notification_type != 3) return st::NOT_IMPLEMENTED;

    auto status = etw::register_provider(packet.notification_type, packet.registration_id, packet.guid,
                                         packet.handle, packet.enable_notification);
    if (!ok(status)) return status;
    std::memcpy(gp<void>(output), &packet, sizeof(packet));
    set_length(sizeof(packet));
    return st::SUCCESS;
}

// Win11 x64 WMI_LOGGER_INFORMATION, not the public EVENT_TRACE_PROPERTIES.
struct LoggerInfo {
    u32 size, provider;
    u64 context, timestamp;
    u8 guid[16];
    u32 clock, flags, buffer_kb, minimum, maximum, file_size, mode, flush;
    u8 options[0x18];
    u32 buffers, free, lost, written, log_lost, live_lost;
    u64 thread;
    UnicodeString file, name;
    u8 reserved[16];
};
static_assert(sizeof(LoggerInfo) == 0xb0 && offsetof(LoggerInfo, name) == 0x90);

NTSTATUS logger_control(Call& c) {
    auto& vm = AddressSpace::get();
    if (c.arg32(2) < sizeof(LoggerInfo) || c.arg32(4) < sizeof(LoggerInfo)) return st::BUFFER_TOO_SMALL;
    if (!vm.readable(c.arg(1), sizeof(LoggerInfo)) || !vm.writable(c.arg(3), sizeof(LoggerInfo)) ||
        (c.arg(5) && !vm.writable(c.arg(5), 4))) return st::ACCESS_VIOLATION;
    LoggerInfo info;
    std::memcpy(&info, gp<void>(c.arg(1)), sizeof(info));
    if (info.size > c.arg32(2) || info.size < sizeof(info) || info.name.Length > info.name.MaximumLength ||
        info.name.Length > 2048 || (info.name.Length & 1)) return st::INVALID_PARAMETER;
    std::u16string name;
    if (info.name.Length) {
        if (!vm.readable(info.name.Buffer, info.name.Length)) return st::ACCESS_VIOLATION;
        name.assign(gp<char16_t>(info.name.Buffer), info.name.Length / 2);
    }
    auto op = c.arg32(0) == 1 ? proto::TraceOp::Start : c.arg32(0) == 2 ? proto::TraceOp::Stop : proto::TraceOp::Query;
    proto::BufOut out;
    out.w32(static_cast<u32>(op));
    out.w32(info.context & 0xffff);
    out.wstr(name);
    if (op == proto::TraceOp::Start) {
        if (info.file.Length) return st::NOT_SUPPORTED;
        out.raw(info.guid, sizeof(info.guid));
        for (auto value : {info.clock, info.buffer_kb, info.minimum, info.maximum, info.mode, info.flush}) out.w32(value);
    }
    std::vector<u8> response;
    auto status = client().trace(out, response);
    if (!ok(status)) return status;
    proto::BufIn in(response);
    in.r32();
    info.context = in.r32();
    for (auto& byte : info.guid) byte = in.r8();
    info.clock = in.r32();
    info.buffer_kb = in.r32();
    info.minimum = in.r32();
    info.maximum = in.r32();
    info.mode = in.r32();
    info.flush = in.r32();
    if (!in.ok || in.at != in.n) return st::UNSUCCESSFUL;
    std::memcpy(gp<void>(c.arg(3)), &info, sizeof(info));
    if (c.arg(5)) *gp<u32>(c.arg(5)) = sizeof(info);
    return st::SUCCESS;
}

NTSTATUS enable_provider(Call& c) {
    auto& vm = AddressSpace::get();
    if (c.arg32(2) != sizeof(etw::Enable) || c.arg32(4) < 0x48) return st::NOT_SUPPORTED;
    if (!vm.readable(c.arg(1), sizeof(etw::Enable)) || !vm.writable(c.arg(3), 0x48) ||
        (c.arg(5) && !vm.writable(c.arg(5), 4))) return st::ACCESS_VIOLATION;
    etw::Enable enable;
    std::memcpy(&enable, gp<void>(c.arg(1)), sizeof(enable));
    proto::BufOut out;
    out.w32(static_cast<u32>(proto::TraceOp::Enable));
    out.raw(&enable, sizeof(enable));
    std::vector<u8> response;
    auto status = client().trace(out, response);
    if (!ok(status)) return status;
    // ETW controller result header. No provider reply handles are returned.
    enable.reserved2 = 0;
    enable.registration = 0;
    std::memcpy(gp<void>(c.arg(3)), &enable, 0x48);
    if (c.arg(5)) *gp<u32>(c.arg(5)) = 0x48;
    return st::SUCCESS;
}

}  // namespace

NTSYS(NtTraceControl) {
    if (c.arg32(0) == 0x1b || c.arg32(0) == 0x0f) return etw_register(c);
    if (c.arg32(0) >= 1 && c.arg32(0) <= 3) return logger_control(c);
    if (c.arg32(0) == 0xb || c.arg32(0) == 0xe) return etw::consumer_control(c);
    if (c.arg32(0) == 0x10) return etw::provider_control(c);
    if (c.arg32(0) == 0x11) return enable_provider(c);
    if (c.arg32(0) != 0x18) return st::NOT_IMPLEMENTED; // EtwRegisterSecurityProvider
    if (c.arg32(2) || c.arg32(4)) return st::INVALID_PARAMETER;
    if (c.arg(5) && !AddressSpace::get().writable(c.arg(5), sizeof(u32))) return st::ACCESS_VIOLATION;
    auto s = client().register_security_provider();
    if (ok(s) && c.arg(5)) *gp<u32>(c.arg(5)) = 0;
    return s;
}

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
    if (!AddressSpace::get().writable(c.arg(0), sizeof(u64))) return st::ACCESS_VIOLATION;
    *gp<u64>(c.arg(0)) = client().allocate_luid();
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

// MUI language configuration. ntdll asks with a null buffer first to size the
// list and then for the bytes, exactly as for every other counted query, so a
// missing answer here leaves LoadMUIString with nothing to search and its
// callers with empty strings. Flags 0 is SystemPreferredUILanguages; the list is
// a double-null-terminated run of language names in the order they are tried.
NTSYS(NtGetMUIRegistryInfo) {
    const u32 flags = static_cast<u32>(c.arg(0));
    u32* size = gp<u32>(c.arg(1));
    char16_t* out = gp<char16_t>(c.arg(2));
    if (!size) return st::ACCESS_VIOLATION;
    std::u16string list;
    if (flags == 0) {
        list = u"zh-CN";
        list.push_back(0);
    } else {
        return st::OBJECT_NAME_NOT_FOUND;
    }
    list.push_back(0);
    const u32 bytes = static_cast<u32>(list.size() * sizeof(char16_t));
    if (!out) {
        // ntdll calls once with no buffer and does not repeat the query, so the
        // size is reported as a success; a short caller buffer still reports
        // the size it needs.
        *size = bytes;
        return st::SUCCESS;
    }
    if (*size < bytes) {
        *size = bytes;
        return st::BUFFER_TOO_SMALL;
    }
    std::memcpy(out, list.data(), bytes);
    *size = bytes;
    return st::SUCCESS;
}

// ---- object directory ----------------------------------------------------------------------
static NTSTATUS directory_or_link(Call& c, ObjType type, bool create, u64 shadow = 0) {
    if (!c.arg(0)) return st::ACCESS_VIOLATION;
    std::u16string path;
    NTSTATUS s = namespace_path(c.arg(2), path);
    if (!nt::ok(s)) return s;
    u32 flags = handle_attributes(c.arg(2));
    NameInfo ni;
    if (!create) {
        if (path.empty()) return st::OBJECT_NAME_INVALID;
        ni = client().lookup_name(path, flags, type != ObjType::SymbolicLink);
    } else if (type == ObjType::Directory) {
        std::vector<u8> security;
        if (auto oa = gp<ObjectAttributes>(c.arg(2)); oa && oa->SecurityDescriptor) {
            s = cm::capture_security(oa->SecurityDescriptor, security);
            if (!ok(s)) return s;
        }
        ni = client().create_directory(path, flags, security, shadow);
    } else {
        if (!c.arg(3)) return st::ACCESS_VIOLATION;
        const auto target = *gp<const UnicodeString>(c.arg(3));
        if (!target.Length || (target.Length & 1) || target.Length > target.MaximumLength)
            return st::INVALID_PARAMETER;
        if (!target.Buffer) return st::ACCESS_VIOLATION;
        ni = client().create_link(path, flags, read_ustr(c.arg(3)));
    }
    if (!nt::ok(ni.status)) return ni.status;
    if (ni.kind != static_cast<u32>(type)) {
        client().release_object(ni.objid);
        return st::OBJECT_TYPE_MISMATCH;
    }
    u32 access = c.arg32(1);
    if (type == ObjType::Directory) {
        if (!create || ni.status == st::OBJECT_NAME_EXISTS) {
            s = client().check_object_access(ni.objid, access, access);
            if (!ok(s)) {
                client().release_object(ni.objid);
                return s;
            }
        } else {
            access = cm::map_access(access, cm::directory_mapping);
            if (access & 0x02000000) access = cm::directory_mapping.all;
        }
    }
    std::shared_ptr<Object> obj;
    if (type == ObjType::SymbolicLink) obj = std::make_shared<SymbolicLink>(std::move(ni.target));
    else obj = std::make_shared<Object>(type);
    obj->name = std::move(ni.canonical);
    obj->server_obj = ni.objid;
    *gp<u64>(c.arg(0)) = handles().insert(obj, access, flags & OBJ_INHERIT);
    return ni.status;
}

NTSYS(NtOpenDirectoryObject) { return directory_or_link(c, ObjType::Directory, false); }
NTSYS(NtCreateDirectoryObject) { return directory_or_link(c, ObjType::Directory, true); }
NTSYS(NtCreateDirectoryObjectEx) {
    if (!c.arg(3) && !c.arg32(4)) return sys_NtCreateDirectoryObject(c);
    if (c.arg32(4) != 1) return st::NOT_SUPPORTED; // DIRECTORY_CREATE_SANDBOX
    HandleEntry e;
    if (!handles().entry(c.arg(3), e)) return st::INVALID_HANDLE;
    if (e.obj->type != ObjType::Directory) return st::OBJECT_TYPE_MISMATCH;
    if (!(e.access & 2) || !e.obj->server_obj) return st::ACCESS_DENIED;
    return directory_or_link(c, ObjType::Directory, true, e.obj->server_obj);
}

// NtOpenDirectoryObject exposes directories; enumeration of their entries is done on demand.
NTSYS(NtQueryDirectoryObject) {
    NTSTATUS s;
    auto d = ref_as<Object>(c.arg(0), ObjType::Directory, s);
    if (!d) return s;
    u64 buf = c.arg(1);
    u32 len = c.arg32(2);
    bool single = c.flag(3);
    bool restart = c.flag(4);
    auto* context = out_ptr<u32>(c.arg(5));
    auto* ret_len = out_ptr<u32>(c.arg(6));
    if (!context || (!buf && len)) return st::ACCESS_VIOLATION;
    u32 index = restart ? 0 : *context;
    if (!d->server_obj) return st::INVALID_HANDLE;
    NTSTATUS ls = st::SUCCESS;
    auto entries = client().list_directory(d->server_obj, ls);
    if (!nt::ok(ls)) return ls;
    if (index >= entries.size()) {
        if (ret_len) *ret_len = 0;
        return st::NO_MORE_ENTRIES;
    }
    // The descriptor array ends with a null pair, followed by all string storage.
    struct Entry { UnicodeString name, type; };
    u32 used = sizeof(Entry);
    u32 end = index;
    for (; end < entries.size(); ++end) {
        const auto& e = entries[end];
        const char* type = type_name(static_cast<ObjType>(e.kind));
        size_t need = sizeof(Entry) + (e.name.size() + std::strlen(type) + 2) * sizeof(char16_t);
        if (used + need > len) {
            if (single) {
                if (ret_len) *ret_len = static_cast<u32>(used + need);
                return st::BUFFER_TOO_SMALL;
            }
            break;
        }
        used += static_cast<u32>(need);
        if (single) {
            ++end;
            break;
        }
    }
    if (ret_len) *ret_len = used;
    if (len < sizeof(Entry)) return st::MORE_ENTRIES;
    auto* array = gp<Entry>(buf);
    u64 at = buf + (end - index + 1) * sizeof(Entry);
    auto put_string = [&](const auto& text) {
        u16 bytes = static_cast<u16>(text.size() * sizeof(char16_t));
        UnicodeString us{bytes, static_cast<u16>(bytes + 2), 0, at};
        auto* dst = gp<char16_t>(at);
        std::copy(text.begin(), text.end(), dst);
        dst[text.size()] = 0;
        at += bytes + 2;
        return us;
    };
    for (u32 i = index; i < end; ++i) {
        const auto& e = entries[i];
        std::string_view type = type_name(static_cast<ObjType>(e.kind));
        array[i - index] = {put_string(e.name), put_string(type)};
    }
    array[end - index] = {};
    *context = end;
    return single || end == entries.size() ? st::SUCCESS : st::MORE_ENTRIES;
}

NTSYS(NtOpenSymbolicLinkObject) { return directory_or_link(c, ObjType::SymbolicLink, false); }
NTSYS(NtCreateSymbolicLinkObject) { return directory_or_link(c, ObjType::SymbolicLink, true); }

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
    if (us->MaximumLength < need) return st::BUFFER_TOO_SMALL;
    if (!us->Buffer) return st::ACCESS_VIOLATION;
    std::memcpy(gp<void>(us->Buffer), target.c_str(), need);
    us->Length = static_cast<u16>(need - 2);
    return st::SUCCESS;
}

NTSYS(NtDeletePrivateNamespace) { return st::SUCCESS; }

// ---- miscellaneous -------------------------------------------------------------------------

NTSYS(NtDisplayString) {
    auto* us = gp<const UnicodeString>(c.arg(0));
    if (us && us->Buffer) LOG_INFO("[nt] %s", narrow(std::u16string(gp<const char16_t>(us->Buffer), us->Length / 2)).c_str());
    return st::SUCCESS;
}

NTSYS(NtQuerySystemEnvironmentValueEx) { return st::OBJECT_NAME_NOT_FOUND; }
NTSYS(NtSetSystemEnvironmentValueEx) { return st::SUCCESS; }
NTSYS(NtFlushProcessWriteBuffers) {
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    return st::SUCCESS;
}
namespace {

struct WnfState {
    std::vector<u8> data;
    u32 change_stamp = 0;
};

struct WnfSubscription {
    u64 id;
    u32 mask, pending;
    u32 stamp = 0; // Last delivered broker stamp for SCM (0x53434d00) names.
};
std::unordered_map<u64, WnfSubscription> wnf_subscriptions;
std::shared_ptr<Event> wnf_event;

void wnf_notify(u64 name, u32 mask) {
    auto it = wnf_subscriptions.find(name);
    if (it == wnf_subscriptions.end()) return;
    auto& sub = it->second;
    sub.pending |= mask & sub.mask;
    if (sub.pending && wnf_event) ntsync::event_set(wnf_event->sync_fd);
}

std::mutex& wnf_mutex() {
    static std::mutex m;
    return m;
}

std::unordered_map<u64, WnfState>& wnf_states() {
    // These notification names exist even before their first publication.
    // A missing name makes ntdll abandon and retry its one-time subscription.
    static std::unordered_map<u64, WnfState> states{
        {0x07851e3fa3bc0875ull, {}}, // RpcServerRegisterIf3
        {0x0280032ea3bc0875ull, {}}, // RtlRegisterFeatureConfigurationChangeNotification
        {0x13810338a3bc2875ull, {}}, // Session user token change (DcomLaunch)
    };
    return states;
}

std::atomic<u64>& wnf_next_name() {
    static std::atomic<u64> next{1};
    return next;
}

NTSTATUS power_notification_name(u64 input, u32 size, u64 output, u32 capacity) {
    // powrprof subscribes to one WNF name per setting GUID and session.
    // On a stationary guest the name exists even without a power transition.
    if (size != 20 || capacity != 8) return st::INVALID_PARAMETER;
    if (!AddressSpace::get().readable(input, size) || !AddressSpace::get().writable(output, capacity))
        return st::ACCESS_VIOLATION;
    static std::unordered_map<std::string, u64> names;
    std::lock_guard lk(wnf_mutex());
    auto& name = names[std::string(gp<char>(input), size)];
    if (!name || !wnf_states().contains(name)) {
        name = 0x574E460000000000ull | wnf_next_name().fetch_add(1);
        wnf_states().try_emplace(name);
    }
    std::memcpy(gp<void>(output), &name, sizeof(name));
    return st::SUCCESS;
}

bool is_scm_wnf(u64 name) { return (name >> 32) == proto::kServiceStateTag; }
bool is_system_wnf(u64 name) { return (name >> 32) == proto::kTemporaryWnfTag; }

}  // namespace

NTSYS(NtSetWnfProcessNotificationEvent) {
    NTSTATUS status;
    auto event = ref_as<Event>(c.arg(0), ObjType::Event, status);
    if (!event) return status;
    std::lock_guard lk(wnf_mutex());
    if (wnf_event && wnf_event != event) return st::INVALID_PARAMETER;
    for (auto& [name, sub] : wnf_subscriptions) {
        if (is_system_wnf(name)) {
            status = wnf::subscribe(name, sub.mask, sub.stamp, sub.id, event->sync_fd);
            if (!ok(status)) return status;
            continue;
        }
        if (!is_scm_wnf(name)) continue;
        u32 stamp, state;
        status = client().query_service_state(name, stamp, state, event->sync_fd);
        if (!ok(status)) return status;
        if (stamp != sub.stamp && (sub.mask & 1)) ntsync::event_set(event->sync_fd);
    }
    wnf_event = std::move(event);
    return st::SUCCESS;
}

NTSYS(NtSubscribeWnfStateChange) {
    auto& vm = AddressSpace::get();
    if (!vm.readable(c.arg(0), 8) || !vm.writable(c.arg(3), 8)) return st::ACCESS_VIOLATION;
    auto name = *gp<u64>(c.arg(0));
    u32 mask = c.arg32(2);
    std::lock_guard lk(wnf_mutex());
    if (is_system_wnf(name)) {
        auto it = wnf_subscriptions.find(name);
        auto id = it == wnf_subscriptions.end() ? wnf_next_name().fetch_add(1) : it->second.id;
        auto status = wnf::subscribe(name, mask, c.arg32(1), id, wnf_event ? wnf_event->sync_fd : -1);
        if (!ok(status)) return status;
        wnf_subscriptions[name] = {id, mask, 0, c.arg32(1)};
        *gp<u64>(c.arg(3)) = id;
        return st::SUCCESS;
    }
    if (is_scm_wnf(name)) {
        // The broker attaches (or replaces) this process's subscription and
        // returns the current state in one step; a change after the attach
        // signals the event fd, so no polling or second query is needed.
        int event_fd = wnf_event ? wnf_event->sync_fd : -1;
        u32 stamp = 0, state = 0;
        NTSTATUS s = client().query_service_state(name, stamp, state, event_fd);
        if (!ok(s)) return s;
        auto& sub = wnf_subscriptions[name];
        if (!sub.id) sub.id = wnf_next_name().fetch_add(1);
        sub.mask = mask;
        sub.pending = 0;
        // Keep the caller's stamp as the delivery baseline: a broker stamp
        // different from it is delivered by NtGetCompleteWnfStateSubscription.
        sub.stamp = c.arg32(1);
        *gp<u64>(c.arg(3)) = sub.id;
        if (stamp != sub.stamp && (mask & 1) && wnf_event)
            ntsync::event_set(wnf_event->sync_fd);
        return st::SUCCESS;
    }
    auto& sub = wnf_subscriptions[name];
    if (!sub.id) sub.id = wnf_next_name().fetch_add(1);
    sub.mask = mask;
    *gp<u64>(c.arg(3)) = sub.id;
    auto it = wnf_states().find(name);
    if (it != wnf_states().end() && it->second.change_stamp != c.arg32(1)) wnf_notify(name, 1);
    return st::SUCCESS;
}

NTSYS(NtUnsubscribeWnfStateChange) {
    if (!AddressSpace::get().readable(c.arg(0), 8)) return st::ACCESS_VIOLATION;
    u64 name = *gp<u64>(c.arg(0));
    std::lock_guard lk(wnf_mutex());
    if (is_system_wnf(name)) {
        auto status = wnf::unsubscribe(name);
        if (!ok(status) && status != st::OBJECT_NAME_NOT_FOUND) return status;
    }
    if (is_scm_wnf(name) && wnf_event) {
        NTSTATUS s = client().unwatch_service_state(name);
        if (!ok(s)) return s;
    }
    return wnf_subscriptions.erase(name) ? st::SUCCESS : st::NOT_FOUND;
}

NTSYS(NtGetCompleteWnfStateSubscription) {
    struct Delivery {
        u64 id, name;
        u32 stamp, length, mask, type[4], offset;
    };
    static_assert(sizeof(Delivery) == 48);
    u64 out = c.arg(4);
    u32 size = c.arg32(5);
    if (c.arg(0)) {
        if (!AddressSpace::get().readable(c.arg(0), 8)) return st::ACCESS_VIOLATION;
        if (is_system_wnf(*gp<u64>(c.arg(0)))) {
            auto status = wnf::complete(c);
            if (!ok(status)) return status;
        }
    }
    if (!out && !size) return st::SUCCESS; // Complete without fetching another record.
    if (size < sizeof(Delivery)) return st::BUFFER_TOO_SMALL;
    if (!AddressSpace::get().writable(out, size)) return st::ACCESS_VIOLATION;
    std::lock_guard lk(wnf_mutex());
    bool has_system = false;
    for (auto& [name, sub] : wnf_subscriptions) {
        if (is_system_wnf(name)) {
            has_system = true;
            continue;
        }
        if (is_scm_wnf(name)) {
            if (!(sub.mask & 1)) continue;
            u32 stamp, state;
            NTSTATUS s = client().query_service_state(name, stamp, state);
            if (!ok(s)) return s;
            if (stamp == sub.stamp) continue;
            if (size < sizeof(Delivery) + 4) return st::BUFFER_TOO_SMALL;
            Delivery d{sub.id, name, stamp, 4, 1, {}, sizeof(Delivery)};
            std::memcpy(gp<void>(out), &d, sizeof(d));
            std::memcpy(gp<void>(out + sizeof(d)), &state, 4);
            sub.stamp = stamp;
            return st::SUCCESS;
        }
        if (sub.pending) {
            Delivery d{sub.id, name, 0, 0, sub.pending, {}, sizeof(Delivery)};
            auto it = wnf_states().find(name);
            if (it != wnf_states().end()) {
                auto& state = it->second;
                d.stamp = state.change_stamp;
                d.length = state.data.size();
                if (d.length > size - sizeof(d)) return st::BUFFER_TOO_SMALL;
                if (d.length) std::memcpy(gp<void>(out + sizeof(d)), state.data.data(), d.length);
            }
            std::memcpy(gp<void>(out), &d, sizeof(d));
            sub.pending = 0;
            return st::SUCCESS;
        }
    }
    return has_system ? wnf::receive(out, size) : st::NO_MORE_ENTRIES;
}

NTSYS(NtQueryWnfStateNameInformation) {
    if (!AddressSpace::get().readable(c.arg(0), 8)) return st::ACCESS_VIOLATION;
    auto name = *gp<u64>(c.arg(0));
    if (is_system_wnf(name)) return wnf::info(c, name);
    return st::NOT_SUPPORTED;
}

NTSYS(NtCreateWnfStateName) {
    u64 out = c.arg(0);
    if (!out || !AddressSpace::get().writable(out, 8)) return st::ACCESS_VIOLATION;
    if (c.arg32(1) == 3 && !c.arg32(2) && !c.arg32(3) && !c.arg(4) && c.arg(6) &&
        (process().account == 18 || (!process().account && g_config.local_system))) return wnf::create(c);
    u64 name = 0x574E460000000000ull | wnf_next_name().fetch_add(1);
    std::lock_guard lk(wnf_mutex());
    wnf_states()[name] = WnfState{};
    *gp<u64>(out) = name;
    return st::SUCCESS;
}

NTSYS(NtDeleteWnfStateName) {
    u64 name_ptr = c.arg(0);
    if (!name_ptr || !AddressSpace::get().readable(name_ptr, 8)) return st::ACCESS_VIOLATION;
    u64 name = *gp<u64>(name_ptr);
    if (is_system_wnf(name)) return wnf::remove(name, false);
    if (is_scm_wnf(name)) return st::ACCESS_DENIED; // SCM-owned names are read-only here.
    std::lock_guard lk(wnf_mutex());
    if (!wnf_states().erase(name)) return st::OBJECT_NAME_NOT_FOUND;
    wnf_notify(name, 2);
    return st::SUCCESS;
}

NTSYS(NtDeleteWnfStateData) {
    u64 name_ptr = c.arg(0);
    if (!name_ptr || !AddressSpace::get().readable(name_ptr, 8)) return st::ACCESS_VIOLATION;
    u64 name = *gp<u64>(name_ptr);
    if (is_system_wnf(name)) {
        if (c.arg(1)) return st::INVALID_PARAMETER;
        return wnf::remove(name, true);
    }
    if (is_scm_wnf(name)) return st::ACCESS_DENIED;
    std::lock_guard lk(wnf_mutex());
    auto it = wnf_states().find(name);
    if (it == wnf_states().end()) return st::OBJECT_NAME_NOT_FOUND;
    it->second.data.clear();
    ++it->second.change_stamp;
    wnf_notify(name, 1);
    return st::SUCCESS;
}

NTSYS(NtUpdateWnfStateData) {
    u64 name_ptr = c.arg(0);
    if (!name_ptr || !AddressSpace::get().readable(name_ptr, 8)) return st::ACCESS_VIOLATION;
    u64 name = *gp<u64>(name_ptr);
    if (is_system_wnf(name)) return wnf::update(c, name);
    if (is_scm_wnf(name)) return st::ACCESS_DENIED;
    u64 buf = c.arg(1);
    u32 len = c.arg32(2);
    if (len && (!buf || !AddressSpace::get().readable(buf, len))) return st::ACCESS_VIOLATION;
    std::lock_guard lk(wnf_mutex());
    WnfState& state = wnf_states()[name];
    state.data.resize(len);
    if (len) std::memcpy(state.data.data(), gp<const void>(buf), len);
    ++state.change_stamp;
    wnf_notify(name, 1);
    return st::SUCCESS;
}

NTSYS(NtQueryWnfStateData) {
    u64 name_ptr = c.arg(0);
    if (!name_ptr || !AddressSpace::get().readable(name_ptr, 8)) return st::ACCESS_VIOLATION;
    u64 name = *gp<u64>(name_ptr);
    if (is_system_wnf(name)) return wnf::query(c, name);
    u64 stamp_ptr = c.arg(3);
    u64 buf = c.arg(4);
    u64 size_ptr = c.arg(5);
    if (!size_ptr || !AddressSpace::get().writable(size_ptr, 4)) return st::ACCESS_VIOLATION;
    if (stamp_ptr && !AddressSpace::get().writable(stamp_ptr, 4)) return st::ACCESS_VIOLATION;
    if (is_scm_wnf(name)) {
        // Read-only broker view: a DWORD service-state mask plus its stamp.
        u32 stamp = 0, state = 0;
        NTSTATUS s = client().query_service_state(name, stamp, state, -1);
        if (!ok(s)) return s;
        u32 capacity = *gp<u32>(size_ptr);
        *gp<u32>(size_ptr) = 4;
        if (stamp_ptr) *gp<u32>(stamp_ptr) = stamp;
        if (capacity < 4) return st::BUFFER_TOO_SMALL;
        if (!buf || !AddressSpace::get().writable(buf, 4)) return st::ACCESS_VIOLATION;
        std::memcpy(gp<void>(buf), &state, 4);
        return st::SUCCESS;
    }
    std::lock_guard lk(wnf_mutex());
    auto it = wnf_states().find(name);
    if (it == wnf_states().end()) return st::OBJECT_NAME_NOT_FOUND;
    const WnfState& state = it->second;
    u32 capacity = *gp<u32>(size_ptr);
    u32 need = static_cast<u32>(state.data.size());
    *gp<u32>(size_ptr) = need;
    if (stamp_ptr) *gp<u32>(stamp_ptr) = state.change_stamp;
    if (capacity < need || (need && (!buf || !AddressSpace::get().writable(buf, capacity)))) {
        if (buf && capacity && !AddressSpace::get().writable(buf, capacity)) return st::ACCESS_VIOLATION;
        return st::BUFFER_TOO_SMALL;
    }
    if (need) std::memcpy(gp<void>(buf), state.data.data(), need);
    return st::SUCCESS;
}
NTSYS(NtManageHotPatch) { return st::SUCCESS; }
NTSYS(NtApphelpCacheControl) { return st::SUCCESS; }
NTSYS(NtIsUILanguageComitted) { return st::SUCCESS; }
NTSTATUS cm::capture_security(u64 addr, std::vector<u8>& out) {
    auto& vm = AddressSpace::get();
    if (!addr || !vm.readable(addr, 20)) return st::ACCESS_VIOLATION;
    u8 header[40];
    std::memcpy(header, gp<void>(addr), 20);
    if (header[0] != 1) return invalid_sd;
    bool relative = header[3] & 0x80;
    if (!relative) {
        if (!vm.readable(addr, 40)) return st::ACCESS_VIOLATION;
        std::memcpy(header + 8, gp<void>(addr + 8), 32);
    }
    out.assign(20, 0);
    std::memcpy(out.data(), header, 4);
    out[3] |= 0x80;
    for (unsigned i = 0; i < 4; ++i) {
        if ((i == 2 && !(header[2] & 16)) || (i == 3 && !(header[2] & 4))) continue;
        u64 p = 0;
        unsigned width = relative ? 4 : 8;
        std::memcpy(&p, header + width*(1+i), width);
        if (!p) continue;
        if (relative) {
            if (p < 20 || p % 4 || p + addr < addr) return invalid_sd;
            p += addr;
        }
        if (!vm.readable(p, 8)) return st::ACCESS_VIOLATION;
        u8* part = gp<u8>(p);
        unsigned n = i < 2 ? 8 + 4*part[1] : part[2] + 256*part[3];
        if (n < 8 || n % 4) return invalid_sd;
        if (!vm.readable(p, n)) return st::ACCESS_VIOLATION;
        u32 offset = out.size();
        std::memcpy(out.data() + 4*(1+i), &offset, 4);
        out.insert(out.end(), part, part + n);
    }
    return valid_security(out) ? st::SUCCESS : invalid_sd;
}

static NTSTATUS security_request(Call& c, cm::Request& req, bool set, std::shared_ptr<File>& file,
                                  bool& shared_security) {
    HandleEntry entry;
    if (!handles().entry(c.arg(0), entry)) return st::INVALID_HANDLE;
    if (entry.obj->type == ObjType::File) {
        file = std::static_pointer_cast<File>(entry.obj);
        if (file->dev == File::Dev::Pipe && file->directory && file->server_obj) shared_security = true;
        else if (file->dev != File::Dev::Disk || file->fd < 0) return st::ACCESS_DENIED;
    } else if (entry.obj->type == ObjType::Directory || entry.obj->type == ObjType::Event ||
               entry.obj->type == ObjType::Token) {
        shared_security = true;
    } else if (entry.obj->type != ObjType::Key) return st::ACCESS_DENIED;
    if (!file && !entry.obj->server_obj) return st::INVALID_HANDLE;
    req.key = entry.obj->server_obj;
    req.op = set ? cm::Command::SetSecurity : cm::Command::QuerySecurity;
    req.options = c.arg32(1);
    if (req.options & 0x50000008) return st::PRIVILEGE_NOT_HELD;
    u32 need = 0;
    if (!set) need = 0x20000; // READ_CONTROL
    if (set && (req.options & 0x13)) need |= 0x80000; // WRITE_OWNER (also mandatory label)
    if (set && (req.options & 0xa0000004)) need |= 0x40000; // WRITE_DAC
    return (entry.access & need) == need ? st::SUCCESS : st::ACCESS_DENIED;
}

NTSYS(NtQuerySecurityObject) {
    cm::Request req;
    std::shared_ptr<File> file;
    bool shared = false;
    auto s = security_request(c, req, false, file, shared);
    if (!ok(s)) return s;
    auto& vm = AddressSpace::get();
    if (!c.arg(4) || !vm.writable(c.arg(4), 4)) return st::ACCESS_VIOLATION;
    std::vector<u8> data;
    if (shared) {
        u32 granted = 0;
        s = client().object_security(req.key, 1, req.options, data, granted);
        if (!ok(s)) return s;
    } else if (file) {
        std::vector<u8> sd;
        s = disk::load(file->fd, sd);
        if (ok(s)) s = cm::query_security(sd, req.options, data);
        if (!ok(s)) return s;
    } else {
        cm::Reply reply;
        s = cm::call(req, reply);
        if (!ok(s)) return s;
        if (reply.values.size() != 1) return st::UNSUCCESSFUL;
        data = std::move(reply.values.front().data);
    }
    *gp<u32>(c.arg(4)) = data.size();
    if (c.arg32(3) < data.size()) return st::BUFFER_TOO_SMALL;
    if (!c.arg(2) || !vm.writable(c.arg(2), data.size())) return st::ACCESS_VIOLATION;
    std::memcpy(gp<void>(c.arg(2)), data.data(), data.size());
    return st::SUCCESS;
}

NTSYS(NtSetSecurityObject) {
    cm::Request req;
    std::shared_ptr<File> file;
    bool shared = false;
    auto s = security_request(c, req, true, file, shared);
    if (!ok(s)) return s;
    s = cm::capture_security(c.arg(2), req.data);
    if (!ok(s)) return s;
    if (shared) {
        u32 granted = 0;
        return client().object_security(req.key, 2, req.options, req.data, granted);
    }
    if (file) return disk::update(file->fd, req.options, req.data);
    cm::Reply reply;
    return cm::call(req, reply);
}
NTSYS(NtCreateEventPair) { return st::NOT_IMPLEMENTED; }

}  // namespace nt
