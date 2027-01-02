#include "kernel.hpp"
#include "wire/driver_io.hpp"
#include "key_security.hpp"
#include "process_start.hpp"
#include <cstdio>
#include <cstdlib>
#include <map>
#include <strings.h>
#include <utility>

namespace nt::driver {
Kernel& kernel() {
    static Kernel state;
    return state;
}

// Do not unwind a C++ exception through a native PE frame.
void require(bool condition, const char* message) {
    if (!condition) {
        std::fprintf(stderr, "driver: %s\n", message);
        std::exit(1);
    }
}
void check_callback(u64 address) {
    require(kernel().image.executable(address), "callback outside executable driver section");
}
UnicodeString unicode(std::u16string_view value) {
    require(value.size() <= 0x7fff, "oversized Unicode string");
    auto bytes = static_cast<u16>(value.size() * 2);
    return {bytes, bytes, 0, reinterpret_cast<u64>(value.data())};
}

namespace {
#define NTAPI __attribute__((ms_abi))
struct DeviceName {
    u64 id;
    std::u16string path;
};
std::map<Device*, DeviceName> devices;
u64 next_device = 1;
std::map<void*, u32> pool;
std::map<void*, std::vector<u8>> descriptors;
Kernel::Process* PsInitialSystemProcess = &kernel().system;
u64 MmUserProbeAddress = 0x7fffffff0000ull;

NTSTATUS NTAPI ZwAllocateLocallyUniqueId(u64* id) {
    static u64 next = 0x1000;
    *id = next++;
    return st::SUCCESS;
}
i32 NTAPI _stricmp(const char* a, const char* b) { return strcasecmp(a, b); }
void NTAPI RtlRunOnceInitialize(u64* once) { *once = 0; }
i32 NTAPI RtlCompareUnicodeString(const UnicodeString* left, const UnicodeString* right, u8 insensitive) {
    auto a = read_ustr(reinterpret_cast<u64>(left));
    auto b = read_ustr(reinterpret_cast<u64>(right));
    return insensitive ? upcase(std::move(a)).compare(upcase(std::move(b))) : a.compare(b);
}

NTSTATUS NTAPI IoCreateDevice(Driver* driver, u32 extra, UnicodeString* name, u32 type,
                              u32 characteristics, u8 exclusive, Device** out) {
    auto path = read_ustr(reinterpret_cast<u64>(name));
    if (extra > UINT16_MAX - sizeof(Device)) return st::INVALID_PARAMETER;
    if (!path.empty() && kernel().find(path)) return st::OBJECT_NAME_COLLISION;
    auto* d = static_cast<Device*>(std::calloc(1, sizeof(Device) + extra));
    if (!d) return st::INSUFFICIENT_RESOURCES;
    d->type = 3;
    d->size = sizeof(Device) + extra;
    d->driver = driver;
    d->next = driver->devices;
    d->extension = extra ? d + 1 : nullptr;
    d->device_type = type;
    d->characteristics = characteristics;
    d->flags = 0x80 | (exclusive ? 8 : 0) | (name ? 0x40 : 0);
    d->stack_size = 1;
    driver->devices = *out = d;
    std::printf("IoCreateDevice %s type=%#x\n", narrow(path).c_str(), type);
    devices.emplace(d, DeviceName{next_device++, upcase(std::move(path))});
    return st::SUCCESS;
}
void NTAPI IoDeleteDevice(Device* d) {
    require(devices.erase(d) && !d->references, "deleting unknown or busy device");
    auto** link = &d->driver->devices;
    while (*link && *link != d) link = &(*link)->next;
    require(*link == d, "device not linked");
    *link = d->next;
    std::free(d);
}
void* NTAPI ExAllocatePool2(u64 flags, size_t bytes, u32 tag) {
    // Local non-executable paged/nonpaged allocations; no special pool or quota.
    if (!tag || !bytes || (flags & ~(0x100ull | 0x40ull | 3ull))) return nullptr;
    void* p = std::calloc(1, bytes);
    if (p) pool.emplace(p, tag);
    return p;
}
void NTAPI ExFreePoolWithTag(void* p, u32 tag) {
    auto it = pool.find(p);
    require(it != pool.end() && (!tag || it->second == tag), "unknown pool allocation or tag");
    pool.erase(it);
    std::free(p);
}

// Non-recursive push locks on the sole dispatch thread. A contended acquire
// would deadlock this host; diagnose it rather than continuing unlocked.
void NTAPI ExAcquirePushLockExclusiveEx(u64* lock, u32 flags) {
    require(!flags && !*lock, "unsupported or recursive push lock acquisition");
    *lock = 1;
    ++kernel().locks;
}
void NTAPI ExReleasePushLockExclusiveEx(u64* lock, u32 flags) {
    require(!flags && *lock == 1 && kernel().locks, "unbalanced push lock release");
    *lock = 0;
    --kernel().locks;
}
void NTAPI ExAcquirePushLockSharedEx(u64* lock, u32 flags) {
    require(!flags && (!*lock || *lock > 1), "contended shared lock");
    *lock = (*lock + 16) | 1;
    ++kernel().locks;
}
void NTAPI ExReleasePushLockSharedEx(u64* lock, u32 flags) {
    require(!flags && *lock >= 17 && kernel().locks, "unbalanced shared lock release");
    *lock = *lock == 17 ? 0 : *lock - 16;
    --kernel().locks;
}
void NTAPI KeEnterCriticalRegion() { ++kernel().critical_depth; }
void NTAPI KeLeaveCriticalRegion() {
    require(kernel().critical_depth, "unbalanced KeLeaveCriticalRegion");
    --kernel().critical_depth;
}
u8 NTAPI KeGetCurrentIrql() { return kernel().irql; }
u8 NTAPI ExGetPreviousMode() { return kernel().mode; }
Kernel::Process* NTAPI IoGetRequestorProcess(Irp* irp) {
    return irp->thread ? static_cast<Kernel::Thread*>(irp->thread)->process : nullptr;
}

// Only default, non-inherited descriptors for the host's local principal.
NTSTATUS NTAPI SeAssignSecurityEx(void* parent, void* supplied, void** out, void* guid,
                                 u8 directory, u32 flags, void* subject, const cm::Mapping* mapping, u32 type) {
    if (parent || supplied || guid || directory || (flags & ~0x700u)) return st::NOT_SUPPORTED;
    std::vector<u8> sd;
    auto s = cm::create_object_security(kLocalSystemSid, sd, *mapping);
    if (!ok(s)) return s;
    *out = sd.data();
    descriptors.emplace(*out, std::move(sd));
    return st::SUCCESS;
}
NTSTATUS NTAPI ObLogSecurityDescriptor(void* sd, void** out, u32 bias) {
    auto it = descriptors.find(sd);
    if (bias != 1 || it == descriptors.end()) return st::INVALID_PARAMETER;
    auto copy = it->second;
    *out = copy.data();
    descriptors.emplace(*out, std::move(copy));
    return st::SUCCESS;
}
void NTAPI ObDereferenceSecurityDescriptor(void* sd, u32 count) {
    require(count == 1 && descriptors.erase(sd), "invalid security descriptor release");
}
NTSTATUS NTAPI SeDeassignSecurity(void** sd) {
    ObDereferenceSecurityDescriptor(*sd, 1);
    *sd = nullptr;
    return st::SUCCESS;
}
} // namespace

Device* Kernel::find(std::u16string_view name) {
    auto key = upcase(std::u16string(name));
    for (auto& [d, name] : devices) if (name.path == key) return d;
    return nullptr;
}
Device* Kernel::device(u64 id) const {
    for (auto& [d, name] : devices)
        if (name.id == id && !name.path.empty() && !(d->flags & 0x80)) return d;
    return nullptr;
}
bool Kernel::publish_devices(int socket) const {
    for (const auto& [d, name] : devices) {
        if (name.path.empty() || (d->flags & 0x80)) continue;
        auto size = static_cast<u32>(name.path.size() * sizeof(char16_t));
        if (size > driver_io::InlineLimit || !driver_io::send_result(socket, {0, st::SUCCESS, size, name.id},
                {reinterpret_cast<const u8*>(name.path.data()), size})) return false;
    }
    return driver_io::send_result(socket, {});
}
void Kernel::check_idle() const {
    require(!critical_depth && !locks && !irql, "driver returned holding a lock or raised IRQL");
}
void Kernel::check_unloaded() const {
    check_idle();
    check_io();
    check_objects();
    check_memory();
    require(!driver.devices && devices.empty(), "driver leaked devices");
    require(pool.empty() && descriptors.empty(), "driver leaked pool or security descriptors");
}

u64 resolve(std::string_view name) {
#define EXPORT(symbol) if (name == #symbol) return reinterpret_cast<u64>(&symbol)
    EXPORT(_stricmp);
    EXPORT(ZwAllocateLocallyUniqueId);
    EXPORT(ExAcquirePushLockSharedEx);
    EXPORT(ExReleasePushLockSharedEx);
    EXPORT(RtlRunOnceInitialize);
    EXPORT(RtlCompareUnicodeString);
    EXPORT(IoCreateDevice);
    EXPORT(IoDeleteDevice);
    EXPORT(ExAllocatePool2);
    EXPORT(ExFreePoolWithTag);
    EXPORT(KeEnterCriticalRegion);
    EXPORT(KeLeaveCriticalRegion);
    EXPORT(KeGetCurrentIrql);
    EXPORT(ExGetPreviousMode);
    EXPORT(ExAcquirePushLockExclusiveEx);
    EXPORT(ExReleasePushLockExclusiveEx);
    EXPORT(IoGetRequestorProcess);
    EXPORT(PsInitialSystemProcess);
    EXPORT(MmUserProbeAddress);
    EXPORT(SeAssignSecurityEx);
    EXPORT(ObLogSecurityDescriptor);
    EXPORT(SeDeassignSecurity);
    EXPORT(ObDereferenceSecurityDescriptor);
#undef EXPORT
    if (auto address = resolve_objects(name)) return address;
    if (auto address = resolve_memory(name)) return address;
    return resolve_io(name);
}
} // namespace nt::driver
