#include "boot.hpp"

#include <asm/prctl.h>
#include <cerrno>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <sys/random.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <thread>

#include "fs.hpp"
#include "console.hpp"
#include "kernel_client.hpp"
#include "ntsync.hpp"
#include "log.hpp"
#include "registry.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif
namespace nt {

BootConfig g_config;
NtdllEntry g_ntdll;

static u8* g_kusd_rw = nullptr;
static constexpr u64 kEpochDelta = 116444736000000000ull;  // 1601-01-01 to 1970-01-01 in 100 ns

static u64 now_100ns(clockid_t clk) {
    timespec ts;
    clock_gettime(clk, &ts);
    return static_cast<u64>(ts.tv_sec) * 10000000ull + ts.tv_nsec / 100;
}

u64 system_time_100ns() { return now_100ns(CLOCK_REALTIME) + kEpochDelta; }
u64 interrupt_time_100ns() { return now_100ns(CLOCK_BOOTTIME); }
u64 perf_counter_100ns() { return now_100ns(CLOCK_MONOTONIC); }

// ---- KUSER_SHARED_DATA --------------------------------------------------------------------
// Offsets from the Windows 11 26H2 x64 _KUSER_SHARED_DATA layout.
namespace kusd {
constexpr u32 TickCountMultiplier = 0x004, InterruptTime = 0x008, SystemTime = 0x014, TimeZoneBias = 0x020,
              ImageNumberLow = 0x02C, ImageNumberHigh = 0x02E, NtSystemRoot = 0x030, TimeZoneId = 0x240,
              NtBuildNumber = 0x260, NtProductType = 0x264, ProductTypeIsValid = 0x268,
              NativeProcessorArchitecture = 0x26A, NtMajorVersion = 0x26C, NtMinorVersion = 0x270,
              ProcessorFeatures = 0x274, SuiteMask = 0x2D0, CyclesPerYield = 0x2D6, ActiveConsoleId = 0x2D8,
              NumberOfPhysicalPages = 0x2E8, QpcFrequency = 0x300, SystemCall = 0x308, TickCount = 0x320,
              Cookie = 0x330, ActiveProcessorCount = 0x3C0, ActiveGroupCount = 0x3C4;
}

static void put_ksystem_time(u8* at, u64 v) {
    auto* p = reinterpret_cast<volatile u32*>(at);
    p[2] = static_cast<u32>(v >> 32);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    p[0] = static_cast<u32>(v);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    p[1] = static_cast<u32>(v >> 32);
}

static void update_kusd() {
    u64 it = interrupt_time_100ns();
    put_ksystem_time(g_kusd_rw + kusd::InterruptTime, it);
    put_ksystem_time(g_kusd_rw + kusd::SystemTime, system_time_100ns());
    u64 ticks = it / 156250;  // 15.625 ms ticks
    put_ksystem_time(g_kusd_rw + kusd::TickCount, ticks);
}

static void keep_time() {
    for (;;) {
        update_kusd();
        usleep(4000);
    }
}

static void setup_kusd() {
    int fd = static_cast<int>(syscall(SYS_memfd_create, "kusd", MFD_CLOEXEC | MFD_NOEXEC_SEAL));
    if (fd < 0 || ftruncate(fd, kPage) != 0) {
        logf("fatal: cannot create shared page for KUSER_SHARED_DATA");
        _exit(70);
    }
    void* alias = mmap(nullptr, kPage, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (alias == MAP_FAILED) {
        logf("fatal: cannot map KUSER alias");
        _exit(70);
    }
    g_kusd_rw = static_cast<u8*>(alias);
    std::memset(g_kusd_rw, 0, kPage);

    u64 at = kUserSharedData;
    NTSTATUS s = AddressSpace::get().map_view(at, kPage, MEM_PRIVATE, PAGE_READONLY, fd, 0, true, nullptr);
    if (!nt::ok(s)) {
        logf("fatal: cannot map KUSER_SHARED_DATA at 0x7FFE0000 (0x%x)", s);
        _exit(70);
    }
    ::close(fd);

    u8* k = g_kusd_rw;
    *reinterpret_cast<u32*>(k + kusd::TickCountMultiplier) = 0x0FA00000;
    *reinterpret_cast<u16*>(k + kusd::ImageNumberLow) = 0x8664;
    *reinterpret_cast<u16*>(k + kusd::ImageNumberHigh) = 0x8664;
    const char16_t* root = u"C:\\Windows";
    std::memcpy(k + kusd::NtSystemRoot, root, 2 * (std::char_traits<char16_t>::length(root) + 1));
    *reinterpret_cast<u32*>(k + kusd::NtBuildNumber) = g_config.build;
    *reinterpret_cast<u32*>(k + kusd::NtProductType) = 1;  // NtProductWinNt
    k[kusd::ProductTypeIsValid] = 1;
    *reinterpret_cast<u16*>(k + kusd::NativeProcessorArchitecture) = 9;  // PROCESSOR_ARCHITECTURE_AMD64
    *reinterpret_cast<u32*>(k + kusd::NtMajorVersion) = 10;
    *reinterpret_cast<u32*>(k + kusd::NtMinorVersion) = 0;
    // Common x86_64 feature flags: CX8/MMX/SSE/SSE2/RDTSC/NX/SSE3/CMPXCHG16B/XSAVE/RDWRFSGSBASE/FASTFAIL/RDRAND/RDTSCP/SSSE3/SSE4/AVX.
    for (int f : {2, 3, 6, 8, 9, 10, 12, 13, 14, 15, 17, 22, 23, 28, 32, 36, 37, 38, 39, 40})
        k[kusd::ProcessorFeatures + f] = 1;
    *reinterpret_cast<u32*>(k + kusd::SuiteMask) = 0x110;
    *reinterpret_cast<u16*>(k + kusd::CyclesPerYield) = 10;
    *reinterpret_cast<u32*>(k + kusd::ActiveConsoleId) = 1;
    *reinterpret_cast<u32*>(k + kusd::NumberOfPhysicalPages) =
        static_cast<u32>(sysconf(_SC_PHYS_PAGES) * (sysconf(_SC_PAGESIZE) / 4096));
    *reinterpret_cast<i64*>(k + kusd::QpcFrequency) = 10000000;
    *reinterpret_cast<u32*>(k + kusd::SystemCall) = 0;  // use the syscall instruction
    u32 cookie = 0;
    if (::getrandom(&cookie, sizeof(cookie), 0) != static_cast<ssize_t>(sizeof(cookie)))
        cookie = static_cast<u32>(now_100ns(CLOCK_MONOTONIC) * 2654435761u);
    *reinterpret_cast<u32*>(k + kusd::Cookie) = cookie | 1;
    *reinterpret_cast<u32*>(k + kusd::ActiveProcessorCount) = g_config.cpus;
    k[kusd::ActiveGroupCount] = 1;
    update_kusd();

    std::thread([] { keep_time(); }).detach();
}

// ---- helpers ------------------------------------------------------------------------------

static u64 alloc_guest(u64 size, u32 prot = PAGE_READWRITE) {
    u64 base = 0, sz = size;
    NTSTATUS s = AddressSpace::get().allocate(base, sz, MEM_RESERVE | MEM_COMMIT, prot);
    if (!nt::ok(s)) {
        logf("fatal: out of memory allocating 0x%llx", static_cast<unsigned long long>(size));
        _exit(70);
    }
    return base;
}

static u64 load_file_readonly(const std::string& host, u64* size_out = nullptr) {
    int fd = ::open(host.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    struct stat sb;
    fstat(fd, &sb);
    u64 sz = std::max<u64>(static_cast<u64>(sb.st_size), 1);
    u64 base = alloc_guest(sz);
    u64 off = 0;
    while (off < static_cast<u64>(sb.st_size)) {
        ssize_t n = pread(fd, gp<void>(base + off), sb.st_size - off, off);
        if (n <= 0) break;
        off += static_cast<u64>(n);
    }
    ::close(fd);
    u64 b = base, s = sz;
    u32 old;
    AddressSpace::get().protect(b, s, PAGE_READONLY, old);
    if (size_out) *size_out = static_cast<u64>(sb.st_size);
    return base;
}

static std::string system32_file(const char* name) {
    ResolvedPath rp;
    resolve_nt_path(u"\\??\\C:\\Windows\\System32\\" + widen(name), rp);
    return rp.exists ? rp.host : std::string();
}

static void put_ustr(u64 at, u64& pool, const std::u16string& s, u16 capacity = 0) {
    auto* us = gp<UnicodeString>(at);
    us->Length = static_cast<u16>(s.size() * 2);
    us->MaximumLength = std::max(capacity, static_cast<u16>(s.size() * 2 + 2));
    us->pad = 0;
    us->Buffer = pool;
    std::memcpy(gp<void>(pool), s.data(), s.size() * 2);
    *gp<char16_t>(pool + s.size() * 2) = 0;
    pool += align_up(std::max<size_t>(capacity, s.size() * 2 + 2), 8);
}

std::shared_ptr<SectionImage> open_image_section(const std::u16string& nt_path, NTSTATUS& status) {
    ResolvedPath rp;
    status = resolve_nt_path(nt_path, rp);
    if (!nt::ok(status)) return nullptr;
    if (!rp.exists || rp.is_dir) {
        status = st::OBJECT_NAME_NOT_FOUND;
        return nullptr;
    }
    int fd = ::open(rp.host.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        status = st::ACCESS_DENIED;
        return nullptr;
    }
    auto sec = std::make_shared<SectionImage>();
    sec->image = true;
    sec->fd = fd;
    sec->owns_fd = true;
    sec->host_path = rp.host;
    sec->nt_path = nt_path;
    sec->attrs = SEC_IMAGE;
    sec->prot = PAGE_EXECUTE_WRITECOPY;
    status = read_image_info(fd, sec->img);
    if (!nt::ok(status)) return nullptr;
    sec->size = sec->img.size_of_image;
    return sec;
}

static std::shared_ptr<SectionImage> g_exe;
SectionImage& exe_image() { return *g_exe; }

// ---- threads ------------------------------------------------------------------------------

namespace teb {
constexpr u32 ExceptionList = 0x0, StackBase = 0x8, StackLimit = 0x10, Self = 0x30, ClientId = 0x40,
              Peb = 0x60, CurrentLocale = 0x108, ActivationStack = 0x290, ActivationContextStackPointer = 0x2C8,
              GdiTebBatch = 0x2F0, RealClientId = 0x7D8, StaticUnicodeString = 0x1258, StaticUnicodeBuffer = 0x1268,
              DeallocationStack = 0x1478, SameTebFlags = 0x17EE;
}

NTSTATUS setup_thread_memory(Thread* th, u64 reserve) {
    auto& as = AddressSpace::get();
    u64 t = 0, ts = 0x2000;
    NTSTATUS s = as.allocate(t, ts, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!nt::ok(s)) return s;
    if (!reserve) reserve = 1u << 20;
    reserve = align_up(reserve, kAllocationGranularity);
    if (reserve < 0x100000) reserve = 0x100000;
    if (reserve > 16u << 20) reserve = 16u << 20;
    u64 sb = 0, ss = reserve;
    s = as.allocate(sb, ss, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!nt::ok(s)) {
        as.free(t, ts, MEM_RELEASE);
        return s;
    }
    th->teb = t;
    th->stack_alloc = sb;
    th->stack_base = sb + ss;

    std::memset(gp<void>(t), 0, 0x2000);
    *gp<u64>(t + teb::ExceptionList) = ~0ull;
    *gp<u64>(t + teb::StackBase) = sb + ss;
    *gp<u64>(t + teb::StackLimit) = sb;
    *gp<u64>(t + teb::Self) = t;
    *gp<u64>(t + teb::ClientId) = process().pid;
    *gp<u64>(t + teb::ClientId + 8) = th->tid;
    *gp<u64>(t + teb::RealClientId) = process().pid;
    *gp<u64>(t + teb::RealClientId + 8) = th->tid;
    *gp<u64>(t + teb::Peb) = process().peb;
    *gp<u32>(t + teb::CurrentLocale) = g_config.lcid;
    *gp<u64>(t + teb::ActivationContextStackPointer) = t + teb::ActivationStack;
    u64 cache = t + teb::ActivationStack + 8;
    *gp<u64>(cache) = cache;
    *gp<u64>(cache + 8) = cache;
    *gp<u32>(t + teb::ActivationStack + 0x18) = 2;
    *gp<u32>(t + teb::GdiTebBatch) = 0x4D8;
    auto* us = gp<UnicodeString>(t + teb::StaticUnicodeString);
    us->Length = 0;
    us->MaximumLength = 261 * 2;
    us->pad = 0;
    us->Buffer = t + teb::StaticUnicodeBuffer;
    *gp<u64>(t + teb::DeallocationStack) = sb;
    return st::SUCCESS;
}

// ---- the process --------------------------------------------------------------------------

static std::u16string quote_arg(const std::u16string& a) {
    if (!a.empty() && a.find_first_of(u" \t\"") == std::u16string::npos) return a;
    std::u16string o = u"\"";
    size_t bs = 0;
    for (char16_t c : a) {
        if (c == u'\\') {
            ++bs;
            continue;
        }
        if (c == u'"') o.append(bs * 2 + 1, u'\\');
        else o.append(bs, u'\\');
        bs = 0;
        o += c;
    }
    o.append(bs * 2, u'\\');
    return o + u"\"";
}

std::u16string command_line(const std::vector<std::u16string>& argv) {
    std::u16string line;
    for (size_t i = 0; i < argv.size(); ++i) {
        if (i) line += u' ';
        line += quote_arg(argv[i]);
    }
    return line;
}

// RTL_USER_PROCESS_PARAMETERS offsets (x64).
namespace upp {
constexpr u32 MaximumLength = 0x0, Length = 0x4, Flags = 0x8, DebugFlags = 0xC, ConsoleHandle = 0x10,
              ConsoleFlags = 0x18, StandardInput = 0x20, StandardOutput = 0x28, StandardError = 0x30,
              CurrentDirectory = 0x38, CurrentDirectoryHandle = 0x48, DllPath = 0x50, ImagePathName = 0x60,
              CommandLine = 0x70, Environment = 0x80, StartingX = 0x88, ShowWindowFlags = 0xA8, WindowTitle = 0xB0,
              DesktopInfo = 0xC0, ShellInfo = 0xD0, RuntimeData = 0xE0, EnvironmentSize = 0x3F0, Size = 0x448;
}

// PEB offsets (x64).
namespace peb {
constexpr u32 Mutant = 0x8, ImageBaseAddress = 0x10, ProcessParameters = 0x20, ApiSetMap = 0x68,
              AnsiCodePageData = 0xA0, OemCodePageData = 0xA8, UnicodeCaseTableData = 0xB0,
              NumberOfProcessors = 0xB8, CriticalSectionTimeout = 0xC0, HeapSegmentReserve = 0xC8,
              HeapSegmentCommit = 0xD0, HeapDeCommitTotalFreeThreshold = 0xD8,
              HeapDeCommitFreeBlockThreshold = 0xE0, MaximumNumberOfHeaps = 0xEC, ProcessHeaps = 0xF0,
              OSMajorVersion = 0x118, OSMinorVersion = 0x11C, OSBuildNumber = 0x120, OSPlatformId = 0x124,
              ImageSubsystem = 0x128, ImageSubsystemMajorVersion = 0x12C, ImageSubsystemMinorVersion = 0x130,
              ActiveProcessAffinityMask = 0x138, SessionId = 0x2C0, ActivationContextData = 0x2F8,
              ActiveCodePage = 0x34C, OemCodePage = 0x34E;
constexpr u32 kHeapsArray = 0x800;
}

static std::vector<std::u16string> default_environment() {
    std::string cpus = std::to_string(g_config.cpus);
    std::vector<std::string> e = {
        "ALLUSERSPROFILE=C:\\ProgramData",
        "APPDATA=C:\\Users\\user\\AppData\\Roaming",
        "COMPUTERNAME=NTEMU",
        "ComSpec=C:\\Windows\\system32\\cmd.exe",
        "HOMEDRIVE=C:",
        "HOMEPATH=\\Users\\user",
        "LOCALAPPDATA=C:\\Users\\user\\AppData\\Local",
        "NUMBER_OF_PROCESSORS=" + cpus,
        "OS=Windows_NT",
        "Path=C:\\Windows\\system32;C:\\Windows;C:\\Windows\\System32\\Wbem",
        "PATHEXT=.COM;.EXE;.BAT;.CMD",
        "PROCESSOR_ARCHITECTURE=AMD64",
        "ProgramData=C:\\ProgramData",
        "ProgramFiles=C:\\Program Files",
        "ProgramFiles(x86)=C:\\Program Files (x86)",
        "PUBLIC=C:\\Users\\Public",
        "SystemDrive=C:",
        "SystemRoot=C:\\Windows",
        "TEMP=C:\\Temp",
        "TMP=C:\\Temp",
        "USERDOMAIN=NTEMU",
        "USERNAME=user",
        "USERPROFILE=C:\\Users\\user",
        "windir=C:\\Windows",
    };
    std::vector<std::u16string> out;
    for (auto& s : e) out.push_back(widen(s));
    std::sort(out.begin(), out.end(), [](const std::u16string& a, const std::u16string& b) { return upcase(a) < upcase(b); });
    return out;
}



void csr_init();

static void insert_inherited_handles(const std::vector<InheritedHandle>& inherited) {
    for (const auto& ih : inherited) {
        if (ih.kind == 2) {
            auto f = std::make_shared<File>();
            f->fd = ::open("/dev/null", O_RDWR | O_CLOEXEC);
            if (f->fd < 0) continue;
            f->owns_fd = true;
            f->dev = File::Dev::Null;
            f->access = ih.access;
            f->options = 0x20;  // synchronous, non-alertable
            handles().insert_at(ih.handle, f, ih.access, ih.attributes);
            continue;
        }
        if (ih.kind == 1) {
            auto f = console_make_file(static_cast<ConKind>(ih.con_kind), ih.console_sock);
            if (!handles().insert_at(ih.handle, f, ih.access, ih.attributes)) {
                LOG_TRACE("[boot] inherited console handle %llu slot occupied",
                          (unsigned long long)ih.handle);
            }
            continue;
        }
        auto di = client().describe_object(ih.objid);
        if (!ok(di.status)) {
            LOG_TRACE("[boot] inherited handle %llu describe failed 0x%x",
                      (unsigned long long)ih.handle, di.status);
            continue;
        }
        std::shared_ptr<Object> obj;
        switch (static_cast<ObjType>(di.type)) {
            case ObjType::File: {
                auto f = std::make_shared<File>();
                f->fd = di.fd;
                di.fd = -1;
                f->owns_fd = f->fd >= 0;
                f->directory = (di.aux & 1) != 0;
                f->delete_on_close = (di.aux & 2) != 0;
                f->dev = File::Dev::Disk;
                f->host_path = di.s1;
                f->nt_path = di.u1;
                f->access = static_cast<u32>(di.v[0]);
                f->options = static_cast<u32>(di.v[1]);
                obj = f;
                break;
            }
            case ObjType::Pipe: {
                auto f = std::make_shared<File>();
                f->fd = di.fd;
                di.fd = -1;
                f->owns_fd = f->fd >= 0;
                f->dev = File::Dev::Pipe;
                f->pipe_name = di.u1;
                f->pipe_server_end = di.v[0] == 0;
                f->pipe_message = di.v[3];
                f->pipe_read_message = di.v[4];
                f->options = static_cast<u32>(di.v[2]);
                f->nt_path = di.u1;
                obj = f;
                break;
            }
            case ObjType::Section: {
                auto sec = std::make_shared<SectionImage>();
                sec->image = di.v[0] != 0;
                sec->attrs = static_cast<u32>(di.v[1]);
                sec->prot = static_cast<u32>(di.v[2]);
                sec->size = di.v[3];
                sec->nt_path = di.u1;
                sec->host_path = narrow(di.u2);
                sec->fd = di.fd;
                di.fd = -1;
                sec->owns_fd = sec->fd >= 0;
                if (sec->image && sec->fd >= 0) {
                    NTSTATUS is = read_image_info(sec->fd, sec->img);
                    if (!nt::ok(is)) {
                        LOG_TRACE("[boot] inherited image section invalid 0x%x", is);
                    }
                }
                obj = sec;
                break;
            }
            case ObjType::Event:
                obj = std::make_shared<Event>();
                break;
            case ObjType::Mutant:
                obj = std::make_shared<Mutant>();
                break;
            case ObjType::Semaphore:
                obj = std::make_shared<Semaphore>();
                break;
            case ObjType::Process: {
                auto p = std::make_shared<Process>();
                p->pid = di.v[0];
                p->parent_pid = di.v[1];
                p->create_time = di.v[2];
                p->host_pid = di.v[3];
                p->image_path = di.u1;
                obj = p;
                break;
            }
            case ObjType::Thread: {
                auto t = std::make_shared<Thread>();
                t->pid = di.v[0];
                t->tid = di.v[1];
                t->teb = di.v[2];
                t->start = di.v[3];
                t->param = di.v[4];
                t->create_time = di.v[5];
                t->suspended.store((di.aux & 1) != 0);
                obj = t;
                break;
            }
            case ObjType::Directory:
                obj = std::make_shared<Object>(ObjType::Directory);
                break;
            case ObjType::SymbolicLink:
                obj = std::make_shared<SymbolicLink>(di.u1);
                break;
            case ObjType::Port: {
                auto p = std::make_shared<Port>();
                p->csr = (di.aux & 1) != 0;
                obj = p;
                break;
            }
            default:
                obj = std::make_shared<Object>(static_cast<ObjType>(di.type));
                break;
        }
        if (obj->type == ObjType::File && !(static_cast<File&>(*obj).options & 0x30)) {
            obj->sync_fd = ntsync::create_event(ntsync_device_fd(), true, true);
            if (obj->sync_fd < 0) {
                client().release_object(ih.objid);
                continue;
            }
        }
        if (is_waitable_type(obj->type) || obj->type == ObjType::IoCompletion) {
            NTSTATUS fs = client().get_sync_fd(ih.objid, obj->sync_fd);
            if (!nt::ok(fs) || obj->sync_fd < 0) {
                LOG_TRACE("[boot] inherited handle %llu ntsync fd failed 0x%x",
                          (unsigned long long)ih.handle, fs);
                if (di.fd >= 0) ::close(di.fd);
                client().release_object(ih.objid);
                continue;
            }
        }
        obj->server_obj = ih.objid;
        if (!handles().insert_at(ih.handle, obj, ih.access, ih.attributes)) {
            LOG_TRACE("[boot] inherited handle %llu slot occupied", (unsigned long long)ih.handle);
            if (di.fd >= 0) ::close(di.fd);
            client().release_object(ih.objid);
        }
    }
}

// Secondary threads also need loader TLS setup and DLL_THREAD_ATTACH notifications.
static void enter_loader(u64 stack_base, u64 start, u64 param) {
    Context ctx{};
    ctx.ContextFlags = CONTEXT_ALL;
    ctx.MxCsr = 0x1F80;
    ctx.FltSave[0] = 0x7F;  // x87 control word 0x027F
    ctx.FltSave[1] = 0x02;
    ctx.SegCs = 0x33;
    ctx.SegDs = ctx.SegEs = ctx.SegGs = ctx.SegSs = 0x2B;
    ctx.SegFs = 0x53;
    ctx.EFlags = 0x202;
    ctx.Rip = g_ntdll.RtlUserThreadStart;
    ctx.Rcx = start;
    ctx.Rdx = param;
    ctx.Rsp = align_down(stack_base - 0x100, 16) - 8;
    u64 ctx_at = align_down(stack_base - 0x2000, 16);
    std::memcpy(gp<void>(ctx_at), &ctx, sizeof(ctx));
    // Ensure LdrInitializeThunk starts on a fresh stack below the CONTEXT with a return address slot.
    u64 init_rsp = ctx_at - 8;
    *gp<u64>(init_rsp) = 0;
    enter_guest(ctx_at, g_ntdll.base, init_rsp, g_ntdll.LdrInitializeThunk);
}

[[noreturn]] static void boot_process(const ProcIds& ids, const BootSpec& spec, u64 auth, u64 parent_pid,
                                      u64 create_time, const std::vector<InheritedHandle>& inherited) {
    auto& as = AddressSpace::get();
    if (ntsync_device_fd() < 0) {
        logf("fatal: /dev/ntsync is required on Linux 7.1+");
        _exit(70);
    }
    auto proc_ptr = std::make_shared<Process>();
    registry_init(fs_root());
    // Offline SYSTEM hives lack the active computer name and TCP/IP host
    // identity normally populated at boot. Preserve configured guest values.
    {
        constexpr char16_t host[] = u"NTEMU";
        constexpr char16_t domain[] = u"";
        RegKeyInfo key;
        RegValue value;
        bool created;
        auto active = u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName";
        if ((ok(registry_open(active, key)) || ok(registry_create(active, {}, key, created))) &&
            registry_get_value(key.id, u"ComputerName", value) == st::OBJECT_NAME_NOT_FOUND)
            registry_set_value(key.id, u"ComputerName", 1, host, sizeof(host));
        if (ok(registry_open(u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Tcpip\\Parameters", key))) {
            if (registry_get_value(key.id, u"Hostname", value) == st::OBJECT_NAME_NOT_FOUND)
                registry_set_value(key.id, u"Hostname", 1, host, sizeof(host));
            if (registry_get_value(key.id, u"Domain", value) == st::OBJECT_NAME_NOT_FOUND)
                registry_set_value(key.id, u"Domain", 1, domain, sizeof(domain));
        }
    }
    proc_ptr->pid = ids.pid;
    proc_ptr->parent_pid = parent_pid;
    proc_ptr->host_pid = static_cast<u64>(::getpid());
    proc_ptr->create_time = create_time;
    proc_ptr->server_obj = ids.proc_obj;
    NTSTATUS psync = client().get_sync_fd(ids.proc_obj, proc_ptr->sync_fd);
    if (!nt::ok(psync) || proc_ptr->sync_fd < 0) {
        logf("fatal: cannot acquire ntsync process handle (0x%x)", psync);
        _exit(70);
    }
    proc_ptr->auth = auth;
    proc_ptr->image_path = spec.image;
    proc_ptr->command_line = spec.cmdline;
    set_process_ref(proc_ptr);
    auto& proc = *proc_ptr;

    setup_kusd();
    csr_init();

    // ntdll first: it tells us the system call numbers of this Windows build.
    NTSTATUS s;
    auto ntdll = open_image_section(u"\\??\\C:\\Windows\\System32\\ntdll.dll", s);
    if (!ntdll) {
        logf("fatal: cannot open ntdll.dll under %s (0x%x)", fs_root().c_str(), s);
        _exit(70);
    }
    u64 nb = 0;
    s = map_image(ntdll, nb);
    if (!nt::ok(s)) {
        logf("fatal: cannot map ntdll.dll (0x%x)", s);
        _exit(70);
    }
    g_ntdll.base = nb;
    g_ntdll.LdrInitializeThunk = pe_export(nb, "LdrInitializeThunk");
    g_ntdll.RtlUserThreadStart = pe_export(nb, "RtlUserThreadStart");
    g_ntdll.KiUserExceptionDispatcher = pe_export(nb, "KiUserExceptionDispatcher");
    g_ntdll.KiUserApcDispatcher = pe_export(nb, "KiUserApcDispatcher");
    g_ntdll.KiUserCallbackDispatcher = pe_export(nb, "KiUserCallbackDispatcher");
    g_ntdll.LdrSystemDllInitBlock = pe_export(nb, "LdrSystemDllInitBlock");
    if (!g_ntdll.LdrInitializeThunk || !g_ntdll.RtlUserThreadStart) {
        logf("fatal: ntdll.dll lacks its entry points");
        _exit(70);
    }
    note_module(nb, ntdll->img.size_of_image, u"ntdll.dll");
    LOG_INFO("[boot] ntdll at %llx, LdrInitializeThunk %llx, RtlUserThreadStart %llx",
             (unsigned long long)nb, (unsigned long long)g_ntdll.LdrInitializeThunk,
             (unsigned long long)g_ntdll.RtlUserThreadStart);
    bind_syscalls(nb, "ntdll.dll");

    // The program.
    std::u16string image_nt = dos_to_nt(spec.image);
    g_exe = open_image_section(image_nt, s);
    if (!g_exe) {
        logf("fatal: cannot open %s (0x%x)", narrow(spec.image).c_str(), s);
        _exit(70);
    }
    if (g_exe->img.machine != IMAGE_FILE_MACHINE_AMD64) {
        logf("fatal: %s is not an AMD64 program (machine 0x%x)", narrow(spec.image).c_str(), g_exe->img.machine);
        _exit(70);
    }
    u64 eb = 0;
    s = map_image(g_exe, eb);
    if (!nt::ok(s)) {
        logf("fatal: cannot map %s (0x%x)", narrow(spec.image).c_str(), s);
        _exit(70);
    }
    note_module(eb, g_exe->img.size_of_image, image_nt);
    proc.image_base = eb;
    proc.image_path = image_nt;
    client().set_process_image(proc.pid, image_nt, spec.cmdline);

    // PEB.
    u64 p = alloc_guest(0x1000);
    proc.peb = p;
    *gp<u64>(p + peb::Mutant) = ~0ull;
    *gp<u64>(p + peb::ImageBaseAddress) = eb;
    *gp<u32>(p + peb::NumberOfProcessors) = g_config.cpus;
    *gp<i64>(p + peb::CriticalSectionTimeout) = -2592000ll * 10000000ll;
    *gp<u64>(p + peb::HeapSegmentReserve) = 0x100000;
    *gp<u64>(p + peb::HeapSegmentCommit) = 0x2000;
    *gp<u64>(p + peb::HeapDeCommitTotalFreeThreshold) = 0x10000;
    *gp<u64>(p + peb::HeapDeCommitFreeBlockThreshold) = 0x1000;
    *gp<u32>(p + peb::MaximumNumberOfHeaps) = (0x1000 - peb::kHeapsArray) / 8;
    *gp<u64>(p + peb::ProcessHeaps) = p + peb::kHeapsArray;
    *gp<u32>(p + peb::OSMajorVersion) = 10;
    *gp<u32>(p + peb::OSMinorVersion) = 0;
    *gp<u16>(p + peb::OSBuildNumber) = static_cast<u16>(g_config.build);
    *gp<u32>(p + peb::OSPlatformId) = 2;
    *gp<u32>(p + peb::ImageSubsystem) = g_exe->img.subsystem;
    *gp<u32>(p + peb::ImageSubsystemMajorVersion) = g_exe->img.subsystem_major ? g_exe->img.subsystem_major : 6;
    *gp<u32>(p + peb::ImageSubsystemMinorVersion) = g_exe->img.subsystem_minor;
    *gp<u64>(p + peb::ActiveProcessAffinityMask) = (1ull << g_config.cpus) - 1;
    *gp<u32>(p + peb::SessionId) = 1;
    *gp<u16>(p + peb::ActiveCodePage) = static_cast<u16>(g_config.acp);
    *gp<u16>(p + peb::OemCodePage) = static_cast<u16>(g_config.oemcp);

    // API set schema: the .apiset section of apisetschema.dll.
    auto apiset = pe_section_bytes(system32_file("apisetschema.dll"), ".apiset");
    if (apiset.empty()) {
        logf("fatal: cannot read the API set schema");
        _exit(70);
    }
    {
        u64 am = alloc_guest(apiset.size());
        std::memcpy(gp<void>(am), apiset.data(), apiset.size());
        u64 b = am, sz = apiset.size();
        u32 old;
        as.protect(b, sz, PAGE_READONLY, old);
        *gp<u64>(p + peb::ApiSetMap) = am;
    }

    // Code page tables.
    char acp[32], oem[32];
    std::snprintf(acp, sizeof(acp), "C_%u.NLS", g_config.acp);
    std::snprintf(oem, sizeof(oem), "C_%u.NLS", g_config.oemcp);
    u64 acp_data = load_file_readonly(system32_file(acp));
    u64 oem_data = g_config.oemcp == g_config.acp ? acp_data : load_file_readonly(system32_file(oem));
    u64 case_data = load_file_readonly(system32_file("l_intl.nls"));
    if (!acp_data || !oem_data || !case_data) {
        logf("fatal: missing code page tables (%s, %s, l_intl.nls)", acp, oem);
        _exit(70);
    }
    *gp<u64>(p + peb::AnsiCodePageData) = acp_data;
    *gp<u64>(p + peb::OemCodePageData) = oem_data;
    *gp<u64>(p + peb::UnicodeCaseTableData) = case_data;

    // Console policy: a top-level process uses its terminal, or gets a hidden console if it is
    // a console program without one. A child was given its console socket by its parent.
    if (spec.console_decided) {
        if (!spec.console_sock.empty()) console_attach(spec.console_sock);
    } else {
        bool console_tty = isatty(0) || isatty(1) || isatty(2);
        bool want_console = console_tty || g_exe->img.subsystem == 3;
        if (want_console && !console_attached()) {
            std::string csock = console_alloc_socket_path();
            std::string cerr;
            bool started = console_spawn_host(csock, console_tty, false, cerr) && console_wait_host(csock, 3000);
            if (started) console_attach(csock);
            else LOG_INFO("[console] cannot start console host: %s", cerr.c_str());
        }
    }
    // Inherited handles go in first so that inherited standard handles keep their numbers.
    insert_inherited_handles(inherited);
    if (!inherited.empty()) LOG_TRACE("[boot] inherited %zu handles", inherited.size());

    // Standard handles: explicit console/inherited handles, else the host descriptors.
    auto dev_of = [](int fd) {
        struct stat sb;
        if (fstat(fd, &sb) == 0 && S_ISREG(sb.st_mode)) return File::Dev::Disk;
        return File::Dev::Pipe;
    };
    auto std_file = [&](int fd, bool force_console, bool input) {
        if (force_console || (console_attached() && isatty(fd))) {
            auto f = console_make_file(input ? ConKind::Input : ConKind::Output, console_socket(), fd);
            f->options = 0x20;
            return f;
        }
        auto f = std::make_shared<File>();
        f->fd = fd;
        f->owns_fd = false;
        f->dev = dev_of(fd);
        f->options = 0x20;  // FILE_SYNCHRONOUS_IO_NONALERT
        f->nt_path = u"\\Device\\HarddiskVolume3\\Windows\\System32\\hello";
        return f;
    };
    auto insert_std = [&](int fd, u64 want) -> u64 {
        if (want == 1 || want == 2) {
            if (console_attached()) {
                bool input = want == 1;
                return handles().insert(std_file(fd, true, input), 0x12019F, 0);
            }
            // Console allocation failed: fall back to the host descriptors.
        } else if (want != 0) {
            if (auto existing = handles().get(want)) return want;
        }
        return handles().insert(std_file(fd, false, fd == 0), 0x12019F, 0);
    };
    u64 hin = insert_std(0, spec.std_handle[0]);
    u64 hout = insert_std(1, spec.std_handle[1]);
    u64 herr = insert_std(2, spec.std_handle[2]);

    // Current directory handle.
    std::u16string cwd = spec.cwd.empty() ? g_config.cwd : spec.cwd;
    if (cwd.empty() || cwd.back() != u'\\') cwd += u'\\';
    u64 hcwd = 0;
    {
        ResolvedPath rp;
        if (nt::ok(resolve_nt_path(dos_to_nt(cwd), rp)) && rp.exists && rp.is_dir) {
            int fd = ::open(rp.host.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (fd >= 0) {
                auto f = std::make_shared<File>();
                f->fd = fd;
                f->owns_fd = true;
                f->directory = true;
                f->host_path = rp.host;
                f->nt_path = dos_to_nt(cwd);
                f->options = 0x21;  // SYNCHRONOUS_IO_NONALERT | FILE_DIRECTORY_FILE
                hcwd = handles().insert(f, 0x100020, 0);
            }
        }
    }
    // Process parameters, normalized: every pointer is absolute.
    const std::u16string& cmdline = spec.cmdline;
    std::vector<std::u16string> env;
    size_t env_chars = 1;
    if (parent_pid) {
        off_t bytes = ::lseek(kChildEnvironmentFd, 0, SEEK_END);
        if (bytes < 4 || bytes % 2 || static_cast<size_t>(bytes) > kMaxEnvironmentBytes) _exit(70);
        env_chars = bytes / 2;
    } else {
        env = default_environment();
        for (auto& e : env) env_chars += e.size() + 1;
    }
    const std::u16string image_dos = host_to_dos(g_exe->host_path);
    u64 pp_extra = env_chars * 2 + (cmdline.size() + image_dos.size() * 3 + cwd.size() + 32) * 2 + 0x1000;
    u64 pp = alloc_guest(align_up(upp::Size + pp_extra, 0x1000));
    u64 pool = pp + align_up(upp::Size, 16);
    std::memset(gp<void>(pp), 0, upp::Size);
    *gp<u32>(pp + upp::Flags) = 0x1;  // RTL_USER_PROC_PARAMS_NORMALIZED
    u64 hcon = ~0ull;
    if (console_attached()) hcon = handles().insert(console_make_file(ConKind::Reference, console_socket()), 0x12019F, 0);
    *gp<u64>(pp + upp::ConsoleHandle) = hcon;
    *gp<u64>(pp + upp::StandardInput) = hin;
    *gp<u64>(pp + upp::StandardOutput) = hout;
    *gp<u64>(pp + upp::StandardError) = herr;
    // RtlSetCurrentDirectory_U writes up to DosPath.MaximumLength bytes.
    put_ustr(pp + upp::CurrentDirectory, pool, cwd, 0x208);
    put_ustr(pp + upp::DllPath, pool, u"");
    put_ustr(pp + upp::ImagePathName, pool, image_dos);
    put_ustr(pp + upp::CommandLine, pool, cmdline);
    put_ustr(pp + upp::WindowTitle, pool, image_dos);
    put_ustr(pp + upp::DesktopInfo, pool, u"WinSta0\\Default");
    put_ustr(pp + upp::ShellInfo, pool, u"");
    {
        auto* us = gp<UnicodeString>(pp + upp::RuntimeData);
        us->Length = us->MaximumLength = 0;
        us->Buffer = 0;
    }
    *gp<u32>(pp + upp::ShowWindowFlags) = 1;
    pool = align_up(pool, 16);
    u64 envp = pool;
    if (parent_pid) {
        size_t bytes = env_chars * 2;
        if (::pread(kChildEnvironmentFd, gp<void>(pool), bytes, 0) != static_cast<ssize_t>(bytes)) _exit(70);
        ::close(kChildEnvironmentFd);
    } else {
        auto* dst = gp<char16_t>(pool);
        for (auto& e : env) dst = std::copy_n(e.c_str(), e.size() + 1, dst);
        *dst = 0;
    }
    pool += env_chars * 2;
    *gp<u64>(pp + upp::Environment) = envp;
    *gp<u64>(pp + upp::EnvironmentSize) = env_chars * 2;
    *gp<u64>(pp + upp::CurrentDirectoryHandle) = hcwd;
    u64 pp_end = pool;
    *gp<u32>(pp + upp::MaximumLength) = static_cast<u32>(pp_end - pp);
    *gp<u32>(pp + upp::Length) = static_cast<u32>(pp_end - pp);
    *gp<u64>(p + peb::ProcessParameters) = pp;

    // The initial thread.
    auto th = std::make_shared<Thread>();
    th->pid = proc.pid;
    th->tid = ids.tid;
    th->server_obj = ids.thread_obj;
    NTSTATUS tsync = client().get_sync_fd(ids.thread_obj, th->sync_fd);
    if (!nt::ok(tsync) || th->sync_fd < 0) {
        logf("fatal: cannot acquire ntsync thread handle (0x%x)", tsync);
        _exit(70);
    }
    s = setup_thread_memory(th.get(), g_exe->img.stack_reserve);
    if (!nt::ok(s)) {
        logf("fatal: cannot allocate the initial thread");
        _exit(70);
    }
    *gp<u16>(th->teb + teb::SameTebFlags) = 0x400;  // InitialThread
    set_thread_ref(th);
    {
        std::lock_guard lk(proc.threads_mu);
        proc.local_threads[ids.tid] = th;
    }
    int gate_fd = -1;
    client().set_thread_info(ids.thread_obj, th->teb, th->stack_base, th->stack_alloc, &gate_fd);
    th->suspend_gate = map_thread_gate(gate_fd);
    set_thread_suspend_gate(th->suspend_gate);
    th->create_time = system_time_100ns();
    proc.exit_status = st::PENDING;
    u64 arena_size = 64ull << 20;
    u64 arena_base = alloc_guest(arena_size);
    client().set_process_ready(ids.proc_obj, p, eb, pp, arena_base, arena_size);
    if (th->suspend_gate && __atomic_load_n(&th->suspend_gate->suspended, __ATOMIC_ACQUIRE)) {
        LOG_INFO("[boot] initial thread suspended");
        wait_thread_gate(th->suspend_gate);
    }

    LOG_INFO("[boot] %s at %llx, entry %llx, PEB %llx, TEB %llx, stack %llx-%llx, cmdline %s",
             narrow(image_dos).c_str(), (unsigned long long)eb,
             (unsigned long long)(eb + g_exe->img.entry_rva), (unsigned long long)p, (unsigned long long)th->teb,
             (unsigned long long)th->stack_alloc, (unsigned long long)th->stack_base, narrow(cmdline).c_str());

    trap_thread_init(th.get());
    // Windows code uses GS for its TEB; Linux host code keeps FS for its own TLS.
    if (syscall(SYS_arch_prctl, ARCH_SET_GS, th->teb) != 0) {
        logf("fatal: ARCH_SET_GS failed: %s", strerror(errno));
        _exit(70);
    }
    enter_loader(th->stack_base, eb + g_exe->img.entry_rva, p);
    // The initial thread can exit while secondary threads remain alive.
    trap_thread_cleanup();
    ::syscall(SYS_exit, 0);
    __builtin_unreachable();
}

[[noreturn]] void boot(const BootSpec& spec) {
    client().start();
    auto ids = client().new_process(static_cast<u64>(getpid()), spec.image, spec.cmdline);
    if (!ok(ids.status)) {
        logf("fatal: kernel server refused process creation (0x%x)", ids.status);
        _exit(70);
    }
    boot_process(ids, spec, ids.auth, 0, 0, {});
}

[[noreturn]] void boot_child(u64 pid, u64 auth) {
    auto ap = client().attach_process(pid, auth);
    if (!ok(ap.status)) {
        logf("fatal: child process attach failed (0x%x)", ap.status);
        _exit(70);
    }
    ProcIds ids;
    ids.status = st::SUCCESS;
    ids.pid = ap.pid;
    ids.tid = ap.tid;
    ids.proc_obj = ap.proc_obj;
    ids.thread_obj = ap.thread_obj;
    ids.auth = ap.auth;
    BootSpec spec;
    spec.image = ap.image_path;
    spec.cmdline = ap.cmdline;
    spec.cwd = ap.cwd;
    spec.console_sock = ap.console_sock;
    for (int i = 0; i < 3; ++i) spec.std_handle[i] = ap.std_handle[i];
    spec.console_decided = true;
    boot_process(ids, spec, ap.auth, ap.parent_pid, ap.create_time, ap.inherited);
}

void spawn_guest_thread(std::shared_ptr<Process> proc, std::shared_ptr<Thread> th) {
    std::thread([owner = std::move(proc), worker = std::move(th)]() mutable {
        set_process_ref(std::move(owner));
        set_thread_ref(std::move(worker));
        auto* th = t_self;
        u64 host_tid = static_cast<u64>(::syscall(SYS_gettid));
        th->host_tid.store(host_tid);
        trap_thread_init(th);
        set_thread_suspend_gate(th->suspend_gate);
        auto ai = client().attach_thread(process().pid, process().auth, th->tid, host_tid, th->teb, th->stack_base,
                                         th->stack_alloc);
        if (!ok(ai.status) || ai.exited) {
            if (!ok(ai.status))
                LOG_TRACE("[thread] attach tid %llu failed 0x%x", (unsigned long long)th->tid, ai.status);
            close_current_client_socket();
            trap_thread_cleanup();
            return;
        }
        wait_thread_gate(th->suspend_gate);
        if (::syscall(SYS_arch_prctl, ARCH_SET_GS, th->teb) != 0) {
            logf("fatal: ARCH_SET_GS failed for thread: %s", strerror(errno));
            _exit(70);
        }
        LOG_INFO("[thread] tid %llu start %llx param %llx teb %llx stack %llx",
                 (unsigned long long)th->tid, (unsigned long long)th->start,
                 (unsigned long long)th->param, (unsigned long long)th->teb, (unsigned long long)th->stack_base);
        enter_loader(th->stack_base, th->start, th->param);
        ::syscall(SYS_arch_prctl, ARCH_SET_GS, 0);
        trap_thread_cleanup();
    }).detach();
}

}  // namespace nt
