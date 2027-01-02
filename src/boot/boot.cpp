#include "abi/environment.hpp"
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
#include <climits>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <thread>

#include "fs.hpp"
#include "console.hpp"
#include "file_security.hpp"
#include "kernel_client.hpp"
#include "ntsync.hpp"
#include "log.hpp"
#include "manifest.hpp"
#include "object.hpp"
#include "proxy.hpp"
#include "syscall.hpp"
#include "vm.hpp"

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif
extern "C" const nt::u8 _binary_administrator_pe_start[], _binary_administrator_pe_end[];

namespace nt {

BootConfig g_config;
NtdllEntry g_ntdll;

static u8* g_kusd_rw = nullptr;

// ---- KUSER_SHARED_DATA --------------------------------------------------------------------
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

static void setup_kusd(u32 active_console_id) {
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
    *reinterpret_cast<u32*>(k + kusd::ActiveConsoleId) = active_console_id;
    k[kusd::SharedDataFlags] |= 0x40; // SharedDataFlags: KernelBase uses the ConDrv console broker.
    *reinterpret_cast<u32*>(k + kusd::NumberOfPhysicalPages) =
        static_cast<u32>(sysconf(_SC_PHYS_PAGES) * (sysconf(_SC_PAGESIZE) / 4096));
    *reinterpret_cast<i64*>(k + kusd::QpcFrequency) = 10000000;
    *reinterpret_cast<u32*>(k + kusd::SystemCall) = 0;  // use the syscall instruction
    u32 cookie = 0;
    if (::getrandom(&cookie, sizeof(cookie), 0) != static_cast<ssize_t>(sizeof(cookie)))
        cookie = static_cast<u32>(perf_counter_100ns() * 2328227521u);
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

static std::shared_ptr<SectionImage> image_from_fd(int fd, const std::string& host,
                                                   const std::u16string& nt_path, NTSTATUS& status);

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
    if (!nt::ok(status = disk::check_image(fd, nt_path))) {
        ::close(fd);
        return nullptr;
    }
    return image_from_fd(fd, rp.host, nt_path, status);
}

static std::shared_ptr<SectionImage> image_from_fd(int fd, const std::string& host,
                                                   const std::u16string& nt_path, NTSTATUS& status) {
    auto sec = std::make_shared<SectionImage>();
    sec->image = true;
    sec->fd = fd;
    sec->owns_fd = true;
    sec->host_path = host;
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

NTSTATUS setup_thread_memory(Thread* th, u64 reserve, u64 commit) {
    if (reserve > (1ull << 40) || commit > (1ull << 40)) return st::NO_MEMORY;
    // enter_loader places the initial CONTEXT two pages below StackBase.
    commit = align_up(std::max<u64>(commit, 4 * kPage), kPage);
    auto& as = AddressSpace::get();
    u64 t = 0, ts = 0x2000;
    NTSTATUS s = as.allocate(t, ts, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!nt::ok(s)) return s;
    if (!reserve) reserve = 1u << 20;
    reserve = align_up(std::max(reserve, commit + 5 * kPage), kAllocationGranularity);
    u64 sb = 0, ss = reserve;
    s = as.allocate(sb, ss, MEM_RESERVE, PAGE_READWRITE);
    u64 limit = sb + ss - commit;
    if (ok(s)) {
        u64 guard = limit - kPage, size = kPage;
        s = as.allocate(limit, commit, MEM_COMMIT, PAGE_READWRITE);
        if (ok(s)) s = as.allocate(guard, size, MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD);
        if (!ok(s)) as.free(sb, ss, MEM_RELEASE);
    }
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
    *gp<u64>(t + teb::StackLimit) = limit;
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

static void desktop_environment(std::vector<std::u16string>& env) {
    if (auto mode = std::getenv("NTEMU_COLOR_MODE")) env.push_back(u"NTEMU_COLOR_MODE=" + widen(mode));
    if (auto frame = std::getenv("NTEMU_FRAME")) env.push_back(u"NTEMU_FRAME=" + widen(frame));
}

static std::vector<std::u16string> default_environment() {
    std::string cpus = std::to_string(g_config.cpus);
    const std::string user_name = "Administrator";
    const std::string user_dir = "C:\\Users\\Administrator";
    std::vector<std::string> e = {
        "ALLUSERSPROFILE=C:\\ProgramData",
        "APPDATA=" + user_dir + "\\AppData\\Roaming",
        "COMPUTERNAME=NTEMU",
        "ComSpec=C:\\Windows\\system32\\cmd.exe",
        "HOMEDRIVE=C:",
        "HOMEPATH=\\Users\\" + user_name,
        "LOCALAPPDATA=" + user_dir + "\\AppData\\Local",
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
        "USERNAME=" + user_name,
        "USERPROFILE=" + user_dir,
        "windir=C:\\Windows",
    };
    const auto& proxy = proxy_config();
    if (!proxy.http.empty()) e.push_back("http_proxy=" + proxy.http);
    if (!proxy.https.empty()) e.push_back("https_proxy=" + proxy.https);
    if (!proxy.all.empty()) e.push_back("all_proxy=" + proxy.all);
    if (!proxy.bypass.empty()) e.push_back("no_proxy=" + proxy.bypass);
    std::vector<std::u16string> out;
    for (auto& s : e) out.push_back(widen(s));
    desktop_environment(out);
    // OpenSSL-based guests need a DOS path. Leave explicit child environment
    // blocks and the Windows certificate store untouched.
    char resolved[PATH_MAX];
    if (const char* bundle = std::getenv("SSL_CERT_FILE")) {
        if (*bundle && realpath(bundle, resolved)) out.push_back(u"SSL_CERT_FILE=" + host_to_dos(resolved));
    } else {
        for (auto path : {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"}) {
            if (!realpath(path, resolved) || access(resolved, R_OK) != 0) continue;
            out.push_back(u"SSL_CERT_FILE=" + host_to_dos(resolved));
            break;
        }
    }
    std::sort(out.begin(), out.end(), [](const std::u16string& a, const std::u16string& b) { return upcase(a) < upcase(b); });
    return out;
}



static void insert_inherited_handles(const std::vector<InheritedHandle>& inherited) {
    // HandleTable closes a File only when its last local slot disappears.
    std::map<u64, std::shared_ptr<File>> endpoints;
    for (const auto& ih : inherited) {
        if (ih.kind == 3) {
            // Internal ConPTY launch: descriptor 2 carries the signal pipe, not stderr.
            auto f = std::make_shared<File>();
            f->dev = File::Dev::Pipe;
            f->fd = ::fcntl(2, F_DUPFD_CLOEXEC, 6);
            if (f->fd < 0) _exit(70);
            ::close(2);
            f->owns_fd = true;
            f->access = ih.access;
            f->options = 0x20;
            handles().insert_at(ih.handle, f, ih.access, ih.attributes);
            continue;
        }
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
            auto f = ih.objid ? endpoints[ih.objid] : nullptr;
            if (!f) {
                f = console_make_file(static_cast<ConKind>(ih.con_kind), ih.console_key);
                f->con_object = ih.objid;
                f->access = ih.access;
                if (ih.objid) endpoints[ih.objid] = f;
            }
            if (!handles().insert_at(ih.handle, f, ih.access, ih.attributes)) {
                logf("fatal: inherited console slot %llu occupied", (unsigned long long)ih.handle);
                _exit(70);
            }
            continue;
        }
        auto obj = import_object(ih);
        if (!obj || !handles().insert_at(ih.handle, std::move(obj), ih.access, ih.attributes)) {
            LOG_TRACE("[boot] inherited handle %llu import failed", (unsigned long long)ih.handle);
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
    if (!g_config.local_system && !g_config.account && !ids.logon) {
        logf("fatal: missing desktop logon");
        _exit(70);
    }
    auto proc_ptr = std::make_shared<Process>();
    proc_ptr->pid = ids.pid;
    proc_ptr->session_id = ids.session_id;
    proc_ptr->authentication_id = ids.authentication_id;
    proc_ptr->logon = ids.logon;
    proc_ptr->default_dacl = ids.default_dacl;
    proc_ptr->account = g_config.account;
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

    setup_kusd(ids.active_console_id);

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
    g_exe = spec.image_fd >= 0 ? image_from_fd(spec.image_fd, {}, image_nt, s)
                               : open_image_section(image_nt, s);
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
    *gp<u64>(p + peb::ActivationContextData) = process_activation_context(eb, g_exe->img, image_nt);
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
    *gp<u32>(p + peb::SessionId) = proc.session_id;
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

    proc.console_group = spec.console_group ? spec.console_group : static_cast<u32>(proc.pid);
    LOG_TRACE("[boot] pid=%llu ConsoleFlags=%x ProcessGroupId=%u", (unsigned long long)proc.pid,
              spec.console_flags, proc.console_group);

    // Only a top-level CUI image uses the host terminal or a hidden console.
    // Child console requests have already been resolved by the parent.
    if (spec.console_decided) {
        if (!spec.console_key.empty()) {
            console_attach(spec.console_key);
            if (!console_attached()) {
                logf("fatal: cannot attach child console");
                _exit(70);
            }
        }
    } else if (g_exe->img.subsystem == IMAGE_SUBSYSTEM_WINDOWS_CUI && !console_attached()) {
        bool console_tty = isatty(0) || isatty(1) || isatty(2);
        std::string key = allocate_console_key();
        std::string cerr;
        if (!console_spawn_host(key, console_tty, false, cerr)) {
            logf("fatal: cannot start console host: %s", cerr.c_str());
            _exit(70);
        }
        console_attach(key);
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
            auto f = console_make_file(input ? ConKind::Input : ConKind::Output, attached_console_key(), fd);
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
        if (want == ~0ull) return 0;
        if (want == 1 || want == 2)
            return handles().insert(std_file(fd, true, want == 1), 0x12019F, 0);
        if (want && handles().get(want)) return want;
        // Preserve host redirections, but don't expose a TTY as a pipe to GUI apps.
        if (g_exe->img.subsystem != IMAGE_SUBSYSTEM_WINDOWS_CUI && isatty(fd)) return 0;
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
    const bool inherited_env = parent_pid && !spec.managed_service;
    if (inherited_env) {
        off_t bytes = ::lseek(kChildEnvironmentFd, 0, SEEK_END);
        if (bytes < 4 || bytes % 2 || static_cast<size_t>(bytes) > kMaxEnvironmentBytes) _exit(70);
        env_chars = bytes / 2;
    } else if (g_config.account || g_config.local_system) {
        const char* name = g_config.account == 19 ? "LocalService" : g_config.account == 20 ? "NetworkService" : "SYSTEM";
        const auto profile = g_config.account == 19 || g_config.account == 20
            ? u"C:\\Windows\\ServiceProfiles\\" + widen(name) : u"C:\\Windows\\System32\\config\\systemprofile";
        env = {u"APPDATA=" + profile + u"\\AppData\\Roaming", u"ComSpec=C:\\Windows\\System32\\cmd.exe",
               u"LOCALAPPDATA=" + profile + u"\\AppData\\Local", u"Path=C:\\Windows\\System32;C:\\Windows",
               u"SystemDrive=C:", u"SystemRoot=C:\\Windows", u"TEMP=C:\\Windows\\Temp",
               u"TMP=C:\\Windows\\Temp", u"USERNAME=" + widen(name), u"USERPROFILE=" + profile, u"windir=C:\\Windows"};
        // Include desktop settings for the embedded login, not services.
        if (spec.image_fd >= 0) desktop_environment(env);
        for (auto& e : env) env_chars += e.size() + 1;
    } else {
        env = default_environment();
        if (spec.application) {
            auto bytes = ::lseek(kChildEnvironmentFd, 0, SEEK_END);
            if (bytes < 0 || bytes > 128 * 1024) _exit(70);
            std::string overrides(bytes, '\0');
            if (::pread(kChildEnvironmentFd, overrides.data(), bytes, 0) != bytes) _exit(70);
            ::close(kChildEnvironmentFd);
            for (size_t i = 0; i < overrides.size();) {
                auto entry = widen(overrides.c_str() + i);
                auto key = upcase(entry.substr(0, entry.find(u'=') + 1));
                std::erase_if(env, [&](const auto& e) { return upcase(e).starts_with(key); });
                env.push_back(std::move(entry));
                i = overrides.find('\0', i) + 1;
            }
            std::sort(env.begin(), env.end(), [](const auto& a, const auto& b) { return upcase(a) < upcase(b); });
        }
        for (auto& e : env) env_chars += e.size() + 1;
    }
    const std::u16string image_dos = spec.image_fd >= 0 ? spec.image : host_to_dos(g_exe->host_path);
    const auto& title = spec.window_title.empty() ? image_dos : spec.window_title;
    u64 pp_extra = env_chars * 2 + (cmdline.size() + image_dos.size() + title.size() + cwd.size() +
                                    ids.desktop.size() + 32) * 2 + 0x1000;
    u64 pp = alloc_guest(align_up(upp::Size + pp_extra, 0x1000));
    u64 pool = pp + align_up(upp::Size, 16);
    std::memset(gp<void>(pp), 0, upp::Size);
    *gp<u32>(pp + upp::Flags) = 0x1;  // RTL_USER_PROC_PARAMS_NORMALIZED
    u64 hcon = ~0ull;
    if (console_attached()) hcon = handles().insert(console_make_file(ConKind::Reference, attached_console_key()), 0x12019F, 0);
    *gp<u64>(pp + upp::ConsoleHandle) = hcon;
    *gp<u32>(pp + upp::ConsoleFlags) = spec.console_flags;
    *gp<u32>(pp + upp::ProcessGroupId) = proc.console_group;
    *gp<u64>(pp + upp::StandardInput) = hin;
    *gp<u64>(pp + upp::StandardOutput) = hout;
    *gp<u64>(pp + upp::StandardError) = herr;
    // RtlSetCurrentDirectory_U writes up to DosPath.MaximumLength bytes.
    put_ustr(pp + upp::CurrentDirectory, pool, cwd, 0x208);
    put_ustr(pp + upp::DllPath, pool, u"");
    put_ustr(pp + upp::ImagePathName, pool, image_dos);
    put_ustr(pp + upp::CommandLine, pool, cmdline);
    put_ustr(pp + upp::WindowTitle, pool, title);
    put_ustr(pp + upp::DesktopInfo, pool, ids.desktop);
    put_ustr(pp + upp::ShellInfo, pool, u"");
    {
        auto* us = gp<UnicodeString>(pp + upp::RuntimeData);
        us->Length = us->MaximumLength = 0;
        us->Buffer = 0;
    }
    *gp<u32>(pp + upp::ShowWindowFlags) = 1;
    pool = align_up(pool, 16);
    u64 envp = pool;
    if (inherited_env) {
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
    s = setup_thread_memory(th.get(), g_exe->img.stack_reserve, g_exe->img.stack_commit);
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
    proc.arena_size = 64ull << 20;
    proc.arena_base = alloc_guest(proc.arena_size);
    int shutdown_fd = -1;
    client().set_process_ready(ids.proc_obj, p, eb, pp, proc.arena_base, proc.arena_size, &shutdown_fd);
    if (shutdown_fd >= 0) console_watch_shutdown(shutdown_fd);
    if (th->suspend_gate && __atomic_load_n(&th->suspend_gate->suspended, __ATOMIC_ACQUIRE)) {
        LOG_INFO("[boot] initial thread suspended");
        wait_thread_gate(th->suspend_gate);
    }

    // KernelBase reads PEB.CrossProcessFlags directly for IsProcessInJob(self, NULL).
    if (th->suspend_gate && __atomic_load_n(&th->suspend_gate->in_job, __ATOMIC_ACQUIRE))
        __atomic_fetch_or(gp<u32>(p + peb::CrossProcessFlags), 1u, __ATOMIC_RELEASE);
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
        if (ids.status == st::TOO_MANY_OPENED_FILES)
            logf("fatal: kernel server exhausted file descriptors; check RLIMIT_NOFILE (ulimit -n and -Hn)");
        else logf("fatal: kernel server refused process creation (0x%x)", ids.status);
        _exit(70);
    }
    boot_process(ids, spec, ids.auth, 0, 0, {});
}

[[noreturn]] void boot_child(u64 pid, u64 auth, bool application) {
    auto ap = client().attach_process(pid, auth);
    if (!ok(ap.status)) {
        logf("fatal: child process attach failed (0x%x)", ap.status);
        _exit(70);
    }
    ProcIds ids;
    ids.status = st::SUCCESS;
    ids.pid = ap.pid;
    ids.session_id = ap.session_id;
    ids.authentication_id = ap.authentication_id;
    ids.active_console_id = ap.active_console_id;
    ids.tid = ap.tid;
    ids.proc_obj = ap.proc_obj;
    ids.thread_obj = ap.thread_obj;
    ids.auth = ap.auth;
    ids.logon = std::move(ap.logon);
    ids.default_dacl = std::move(ap.default_dacl);
    g_config.local_system = ap.local_system;
    g_config.account = ap.account;
    BootSpec spec;
    spec.image = ap.image_path;
    spec.cmdline = ap.cmdline;
    spec.cwd = ap.cwd;
    spec.window_title = std::move(ap.window_title);
    ids.desktop = std::move(ap.desktop);
    spec.console_key = ap.console_key;
    spec.console_flags = ap.console_flags;
    spec.console_group = ap.console_group;
    for (int i = 0; i < 3; ++i) spec.std_handle[i] = ap.std_handle[i];
    spec.application = application;
    spec.console_decided = !application;
    spec.managed_service = ap.managed_service;
    if (ap.local_system && !ap.parent_pid && spec.image == u"C:\\Windows\\System32\\ntlogon.exe") {
        spec.image_fd = ::memfd_create("ntemu-logon", MFD_CLOEXEC);
        auto size = _binary_administrator_pe_end - _binary_administrator_pe_start;
        if (spec.image_fd < 0 || ::write(spec.image_fd, _binary_administrator_pe_start, size) != size) _exit(70);
    }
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
