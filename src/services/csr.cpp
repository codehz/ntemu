// A minimal stand-in for the Windows client/server runtime server (csrss).
//
// ntdll and kernelbase connect every Win32 process to csrss: they open the session's
// SharedSection, connect to ApiPort with NtConnectPort, map the shared section read-only and
// send API messages with NtAlpcSendWaitReceivePort. The kernel server builds the immutable
// per-session image; the client handles messages and maps replies in its own address space.
#include "abi/environment.hpp"
#include "csr.hpp"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <mutex>

#include "boot.hpp"
#include "fs.hpp"
#include "kernel_client.hpp"
#include "image.hpp"
#include "log.hpp"
#include "manifest.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include "abi/user_shared.hpp"
#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif

namespace nt {
using namespace csr_layout;

namespace {

struct CsrShared {
    u8* host = nullptr;  // our writable alias
    u64 guest = 0;       // the server's address of the section
    u64 used = 0;

    u64 alloc(u64 n, u64 align = 8) {
        used = align_up(used, align);
        u64 at = used;
        used += n;
        if (used > kSharedSize) {
            logf("fatal: CSR shared section is full");
            _exit(70);
        }
        return at;
    }
    // Writes a counted UTF-16 string into the section and a UNICODE_STRING describing it at off.
    void ustr(u64 off, const std::u16string& s) {
        u64 bytes = s.size() * 2;
        u64 at = alloc(bytes + 2, 2);
        std::memcpy(host + at, s.data(), bytes);
        *reinterpret_cast<u16*>(host + off) = static_cast<u16>(bytes);
        *reinterpret_cast<u16*>(host + off + 2) = static_cast<u16>(bytes + 2);
        *reinterpret_cast<u64*>(host + off + 8) = guest + at;
    }
};

}  // namespace

int csr_create_section(const std::u16string& base_dir) {
    CsrShared ss;
    int fd = syscall(SYS_memfd_create, "csr-shared", MFD_CLOEXEC | MFD_NOEXEC_SEAL | MFD_ALLOW_SEALING);
    if (fd < 0 || ftruncate(fd, kSharedSize) != 0) {
        logf("fatal: cannot create the CSR shared section");
        _exit(70);
    }
    void* host = mmap(nullptr, kSharedSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (host == MAP_FAILED) {
        logf("fatal: cannot map the CSR shared section");
        _exit(70);
    }
    ss.host = static_cast<u8*>(host);
    ss.guest = kServerBase;

    // PVOID ReadOnlyStaticServerData[16], one per server dll; 1 is basesrv.
    u64 table = ss.alloc(16 * 8);

    // BASE_STATIC_SERVER_DATA.
    u64 base = ss.alloc(base_data::Size, 16);
    u8* b = ss.host + base;
    ss.ustr(base + base_data::Root, u"C:\\Windows");
    ss.ustr(base + base_data::System, u"C:\\Windows\\system32");
    ss.ustr(base + base_data::Objects, base_dir);
    *reinterpret_cast<u16*>(b + base_data::Major) = 10;
    *reinterpret_cast<u16*>(b + base_data::Minor) = 0;
    *reinterpret_cast<u16*>(b + base_data::Build) = static_cast<u16>(g_config.build);
    // INIFILE_MAPPING {FileNames, DefaultFileNameMapping, WinIniFileMapping}
    *reinterpret_cast<u64*>(b + base_data::IniMapping) = ss.guest + ss.alloc(0x20, 16);
    *reinterpret_cast<u32*>(b + base_data::Unknown9c8) = ~0u;
    // kernelbase relocates the block's string pointers by Self minus where the block says it is.
    *reinterpret_cast<u64*>(b + base_data::Self) = ss.guest + base;
    reinterpret_cast<u64*>(ss.host + table)[1] = ss.guest + base;

    if (munmap(host, kSharedSize) || fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL)) {
        logf("fatal: cannot seal CSR shared section");
        _exit(70);
    }
    return fd;
}

namespace {
NTSTATUS map_user(u64& base) {
    static std::mutex lock;
    static u64 view = 0;
    static std::weak_ptr<SectionImage> mapped;
    std::lock_guard guard(lock);
    auto& vm = AddressSpace::get();
    auto previous = mapped.lock();
    if (!previous || vm.section_at(view) != previous) {
        auto section = std::make_shared<SectionImage>();
        section->fd = client().user_shared_fd();
        if (section->fd < 0) return st::INSUFFICIENT_RESOURCES;
        section->owns_fd = true;
        section->size = sizeof(UserShared);
        section->attrs = SEC_COMMIT;
        section->prot = PAGE_READONLY;
        view = 0;
        auto s = vm.map_view(view, section->size, MEM_MAPPED, PAGE_READONLY, section->fd, 0, true, section);
        if (!ok(s)) return s;
        mapped = section;
    }
    base = view;
    return st::SUCCESS;
}

// Without a TEB desktop mapping user32 calls here after validating the
// entry. Recheck the generation in case another process recycled the slot.
NTSYS(NtUserMapDesktopObject) {
    u64 base;
    if (!ok(map_user(base))) return 0;
    auto* shared = gp<UserShared>(base);
    u16 index = static_cast<u16>(c.arg32(0));
    auto state = __atomic_load_n(&shared->entries[index].state, __ATOMIC_ACQUIRE);
    u32 generation = (c.arg32(0) >> 16) & 0x7fff;
    if (generation != 0x7fff && generation != (state >> 16)) return 0;
    switch (state & 0xffff) {
        case UserShared::menu_type:
            return reinterpret_cast<u64>(&shared->menus[index]);
        case UserShared::callproc_type:
            if (shared->entries[index].desktop != process().pid) return 0;
            return reinterpret_cast<u64>(&shared->callprocs[index]);
        case UserShared::window_type: {
            auto& window = shared->windows[index];
            bool local = window.pid == *gp<u64>(t_self->teb + teb::ClientId);
            return reinterpret_cast<u64>(local ? &window : &shared->foreign[index]);
        }
        default:
            return 0;
    }
}

u64 create_menu(bool popup) {
    auto handle = client().create_menu(popup);
    if (!handle) *gp<u32>(t_self->teb + teb::LastErrorValue) = 1158; // ERROR_NO_MORE_USER_HANDLES
    return handle;
}

NTSYS(NtUserCreateMenu) { return create_menu(false); }
NTSYS(NtUserCreatePopupMenu) { return create_menu(true); }
NTSYS(NtUserDestroyMenu) {
    if (client().destroy_menu(c.arg(0))) return 1;
    *gp<u32>(t_self->teb + teb::LastErrorValue) = 1401; // ERROR_INVALID_MENU_HANDLE
    return 0;
}

// Win11 x64 USERCONNECT: version fields followed by SHAREDINFO at +8.
// USER32 reads SERVERINFO even in a console process with no desktop objects.
NTSTATUS connect_user(u64 info, u32 size) {
    if (size != user_connect::Size) return st::INFO_LENGTH_MISMATCH;
    auto& vm = AddressSpace::get();
    if (!vm.writable(info, size)) return st::ACCESS_VIOLATION;
    u64 user_view;
    auto s = map_user(user_view);
    if (!ok(s)) return s;
    std::memset(gp<void>(info + user_connect::Server), 0, size - user_connect::Server);
    *gp<u64>(info + user_connect::Server) = user_view;
    *gp<u64>(info + user_connect::Entries) = user_view + offsetof(UserShared, entries);
    *gp<u32>(info + user_connect::EntrySize) = sizeof(UserEntry);
    *gp<u64>(info + user_connect::Display) = user_view + offsetof(UserShared, display);
    *gp<u64>(info + user_connect::Delta) = user_view; // monitor links are section offsets
    // SHAREDINFO.awmControl[fnid - FNID_FIRST], starting at +0x28.
    // ScrollBar, Button, ComboBox, Edit, ListBox (also ComboLBox), Static.
    for (u32 fnid : {0x29a, 0x2a1, 0x2a2, 0x2a5, 0x2a6, 0x2a8}) {
        u64 mask = info + user_connect::Controls + (fnid - user_connect::FirstFn) * user_connect::MaskStride;
        *gp<u32>(mask) = sizeof(UserShared::control_messages) * 8 - 1;
        *gp<u64>(mask + 8) = user_view + offsetof(UserShared, control_messages);
    }
    // SHAREDINFO +0x218/+0x228: inclusive maximum and byte bitmap.
    // Even an empty client mask needs a readable byte for WM_NULL.
    *gp<u32>(info + user_connect::DefMax) = UserShared::def_max;
    *gp<u64>(info + user_connect::DefMessages) = user_view + offsetof(UserShared, def_messages);
    *gp<u64>(info + user_connect::ClientMessages) = user_view + offsetof(UserShared, client_messages);
    return st::SUCCESS;
}

// Win11 x64 kernel32!CreateActCtxWWorker: RVA 22e84 captures five strings
// and sends 0x1f8 bytes. The result is indirect, not in the reply payload.
struct SxsInput {
    u16 format;
    u8 kind;
    u8 reserved[5];
    UnicodeString path;
    u64 file, section, address, size;
};
static_assert(sizeof(SxsInput) == 0x38);

struct SxsRequest {
    u32 flags;
    u16 architecture, reserved;
    UnicodeString languages;
    SxsInput manifest, config;
    UnicodeString directory, application;
    u64 reserved2, resource, output;
};
static_assert(offsetof(SxsRequest, manifest) == 0x18);
static_assert(offsetof(SxsRequest, directory) == 0x88);
static_assert(offsetof(SxsRequest, output) == 0xb8);

NTSTATUS sxs_path(const UnicodeString& s, std::u16string_view& path) {
    if ((s.Length & 1) || s.Length > s.MaximumLength) return st::INVALID_PARAMETER;
    if (!s.Length) return st::SUCCESS;
    if ((s.Buffer & 1) || !AddressSpace::get().readable(s.Buffer, s.Length)) return st::ACCESS_VIOLATION;
    path = {gp<const char16_t>(s.Buffer), s.Length / sizeof(char16_t)};
    return path.find(u'\0') == path.npos ? st::SUCCESS : st::INVALID_PARAMETER;
}

NTSTATUS sxs_create(u64 data, u16 total) {
    if (total < msg::Data + sizeof(SxsRequest)) return st::INFO_LENGTH_MISMATCH;
    SxsRequest request;
    std::memcpy(&request, gp<void>(data), sizeof(request));
    auto& vm = AddressSpace::get();
    if (!vm.writable(request.output, sizeof(u64))) return st::ACCESS_VIOLATION;

    const auto& input = request.manifest;
    if (!input.kind) return 0xc000008b;  // STATUS_RESOURCE_NAME_NOT_FOUND
    if (input.size > 0x800000) return 0xc0150022;  // kernel32's 8 MiB limit
    std::u16string_view source, directory;
    NTSTATUS s = sxs_path(input.path, source);
    if (!ok(s)) return s;
    s = sxs_path(request.directory, directory);
    if (!ok(s)) return s;

    std::string bytes;
    std::string_view xml;
    if ((input.kind == 1 && input.format == 0x101) || (input.kind == 2 && input.format == 0x301)) {
        // LdrResSearchResource and supplied in-memory manifests use a VA, not an RVA.
        if (!vm.readable(input.address, input.size)) return st::ACCESS_VIOLATION;
        xml = {gp<const char>(input.address), input.size};
    } else if (input.kind == 3 && input.format == 0x101) {
        // External manifest: the client retains both handles. Read the data
        // section without reopening the path or changing the file position.
        auto section = ref_as<SectionImage>(input.section, ObjType::Section, s);
        if (!section) return s;
        if (section->image || section->fd < 0 || input.address || input.size > section->size)
            return st::INVALID_PARAMETER;
        bytes.resize(input.size);
        for (size_t pos = 0; pos < bytes.size();) {
            ssize_t n = ::pread(section->fd, bytes.data() + pos, bytes.size() - pos, pos);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return st::UNSUCCESSFUL;
            pos += n;
        }
        xml = bytes;
    } else {
        return st::INVALID_PARAMETER;
    }

    // kernel32's RtlCreateActivationContext callback unmaps this view on
    // release. Never substitute the process activation context here.
    u64 context = build_activation_context(xml, source, directory);
    if (!context) return 0xc0150002;  // STATUS_SXS_CANT_GEN_ACTCTX
    std::memcpy(gp<void>(request.output), &context, sizeof(context));
    return st::SUCCESS;
}

NTSTATUS handle_csr_api(u64 m, u32 api, u16 total) {
    u32 dll = api >> 16, number = api & 0xFFFF;
    LOG_TRACE("[csr] api %u:%u total=%x", dll, number, total);
    switch (api) {
        case 0x00000000: {  // ClientConnect: {ServerDllIndex, ConnectionInfo, ConnectionInfoSize}
            if (total < msg::Data + 20) return st::INFO_LENGTH_MISMATCH;
            u64 data = m + msg::Data;
            u32 index = *gp<u32>(data);
            u64 info = *gp<u64>(data + 8);
            u32 size = *gp<u32>(data + 16);
            LOG_TRACE("[csr] connect server %u info %llx size %x", index, (unsigned long long)info, size);
            if (index == 3) return connect_user(info, size);
            return st::SUCCESS;
        }
        case 0x0001001D:
            // KERNELBASE notifies basesrv after NtCreateUserProcess. The server
            // already owns the suspended child; no second registration needed.
            return st::SUCCESS;
        case 0x0001001E:  // basesrv SxsCreateActivationContext
            return sxs_create(m + msg::Data, total);
        default:
            LOG_INFO("[csr] api %u:%u not handled", dll, number);
            return st::NOT_SUPPORTED;
    }
}

}  // namespace

void set_user_desktop(u64 teb, bool input) {
    // USER32 compares DESKTOPINFO's first word with the USER handle's
    // desktop tag, both for GetForegroundWindow and for direct WND access.
    // Scope that mapping to the process: WND.proc and client_extra are local.
    // USER32 also reads desktop flags at +0x40 and hook state beyond it.
    // Reserve separate guest pages for the two mappings, not space in the TEB.
    struct DesktopInfo {
        u64 identity, root;
        u8 reserved[0x40 - 16]{};
        // USER32!IsThreadDesktopComposited gates DPI virtualization even
        // for classic frames. Without this, unaware threads see system DPI.
        u32 flags = 1;
    };
    static_assert(offsetof(DesktopInfo, flags) == 0x40);
    static const u64 descriptors = []() -> u64 {
        auto& vm = AddressSpace::get();
        u64 base = 0, size = 2 * kPage;
        if (!ok(vm.allocate(base, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE))) return 0;
        *gp<DesktopInfo>(base) = {process().pid, offsetof(UserShared, windows)};
        *gp<DesktopInfo>(base + kPage) = {UINT64_MAX, offsetof(UserShared, windows)};
        u32 old;
        if (!ok(vm.protect(base, size, PAGE_READONLY, old))) {
            vm.free(base, size, MEM_RELEASE);
            return 0;
        }
        return base;
    }();
    if (descriptors) *gp<u64>(teb + teb::DesktopInfo) = descriptors + (input ? 0 : kPage);
}

bool attach_user_desktop(u64 teb) {
    u64 base;
    if (!ok(map_user(base))) return false;
    *gp<u16>(teb + teb::ExpectedVersion) = 0x0a00; // CLIENTINFO expected Windows version; disables Win3.x metric adjustments
    auto desktop = client().user_object(UserOp::GetDesktop, 0, 0, {}, t_self->tid);
    if (!ok(desktop.status)) return false;
    set_user_desktop(teb, desktop.visible);
    client().release_object(desktop.id);
    if (!*gp<u64>(teb + teb::DesktopInfo)) return false;
    *gp<u64>(teb + teb::DesktopDelta) = base;
    // USER32 checks separate generations for GetKeyState and GetAsyncKeyState
    // below VK 32. Neither TEB bitmap is populated; force both through NT.
    *gp<u32>(teb + teb::KeyStateSerial) = UINT32_MAX;
    *gp<u32>(teb + teb::AsyncKeyStateSerial) = UINT32_MAX;
    return true;
}

NTSTATUS csr_send(u64 send, u64 recv, u64 length) {
    if (!send) return st::INVALID_PARAMETER;
    auto& vm = AddressSpace::get();
    if (!vm.readable(send, 0x28)) return st::ACCESS_VIOLATION;
    u16 total = *gp<u16>(send + msg::TotalLength);
    u16 data = *gp<u16>(send + msg::DataLength);
    if (total < msg::Data || total > kMaxMessage || data != total - 0x28) return st::INVALID_PARAMETER;
    if (!vm.readable(send, total)) return st::ACCESS_VIOLATION;
    if (recv) {
        if (!vm.writable(length, sizeof(u64))) return st::ACCESS_VIOLATION;
        if (*gp<u64>(length) < total) {
            *gp<u64>(length) = total;
            return st::BUFFER_TOO_SMALL;
        }
        if (!vm.writable(recv, total)) return st::ACCESS_VIOLATION;
    }
    NTSTATUS result = handle_csr_api(send, *gp<u32>(send + msg::ApiNumber), total);
    if (recv) {
        if (recv != send) std::memmove(gp<void>(recv), gp<void>(send), total);
        *gp<u64>(length) = total;
        *gp<u16>(recv + msg::Type) = kLpcReply;
        *gp<u32>(recv + msg::ReturnValue) = result;
    }
    return st::SUCCESS;
}

NTSTATUS csr_connect(u64 object_id, u64 out, u64 view, u64 sv, u64 mml, u64 info, u64 length) {
    auto& vm = AddressSpace::get();
    auto fail = [&](NTSTATUS s) {
        client().release_object(object_id);
        return s;
    };
    if (!vm.writable(out, sizeof(u64)) || (view && !vm.writable(view, 0x30)) ||
        (sv && !vm.writable(sv, 0x18)) || (mml && !vm.writable(mml, sizeof(u32))) ||
        (length && !vm.writable(length, sizeof(u32)))) return fail(st::ACCESS_VIOLATION);
    u32 len = length ? *gp<u32>(length) : 0;
    if (info && (len < 0x30 || len > kMaxMessage)) return fail(st::INFO_LENGTH_MISMATCH);
    if (info && !vm.writable(info, len)) return fail(st::ACCESS_VIOLATION);
    if ((view && *gp<u32>(view) != 0x30) || (sv && *gp<u32>(sv) != 0x18))
        return fail(st::INFO_LENGTH_MISMATCH);
    auto port = std::make_shared<Port>();
    port->csr = true;
    port->server_obj = object_id;
    // Client's port memory, if it asks for one.
    if (view) {
        NTSTATUS s;
        auto sec = ref_as<SectionImage>(*gp<u64>(view + 0x08), ObjType::Section, s);
        if (!sec) return fail(s);
        if (sec->image || *gp<u32>(view + 0x10)) return fail(st::NOT_SUPPORTED);
        u64 size = *gp<u64>(view + 0x18);
        if (!size) size = sec->size;
        if (size > sec->size) return fail(st::INVALID_PARAMETER);
        u64 base = 0;
        s = vm.map_view(base, size, MEM_MAPPED, PAGE_READWRITE, sec->fd, 0, true, sec, 0);
        if (!ok(s)) return fail(s);
        *gp<u64>(view + 0x18) = size;
        *gp<u64>(view + 0x20) = base;
        *gp<u64>(view + 0x28) = base;
    }
    if (sv) {  // REMOTE_PORT_VIEW
        *gp<u64>(sv + 0x08) = 0;
        *gp<u64>(sv + 0x10) = 0;
    }
    if (mml) *gp<u32>(mml) = kMaxMessage;
    // CSR_API_CONNECTINFO {SharedSectionBase, SharedStaticServerData, SharedSectionHeap, DebugFlags,
    //                      SizeOfPebData, SizeOfTebData, NumberOfServerDllNames, ServerProcessId}
    if (info) {
        std::memset(gp<void>(info), 0, len);
        *gp<u64>(info + 0x00) = kServerBase;
        *gp<u64>(info + 0x08) = kServerBase; // static server table at offset zero
        *gp<u64>(info + 0x28) = kCsrProcessId;
    }
    *gp<u64>(out) = handles().insert(port, 0x1F0001, 0);
    return st::SUCCESS;
}

const UserShared* user_view() {
    u64 base;
    return ok(map_user(base)) ? gp<UserShared>(base) : nullptr;
}

const SystemColors& session_colors() {
    auto view = user_view();
    return view ? view->colors : default_colors;
}

ColorMode session_color_mode() {
    auto view = user_view();
    return view ? view->color_mode : ColorMode::Default;
}

bool system_dark() {
    auto view = user_view();
    return view && view->system_dark;
}
}  // namespace nt
