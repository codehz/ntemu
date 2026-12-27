// A minimal stand-in for the Windows client/server runtime server (csrss).
//
// ntdll and kernelbase connect every Win32 process to csrss: they open the session's
// SharedSection, connect to ApiPort with NtConnectPort, map the shared section read-only and
// send API messages with NtAlpcSendWaitReceivePort. We have no server process, so the shared
// section is built here and the port answers in place.
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cstring>
#include <vector>

#include "boot.hpp"
#include "fs.hpp"
#include "kernel_client.hpp"
#include "image.hpp"
#include "log.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif

namespace nt {

namespace {
constexpr u64 kSharedSize = 0x10000;
constexpr u64 kServerBase = 0x7FF000000000ull;  // where the shared section is "in the server"
constexpr u64 kCsrProcessId = 0x1F0;

// PORT_MESSAGE (64-bit) followed by the CSR API header.
namespace msg {
constexpr u64 DataLength = 0x00;   // u16
constexpr u64 TotalLength = 0x02;  // u16
constexpr u64 Type = 0x04;         // u16
constexpr u64 ApiNumber = 0x30;    // u32: server dll index << 16 | api
constexpr u64 ReturnValue = 0x34;  // NTSTATUS
constexpr u64 Data = 0x40;         // API-specific body
}  // namespace msg

constexpr u16 kLpcReply = 2;

struct CsrShared {
    std::shared_ptr<SectionImage> section;
    std::shared_ptr<Port> port;
    u8* host = nullptr;  // our writable alias
    u64 guest = 0;       // the server's address of the section
    u64 used = 0;
    u64 static_server_data = 0;  // guest address of the PVOID[] indexed by server dll
    u64 user_view = 0;  // client mapping of the window server data
    u64 user_data = 0;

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

CsrShared& shared() {
    static CsrShared ss;
    static bool once = false;
    if (once) return ss;
    once = true;
    auto sec = std::make_shared<SectionImage>();
    sec->image = false;
    sec->size = kSharedSize;
    sec->prot = PAGE_READWRITE;
    sec->attrs = SEC_COMMIT;
    sec->fd = static_cast<int>(syscall(SYS_memfd_create, "csr-shared", MFD_CLOEXEC | MFD_NOEXEC_SEAL));
    if (sec->fd < 0 || ftruncate(sec->fd, kSharedSize) != 0) {
        logf("fatal: cannot create the CSR shared section");
        _exit(70);
    }
    sec->owns_fd = true;
    void* host = mmap(nullptr, kSharedSize, PROT_READ | PROT_WRITE, MAP_SHARED, sec->fd, 0);
    if (host == MAP_FAILED) {
        logf("fatal: cannot map the CSR shared section");
        _exit(70);
    }
    ss.section = sec;
    ss.host = static_cast<u8*>(host);
    std::memset(ss.host, 0, kSharedSize);
    ss.guest = kServerBase;

    // PVOID ReadOnlyStaticServerData[16], one per server dll; 1 is basesrv.
    u64 table = ss.alloc(16 * 8);
    ss.static_server_data = ss.guest + table;

    // BASE_STATIC_SERVER_DATA.
    constexpr u64 kBaseSize = 0x1000;
    u64 base = ss.alloc(kBaseSize, 16);
    u8* b = ss.host + base;
    ss.ustr(base + 0x00, u"C:\\Windows");
    ss.ustr(base + 0x10, u"C:\\Windows\\system32");
    ss.ustr(base + 0x20, u"\\Sessions\\1\\BaseNamedObjects");
    *reinterpret_cast<u16*>(b + 0x30) = 10;
    *reinterpret_cast<u16*>(b + 0x32) = 0;
    *reinterpret_cast<u16*>(b + 0x34) = static_cast<u16>(g_config.build);
    // INIFILE_MAPPING {FileNames, DefaultFileNameMapping, WinIniFileMapping}
    *reinterpret_cast<u64*>(b + 0x170) = ss.guest + ss.alloc(0x20, 16);
    *reinterpret_cast<u32*>(b + 0x9C8) = ~0u;
    // kernelbase relocates the block's string pointers by Self minus where the block says it is.
    *reinterpret_cast<u64*>(b + 0x9E8) = ss.guest + base;
    reinterpret_cast<u64*>(ss.host + table)[1] = ss.guest + base;
    ss.user_data = ss.alloc(0x8000, kPage);
    // CharToOemA translates in place through SERVERINFO. The guest uses CP936
    // for both ANSI and OEM, so even DBCS lead and trail bytes are unchanged.
    auto* ansi_to_oem = ss.host + ss.user_data + 0x664;
    for (unsigned i = 0; i < 256; ++i) ansi_to_oem[i] = static_cast<u8>(i);

    auto si = client().create_section(u"\\Sessions\\1\\Windows\\SharedSection", false, OBJ_OPENIF | OBJ_CASE_INSENSITIVE, false, sec->attrs,
                                      sec->prot, sec->size, u"\\Sessions\\1\\Windows\\SharedSection", u"", sec->fd);
    if (!nt::ok(si.status)) {
        logf("fatal: cannot register CSR shared section (0x%x)", si.status);
        _exit(70);
    }
    if (si.fd >= 0) ::close(si.fd);
    sec->server_obj = si.objid;
    ss.port = std::make_shared<Port>();
    ss.port->csr = true;
    auto pi = client().create_port(u"\\Sessions\\1\\Windows\\ApiPort", true, OBJ_OPENIF | OBJ_CASE_INSENSITIVE, false);
    if (!nt::ok(pi.status)) {
        logf("fatal: cannot register CSR ApiPort (0x%x)", pi.status);
        _exit(70);
    }
    ss.port->server_obj = pi.objid;
    return ss;
}

// Win11 x64 USERCONNECT: version fields followed by SHAREDINFO at +8.
// USER32 reads SERVERINFO even in a console process with no desktop objects.
NTSTATUS connect_user(u64 info, u32 size) {
    if (size != 0x248) return st::INFO_LENGTH_MISMATCH;
    auto& vm = AddressSpace::get();
    if (!vm.writable(info, size)) return st::ACCESS_VIOLATION;
    auto& ss = shared();
    if (!ss.user_view) {
        NTSTATUS s = vm.map_view(ss.user_view, kSharedSize, MEM_MAPPED, PAGE_READONLY,
                                 ss.section->fd, 0, true, ss.section);
        if (!ok(s)) return s;
    }
    std::memset(gp<void>(info + 8), 0, size - 8);
    *gp<u64>(info + 8) = ss.user_view + ss.user_data;
    return st::SUCCESS;
}

NTSTATUS handle_csr_api(u64 m) {
    u32 api = *gp<u32>(m + msg::ApiNumber);
    u32 dll = api >> 16, number = api & 0xFFFF;
    LOG_TRACE("[csr] api %u:%u", dll, number);
    switch (api) {
        case 0x00000000: {  // ClientConnect: {ServerDllIndex, ConnectionInfo, ConnectionInfoSize}
            u64 data = m + msg::Data;
            u32 index = *gp<u32>(data);
            u64 info = *gp<u64>(data + 8);
            u32 size = *gp<u32>(data + 16);
            LOG_TRACE("[csr] connect server %u info %llx size %x", index, (unsigned long long)info, size);
            if (index == 3) return connect_user(info, size);
            return st::SUCCESS;
        }
        case 0x0001001E: {  // basesrv SxsCreateActivationContext: output activation context pointer
            // A successful null result makes CreateActCtxWWorker abort DLL
            // loading with STATUS_INVALID_PARAMETER instead of using the
            // loader's normal missing-manifest path.
            auto context = *gp<u64>(process().peb + 0x2F8);
            if (!context) return 0xc000008b; // STATUS_RESOURCE_NAME_NOT_FOUND
            u64 out = *gp<u64>(m + msg::Data + 0xB8);
            if (!AddressSpace::get().writable(out, sizeof(context))) return st::ACCESS_VIOLATION;
            *gp<u64>(out) = context;
            return st::SUCCESS;
        }
        default:
            LOG_INFO("[csr] api %u:%u not handled", dll, number);
            return st::SUCCESS;
    }
}

// The USER thread attachment is lazy. A console thread has no windows or input queue.
NTSYS(NtUserGetThreadState) {
    if (c.arg32(0) != 0x0e) return 0;
    auto& info = *gp<u64>(t_self->teb + 0x78);  // TEB.Win32ThreadInfo
    if (!info) info = t_self->teb + 0x800;  // opaque identity backed by TEB.Win32ClientInfo
    return info;
}

NTSYS(NtGdiInit2) {
    // gdi32full requires DC_BRUSH and DC_PEN even for non-graphical processes.
    auto& table = *gp<u64>(process().peb + 0xf8);  // PEB.GdiSharedHandleTable
    if (!table) {
        // GDI_SHARED_MEMORY includes session metadata after the handle entries.
        // Win11 gdi32full reads the batch configuration at offset 0x180094.
        constexpr u64 entries = 0x10000 * 0x18;
        u64 addr = 0, bytes = entries + kPage;
        auto& vm = AddressSpace::get();
        if (!ok(vm.allocate(addr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE))) return 0;
        auto stock = [addr](u32 id, u16 type) {
            // Stock bit and full object type form the handle's upper word.
            u16 unique = 0x80 | type;
            u64 entry = addr + id * 0x18;
            *gp<u16>(entry + 0xc) = unique;
            *gp<u8>(entry + 0xe) = type & 0x1f;
            *gp<u64>(addr + entries + 0xb0 + id * 8) = (u64(unique) << 16) | id;
        };
        stock(18, 0x10);  // DC_BRUSH
        stock(19, 0x30);  // DC_PEN
        u32 old;
        if (!ok(vm.protect(addr, bytes, PAGE_READONLY, old))) {
            bytes = 0;
            vm.free(addr, bytes, MEM_RELEASE);
            return 0;
        }
        table = addr;
    }
    return table;
}

u64 csr_send(Call& c) {
    u64 send = c.arg(2), recv = c.arg(4);
    if (!send) return st::INVALID_PARAMETER;
    NTSTATUS result = handle_csr_api(send);
    if (recv) {
        if (recv != send) {
            u16 total = *gp<u16>(send + msg::TotalLength);
            std::memmove(gp<void>(recv), gp<void>(send), total);
        }
        *gp<u16>(recv + msg::Type) = kLpcReply;
        *gp<u32>(recv + msg::ReturnValue) = result;
    }
    return st::SUCCESS;
}

}  // namespace

void csr_init() { shared(); }

NTSTATUS ipc_connect(Call& c);
NTSTATUS ipc_send_wait(Call& c);

NTSYS(NtConnectPort) {
    // (PortHandle, PortName, SecurityQos, ClientView, ServerView, MaxMessageLength,
    //  ConnectionInformation, ConnectionInformationLength)
    CsrShared& ss = shared();
    std::u16string path = read_ustr(c.arg(1));
    auto ni = client().lookup_name(path);
    if (!nt::ok(ni.status)) {
        LOG_INFO("[port] %s not found", narrow(path).c_str());
        return st::OBJECT_NAME_NOT_FOUND;
    }
    if (ni.kind != static_cast<u32>(ObjType::Port)) {
        client().release_object(ni.objid);
        return st::OBJECT_TYPE_MISMATCH;
    }
    if (!(ni.aux & 1)) {
        client().release_object(ni.objid);
        return ipc_connect(c);
    }
    auto port = std::make_shared<Port>();
    port->csr = (ni.aux & 1) != 0;
    port->server_obj = ni.objid;
    // Client's port memory, if it asks for one.
    if (u64 view = c.arg(3)) {
        NTSTATUS s;
        auto sec = ref_as<SectionImage>(*gp<u64>(view + 0x08), ObjType::Section, s);
        if (!sec) {
            client().release_object(port->server_obj);
            return s;
        }
        u64 size = *gp<u64>(view + 0x18);
        if (!size) size = sec->size;
        u64 base = 0;
        s = AddressSpace::get().map_view(base, size, MEM_MAPPED, PAGE_READWRITE, sec->fd, 0, true, sec, 0);
        if (!nt::ok(s)) {
            client().release_object(port->server_obj);
            return s;
        }
        *gp<u64>(view + 0x18) = size;
        *gp<u64>(view + 0x20) = base;
        *gp<u64>(view + 0x28) = base;
    }
    if (u64 sv = c.arg(4)) {  // REMOTE_PORT_VIEW
        *gp<u64>(sv + 0x08) = 0;
        *gp<u64>(sv + 0x10) = 0;
    }
    if (u64 mml = c.arg(5)) *gp<u32>(mml) = 0x3B8;
    // CSR_API_CONNECTINFO {SharedSectionBase, SharedStaticServerData, SharedSectionHeap, DebugFlags,
    //                      SizeOfPebData, SizeOfTebData, NumberOfServerDllNames, ServerProcessId}
    if (u64 info = c.arg(6)) {
        u32 len = c.arg(7) ? *gp<u32>(c.arg(7)) : 0;
        std::memset(gp<void>(info), 0, len);
        if (len >= 0x30) {
            *gp<u64>(info + 0x00) = ss.guest;
            *gp<u64>(info + 0x08) = ss.static_server_data;
            *gp<u64>(info + 0x10) = 0;
            *gp<u64>(info + 0x28) = kCsrProcessId;
        }
    }
    *gp<u64>(c.arg(0)) = handles().insert(port, 0x1F0001, 0);
    return st::SUCCESS;
}

NTSYS(NtAlpcSendWaitReceivePort) {
    NTSTATUS s;
    auto port = ref_as<Port>(c.arg(0), ObjType::Port, s);
    if (!port) return s;
    if (port->csr) return csr_send(c);
    return ipc_send_wait(c);
}

}  // namespace nt
