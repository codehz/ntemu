#include "control.hpp"
#include "log.hpp"
#include <sys/socket.h>
#include "abi/environment.hpp"
#include <fcntl.h>
#include <poll.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "boot.hpp"
#include "fs.hpp"
#include "console.hpp"
#include "kernel_client.hpp"
#include "image.hpp"
#include "file_security.hpp"
#include "log.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {

static std::u16string read_pp_ustr(u64 pp, u32 off, bool normalized) {
    const auto* us = gp<const UnicodeString>(pp + off);
    u64 buf = us->Buffer;
    if (!buf || !us->Length) return {};
    if (!normalized) buf += pp;
    return std::u16string(gp<const char16_t>(buf), us->Length / 2);
}

// Environment is separately allocated, unlike the inline relative UNICODE_STRINGs.
static NTSTATUS child_environment(u64 pp, u64& addr, size_t& bytes) {
    addr = *gp<u64>(pp + 0x80);
    if (!addr) {
        u64 parent = *gp<u64>(process().peb + peb::ProcessParameters);
        if (!AddressSpace::get().readable(parent, 0x88)) return st::ACCESS_VIOLATION;
        addr = *gp<u64>(parent + 0x80);
    }
    if (addr & 1) return st::INVALID_PARAMETER;
    bool zero = false;
    for (bytes = 0; bytes < kMaxEnvironmentBytes;) {
        u64 cur = addr + bytes;
        size_t n = std::min<size_t>(4096 - (cur & 4095), kMaxEnvironmentBytes - bytes);
        if (!AddressSpace::get().readable(cur, n)) return st::ACCESS_VIOLATION;
        auto* p = gp<const char16_t>(cur);
        for (size_t i = 0; i < n / 2; ++i) {
            bytes += 2;
            if (!p[i] && zero) return st::SUCCESS;
            zero = !p[i];
        }
    }
    return st::INVALID_PARAMETER;
}

// The kernel RPC has one descriptor slot. Queue all inherited host streams
// with the environment in a single, already populated descriptor bundle.
static int child_environment_fd(u64 env, size_t bytes) {
    int fd = ::memfd_create("ntemu-env", MFD_CLOEXEC);
    if (fd < 0) return -1;
    for (size_t done = 0; done < bytes;) {
        ssize_t n = ::pwrite(fd, gp<const void>(env + done), bytes - done, done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            ::close(fd);
            return -1;
        }
        done += n;
    }
    int pair[2];
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) {
        ::close(fd);
        return -1;
    }
    int files[] = {0, 1, 2, fd, diagnostic_fd};
    bool sent = control::send(pair[0], control::Op::Launch, g_verbose, 0, 0, {}, files);
    ::close(fd);
    ::close(pair[0]);
    if (sent) return pair[1];
    ::close(pair[1]);
    return -1;
}

static NTSTATUS wait_child_ready(u64 proc_obj, int ready_fd, ProcessStateInfo& out) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    for (;;) {
        auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
        if (left.count() <= 0) return st::UNSUCCESSFUL;
        pollfd pfd{ready_fd, POLLIN, 0};
        int pr = ::poll(&pfd, 1, static_cast<int>(left.count()));
        if (pr < 0) {
            if (errno == EINTR) continue;
            return st::UNSUCCESSFUL;
        }
        if (pr == 0) return st::UNSUCCESSFUL;
        u64 v = 0;
        ssize_t r = ::read(ready_fd, &v, sizeof(v));
        (void)r;
        out = client().process_state(proc_obj);
        if (!nt::ok(out.status)) return out.status;
        if (out.ready) return st::SUCCESS;
        if (out.exited) return st::UNSUCCESSFUL;
    }
}

static void fill_process_attributes(u64 alist, u64 pid, u64 tid, u64 teb, const SectionImageInformation* img) {
    if (!alist || !AddressSpace::get().readable(alist, 8)) return;
    u64 total = *gp<u64>(alist);
    if (total < 8) return;
    u32 count = static_cast<u32>((total - 8) / 0x20);
    u64 at = alist + 8;
    for (u32 i = 0; i < count; ++i, at += 0x20) {
        if (!AddressSpace::get().readable(at, 0x20)) break;
        u64 attribute = *gp<u64>(at);
        u64 size = *gp<u64>(at + 8);
        u64 value = *gp<u64>(at + 0x10);
        u64 number = attribute & 0xFFFFu;
        if (number == 3 && value && size >= 16 && AddressSpace::get().writable(value, 16)) {
            *gp<u64>(value) = pid;
            *gp<u64>(value + 8) = tid;
        } else if (number == 4 && value && size >= 8 && AddressSpace::get().writable(value, 8)) {
            *gp<u64>(value) = teb;
        } else if (number == 6 && value && img && size >= sizeof(SectionImageInformation) &&
                   AddressSpace::get().writable(value, sizeof(SectionImageInformation))) {
            std::memcpy(gp<void>(value), img, sizeof(SectionImageInformation));
        }
    }
}
static void fill_create_info(u64 ci_ptr, const ProcessStateInfo& ps, u64 file_handle, u64 section_handle) {
    if (!ci_ptr || !AddressSpace::get().readable(ci_ptr, 0x10)) return;
    u64 size = *gp<u64>(ci_ptr);
    auto put = [&](u32 off, const void* src, size_t n) {
        if (off + n <= size && AddressSpace::get().writable(ci_ptr + off, n))
            std::memcpy(gp<void>(ci_ptr + off), src, n);
    };
    u32 success = 6;  // PsCreateSuccess
    put(8, &success, sizeof(success));
    u32 z32 = 0;
    u64 z64 = 0;
    put(0x10, &z32, 4);            // OutputFlags
    put(0x18, &file_handle, 8);    // FileHandle
    put(0x20, &section_handle, 8); // SectionHandle
    put(0x28, &ps.pp, 8);          // UserProcessParametersNative
    put(0x30, &z32, 4);
    put(0x34, &z32, 4);
    put(0x38, &ps.peb, 8);         // PebAddressNative
    put(0x40, &z32, 4);
    put(0x48, &z64, 8);            // ManifestAddress
    put(0x50, &z32, 4);            // ManifestSize
}

static NTSTATUS child_filter(u64 list, std::optional<ChildFilter>& filter, ServicePrimary& service) {
    if (!list) return st::SUCCESS;
    auto& vm = AddressSpace::get();
    if (!vm.readable(list, 8)) return st::ACCESS_VIOLATION;
    u64 total = *gp<u64>(list);
    if (total < 8 || (total - 8) % 32 || total > 65536) return st::INVALID_PARAMETER;
    if (!vm.readable(list, total)) return st::ACCESS_VIOLATION;
    std::optional<u32> package_policy;
    for (u64 at = list + 8; at < list + total; at += 32) {
        auto attr = *gp<u64>(at);
        // PsAttributeAllApplicationPackagesPolicy: input PULONG, not an inline value.
        if ((attr & 0xffff) == 21) {
            if (package_policy || attr != 0x20015 || *gp<u64>(at + 8) != sizeof(u32) || *gp<u64>(at + 24))
                return st::INVALID_PARAMETER;
            const auto value = *gp<u64>(at + 16);
            if (value % alignof(u32)) return st::DATATYPE_MISALIGNMENT;
            if (!vm.readable(value, sizeof(u32))) return st::ACCESS_VIOLATION;
            u32 flags;
            std::memcpy(&flags, gp<const void>(value), sizeof(flags));
            package_policy = flags;
            continue;
        }
        if ((attr & 0xffff) != 2) continue; // PsAttributeToken
        if (filter || service.handle || service.activation || attr != 0x60002 || *gp<u64>(at + 8) != sizeof(u64))
            return st::INVALID_PARAMETER;
        HandleEntry entry;
        if (!handles().entry(*gp<u64>(at + 16), entry)) return st::INVALID_HANDLE;
        if (entry.obj->type != ObjType::Token) return st::OBJECT_TYPE_MISMATCH;
        if (!(entry.access & 1)) return st::ACCESS_DENIED; // TOKEN_ASSIGN_PRIMARY
        auto token = std::static_pointer_cast<Token>(entry.obj);
        if (token->kind != 1) return 0xc00000a8; // STATUS_BAD_TOKEN_TYPE
        auto primary = current_primary_token();
        auto original = primary->snapshot();
        auto state = token->snapshot();
        // The broker takes the entire original logon (including any filter)
        // from the pending activation, not from the launcher's primary.
        if (!process().session_id && token->alpc_request && !state.restrictions.package.active() &&
            (token->session_id || token->authentication_id == 0x3e4 || token->authentication_id == 0x3e5)) {
            service.activation = token->alpc_request;
            continue;
        }
        if (token->server_obj && !process().session_id && !state.restrictions.filtered) {
            service = {*gp<u64>(at + 16), state.privileges, state.available_privileges};
            continue;
        }
        if (!state.restrictions.filtered || primary->authentication_id != token->authentication_id ||
            primary->session_id != token->session_id || primary->user_sid_len != token->user_sid_len ||
            std::memcmp(primary->user_sid, token->user_sid, token->user_sid_len) ||
            std::memcmp(primary->logon_sid, token->logon_sid, sizeof(token->logon_sid)) ||
            original.service_sid != state.service_sid || original.extra_sids != state.extra_sids ||
            original.integrity < state.integrity ||
            original.mandatory_policy != state.mandatory_policy) return st::ACCESS_DENIED;
        filter = ChildFilter{state.groups, state.available_groups, state.privileges,
                             state.available_privileges, state.restrictions, state.default_dacl, state.integrity};
        if (state.restrictions.package.active()) {
            if (!state.package_objects) return st::ACCESS_DENIED;
            filter->package_objects = *state.package_objects;
        }
    }
    // Win11 captures the whole ULONG but tests only OPT_OUT (bit 0) on
    // AppContainer tokens. Never relax an existing LPAC or change the source.
    if ((package_policy.value_or(0) & 1u) && filter && filter->restrictions.package.active())
        filter->restrictions.package.lpac = true;
    return st::SUCCESS;
}

NTSYS(NtCreateUserProcess) {
    u64 process_out = c.arg(0);
    u64 thread_out = c.arg(1);
    u32 process_access = c.arg32(2);
    u32 thread_access = c.arg32(3);
    // CreateProcess requests MAXIMUM_ALLOWED. Store the granted rights on
    // the new handles, not the request bit, for later PROCESS_DUP_HANDLE checks.
    constexpr u32 maximum_allowed = 0x02000000;
    if (process_access & maximum_allowed) process_access = 0x1fffff;
    if (thread_access & maximum_allowed) thread_access = 0x1fffff;
    u64 process_attrs = c.arg(4);
    u64 thread_attrs = c.arg(5);
    u32 process_flags = c.arg32(6);
    u32 thread_flags = c.arg32(7);
    u64 pp = c.arg(8);
    u64 ci_ptr = c.arg(9);
    if (!process_out || !thread_out) return st::ACCESS_VIOLATION;
    if (!pp || !AddressSpace::get().readable(pp, 0x88)) return st::ACCESS_VIOLATION;
    // Only the bootstrapped SCM launches managed services. Its workers' own
    // children (including RunAs and activation) inherit a Windows environment.
    const bool scm = g_config.local_system && !process().parent_pid &&
                     process().image_path == u"\\??\\C:\\Windows\\System32\\services.exe";
    u64 env = 0;
    size_t env_bytes = 0;
    if (!scm) {
        auto status = child_environment(pp, env, env_bytes);
        if (!ok(status)) return status;
    }
    u32 pp_flags = *gp<u32>(pp + 0x8);
    bool normalized = (pp_flags & 1) != 0;
    std::u16string image = read_pp_ustr(pp, 0x60, normalized);
    std::u16string cmdline = read_pp_ustr(pp, 0x70, normalized);
    std::u16string cwd = read_pp_ustr(pp, 0x38, normalized);
    auto read_startup_string = [&](u32 offset, u32 limit, std::u16string& result) -> NTSTATUS {
        auto& vm = AddressSpace::get();
        if (!vm.readable(pp + offset, sizeof(UnicodeString))) return st::SUCCESS;
        const auto us = *gp<const UnicodeString>(pp + offset);
        if (us.Length & 1 || us.Length > us.MaximumLength || us.Length > limit) return st::INVALID_PARAMETER;
        if (!us.Length) return st::SUCCESS;
        u64 addr = us.Buffer + (normalized ? 0 : pp);
        if (!us.Buffer || addr < us.Buffer || !vm.readable(addr, us.Length)) return st::ACCESS_VIOLATION;
        result.assign(gp<const char16_t>(addr), us.Length / 2);
        return st::SUCCESS;
    };
    std::u16string desktop, window_title;
    auto startup_status = read_startup_string(upp::DesktopInfo, 1022, desktop);
    if (!ok(startup_status)) return startup_status;
    startup_status = read_startup_string(upp::WindowTitle, 0xfffc, window_title);
    if (!ok(startup_status)) return startup_status;
    LOG_TRACE("[process] NtCreateUserProcess flags=%x thread=%x ppflags=%x image=%s cwd=%s ci=%llx",
              process_flags, thread_flags, pp_flags, narrow(image).c_str(), narrow(cwd).c_str(),
              (unsigned long long)ci_ptr);
    if (ci_ptr && AddressSpace::get().readable(ci_ptr, 0x10))
        LOG_TRACE("[process] create info size %llu state %u", (unsigned long long)*gp<u64>(ci_ptr),
                  *gp<u32>(ci_ptr + 8));
    if (image.empty()) {
        LOG_TRACE("[process] NtCreateUserProcess: empty ImagePathName (pp flags %x)", pp_flags);
        return st::INVALID_PARAMETER;
    }
    image = dos_to_nt(image);
    if (cmdline.empty()) cmdline = image;
    if (cwd.empty()) cwd = g_config.cwd;
    u32 create_flags = process_flags | ((thread_flags & 1u) ? 0x200u : 0u);
    std::optional<ChildFilter> filter;
    ServicePrimary service;
    auto filter_status = child_filter(c.arg(10), filter, service);
    if (!ok(filter_status)) return filter_status;
    std::vector<InheritedHandle> inherited;
    if (process_flags & (0x4u | 0x100u)) {
        // STARTUPINFOEX supplies PS_ATTRIBUTE_HANDLE_LIST when close_fds is
        // requested with redirected streams. Don't leak unrelated pipe writers.
        std::set<u64> allowed;
        u64 list = c.arg(10);
        if (list) {
            auto& as = AddressSpace::get();
            if (!as.readable(list, 8)) return st::ACCESS_VIOLATION;
            u64 total = *gp<u64>(list);
            if (total < 8 || (total - 8) % 32 || total > 65536) return st::INVALID_PARAMETER;
            if (!as.readable(list, total)) return st::ACCESS_VIOLATION;
            for (u64 at = list + 8; at < list + total; at += 32) {
                if (*gp<u64>(at) != 0x2000b) continue;
                u64 size = *gp<u64>(at + 8), ptr = *gp<u64>(at + 16);
                if (!size || size % 8 || !allowed.empty()) return st::INVALID_PARAMETER;
                if (!as.readable(ptr, size)) return st::ACCESS_VIOLATION;
                for (u64 i = 0; i < size; i += 8) allowed.insert(*gp<u64>(ptr + i));
            }
        }
        auto all = handles().snapshot();
        for (auto& [h, e] : all) {
            if (!(e.attributes & OBJ_INHERIT) || !e.obj) continue;
            if (!allowed.empty() && !allowed.contains(h)) continue;
            InheritedHandle ih;
            ih.handle = h;
            ih.access = e.access;
            ih.attributes = e.attributes;
            if (e.obj->server_obj) {
                ih.objid = e.obj->server_obj;
            } else if (e.obj->type == ObjType::File) {
                auto f = std::static_pointer_cast<File>(e.obj);
                if (f->dev == File::Dev::Null) {
                    ih.kind = 2;
                } else if (f->dev == File::Dev::Console) {
                    ih.kind = 1;
                    ih.objid = f->con_object;
                    ih.con_kind = f->con;
                    ih.console_key = f->con_key.empty() ? attached_console_key() : f->con_key;
                } else continue;
            } else {
                continue;
            }
            inherited.push_back(std::move(ih));
        }
    }

    // KernelBase can request a new console even for a GUI image. Resolve the
    // target subsystem before starting a terminal or inheriting a console.
    NTSTATUS image_status;
    auto target_sec = open_image_section(image, image_status);
    if (!target_sec) return image_status;
    if (filter && filter->restrictions.package.active()) {
        auto subject = cm::primary_subject();
        subject.groups = filter->groups;
        subject.privileges = filter->privileges;
        subject.integrity = filter->integrity;
        subject.restrictions = filter->restrictions;
        auto status = disk::check_package_image(target_sec->fd, image, subject);
        if (!ok(status)) return status;
    }
    const bool cui = target_sec->img.subsystem == IMAGE_SUBSYSTEM_WINDOWS_CUI;
    u64 child_console = *gp<u64>(pp + 0x10);
    u32 console_flags = *gp<u32>(pp + 0x18);
    u32 console_group = 0;
    if (*gp<u32>(pp + 4) >= 0x40C && AddressSpace::get().readable(pp + 0x408, sizeof(u32)))
        console_group = *gp<u32>(pp + 0x408);
    u64 child_std[3] = {0, 0, 0};
    if (AddressSpace::get().readable(pp, 0x40)) {
        child_std[0] = *gp<u64>(pp + 0x20);
        child_std[1] = *gp<u64>(pp + 0x28);
        child_std[2] = *gp<u64>(pp + 0x30);
    }
    // Windows 11 KernelBase values (observed in the child process parameters):
    //   -1 (0xffff...ffff)   DETACHED_PROCESS / no console
    //   -2 (0xffff...fffe)   CREATE_NEW_CONSOLE, allocate a console with a window
    //   -3 (0xffff...fffd)   CREATE_NO_WINDOW, allocate a hidden console
    //   any other nonzero   inherit the parent's console reference
    constexpr u64 kConsoleDetached = ~0ull;
    constexpr u64 kConsoleAlloc = ~0ull - 1;
    constexpr u64 kConsoleAllocNoWindow = ~0ull - 2;
    bool inherit_console = cui && child_console != 0 && child_console != kConsoleDetached &&
                           child_console != kConsoleAlloc && child_console != kConsoleAllocNoWindow;
    std::string child_console_key;
    u64 std_want[3] = {0, 0, 0};
    if (cui && (child_console == kConsoleAlloc || child_console == kConsoleAllocNoWindow)) {
        // Session 0 children get hidden consoles even for CREATE_NEW_CONSOLE.
        std::string key = allocate_console_key();
        std::string err;
        bool want_window = child_console == kConsoleAlloc && process().session_id != 0;
        if (console_spawn_host(key, false, want_window, err)) {
            child_console_key = key;
            std_want[0] = 1;  // fresh unbound console input
            std_want[1] = 2;  // fresh unbound console output
            std_want[2] = 2;
        } else {
            LOG_INFO("[console] cannot start console host for child: %s", err.c_str());
            return st::INSUFFICIENT_RESOURCES;
        }
    } else if (inherit_console && console_attached()) {
        // Inherit the parent's console.
        child_console_key = attached_console_key();
    }
    // A console file cannot be rebound to another console's stream cookies.
    std::erase_if(inherited, [&](const InheritedHandle& h) {
        return h.kind == 1 && (child_console_key.empty() || h.console_key != child_console_key);
    });
    // GUI and detached children have no implicit console streams.
    // STARTF_USESTDHANDLES may redirect any subset, leaving other streams NULL.
    bool explicit_std = AddressSpace::get().readable(pp, 0xA8) && (*gp<u32>(pp + 0xA4) & 0x100);
    for (int i = 0; i < 3; ++i) {
        if (child_std[i] && child_std[i] != ~0ull) std_want[i] = child_std[i];
        else if (!cui || child_console == kConsoleDetached || explicit_std) std_want[i] = ~0ull;
    }
    if (!explicit_std && inherit_console && !child_std[0] && !child_std[1] && !child_std[2] && !child_console_key.empty()) {
        u64 parent_pp = process().peb ? *gp<u64>(process().peb + peb::ProcessParameters) : 0;
        if (parent_pp && AddressSpace::get().readable(parent_pp, 0x40)) {
            constexpr u32 kStdOff[3] = {0x20, 0x28, 0x30};
            for (int i = 0; i < 3; ++i) {
                u64 ph = *gp<u64>(parent_pp + kStdOff[i]);
                if (!ph || ph == ~0ull) continue;
                HandleEntry pe;
                if (!handles().entry(ph, pe) || !pe.obj) continue;
                if (pe.obj->type == ObjType::File) {
                    auto pf = std::static_pointer_cast<File>(pe.obj);
                    if (pf->dev == File::Dev::Console) {
                        bool passed = std::any_of(inherited.begin(), inherited.end(), [&](const auto& h) {
                            return h.kind == 1 && h.handle == ph;
                        });
                        std_want[i] = passed ? ph : (i == 0 ? 1 : 2);
                        continue;
                    }
                }
                if ((pe.attributes & 0x2u) && pe.obj->server_obj) std_want[i] = ph;
            }
        }
    }
    LOG_TRACE("[process] child console=%llx ConsoleFlags=%x ProcessGroupId=%u -> key='%s' std %llx/%llx/%llx",
              (unsigned long long)child_console, console_flags, console_group,
              child_console_key.c_str(), (unsigned long long)std_want[0], (unsigned long long)std_want[1],
              (unsigned long long)std_want[2]);

    int env_fd = -1;
    if (!scm) {
        env_fd = child_environment_fd(env, env_bytes);
        if (env_fd < 0) return st::INSUFFICIENT_RESOURCES;
    }
    auto ci = client().create_process(image, cmdline, cwd, desktop, window_title, create_flags, inherited,
                                      child_console_key, std_want[0], std_want[1], std_want[2], console_flags, console_group,
                                      filter ? &*filter : nullptr, service, env_fd);
    if (env_fd >= 0) ::close(env_fd);
    if (!nt::ok(ci.status)) {
        LOG_TRACE("[process] create_process failed 0x%x", ci.status);
        return ci.status;
    }
    auto abort_child = [&] {
        client().terminate_process(ci.proc_obj, st::UNSUCCESSFUL);
        client().release_object(ci.thread_obj);
        client().release_object(ci.proc_obj);
    };
    int pfd = -1, tfd = -1;
    NTSTATUS gs = client().get_sync_fd(ci.proc_obj, pfd);
    if (nt::ok(gs)) gs = client().get_sync_fd(ci.thread_obj, tfd);
    if (!nt::ok(gs) || pfd < 0 || tfd < 0) {
        if (pfd >= 0) ::close(pfd);
        if (tfd >= 0) ::close(tfd);
        if (ci.ready_fd >= 0) ::close(ci.ready_fd);
        abort_child();
        return nt::ok(gs) ? st::UNSUCCESSFUL : gs;
    }
    ProcessStateInfo ps;
    NTSTATUS ws = wait_child_ready(ci.proc_obj, ci.ready_fd, ps);
    if (ci.ready_fd >= 0) ::close(ci.ready_fd);
    if (!nt::ok(ws)) {
        LOG_TRACE("[process] child %llu failed to become ready", (unsigned long long)ci.pid);
        ::close(pfd);
        ::close(tfd);
        abort_child();
        return ws;
    }
    auto p = std::make_shared<Process>();
    p->pid = ci.pid;
    p->session_id = ci.session_id;
    p->parent_pid = process().pid;
    p->image_path = image;
    p->command_line = cmdline;
    p->create_time = ci.create_time;
    p->host_pid = ps.host_pid;
    p->peb = ps.peb;
    p->image_base = ps.image_base;
    p->server_obj = ci.proc_obj;
    p->sync_fd = pfd;
    auto t = std::make_shared<Thread>();
    t->pid = ci.pid;
    t->tid = ci.tid;
    t->server_obj = ci.thread_obj;
    t->sync_fd = tfd;
    auto qi = client().query_thread(ci.thread_obj);
    if (nt::ok(qi.status)) {
        t->pid = qi.pid;
        t->tid = qi.tid;
        t->teb = qi.teb;
        t->start = qi.start;
        t->param = qi.param;
        t->stack_base = qi.stack_base;
        t->stack_alloc = qi.stack_alloc;
        t->create_time = qi.create_time;
        t->suspended.store(qi.suspended);
    }
    u64 file_handle = 0;
    int fd = ::fcntl(target_sec->fd, F_DUPFD_CLOEXEC, 0);
    if (fd >= 0) {
        auto f = std::make_shared<File>();
        f->fd = fd;
        f->owns_fd = true;
        f->dev = File::Dev::Disk;
        f->host_path = target_sec->host_path;
        f->nt_path = image;
        f->access = cm::package_process() || (filter && filter->restrictions.package.active()) ? 0x1200a9 : 0x12019f;
        f->options = 0x40;
        file_handle = handles().insert(f, f->access, 0);
    }
    u64 section_handle = handles().insert(target_sec, 0x1F0007, 0);
    auto si = image_information(target_sec->img);
    si.TransferAddress = ps.image_base + target_sec->img.entry_rva;
    fill_process_attributes(c.arg(10), ci.pid, ci.tid, qi.teb ? qi.teb : t->teb, &si);
    *gp<u64>(process_out) = handles().insert(p, process_access, handle_attributes(process_attrs));
    *gp<u64>(thread_out) = handles().insert(t, thread_access, handle_attributes(thread_attrs));
    fill_create_info(ci_ptr, ps, file_handle, section_handle);
    LOG_INFO("[process] created pid %llu tid %llu host %llu image %s", (unsigned long long)ci.pid,
             (unsigned long long)ci.tid, (unsigned long long)ps.host_pid, narrow(image).c_str());
    return st::SUCCESS;
}

}  // namespace nt
