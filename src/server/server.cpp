#include "activation.hpp"
#include "server.hpp"
#include "control.hpp"
#include <poll.h>
#include <sys/file.h>
#include <sys/resource.h>
#include "memory_protector.hpp"
#include "key_security.hpp"
#include "process_start.hpp"
#include "registry_roots.hpp"
#include "server_internal.hpp"
#include "driver_host.hpp"
#include "window_wire.hpp"

namespace nt::server {

void Server::handle(Conn& conn, Op op, BufIn& in, int in_fd) {
    if (!conn.negotiated && op != Op::Hello) {
        if (in_fd >= 0) ::close(in_fd);
        conn.dead = true;
        return;
    }
    switch (op) {
        case Op::Hello: {
            if (in_fd >= 0) ::close(in_fd);
            u32 version = in.r32(), profile = in.r32();
            auto root = in.rbytes();
            auto trust = in.rbytes();
            if (conn.negotiated || in_fd >= 0 || !in.ok || in.at != in.n)
                return reply_status(conn, st::NOT_SUPPORTED);
            if (version != proto::kProtocolVersion || profile != proto::kAbiProfile) {
                LOG_TRACE("[server] incompatible client protocol %u/%u, expected %u/%u", version, profile,
                          proto::kProtocolVersion, proto::kAbiProfile);
                return reply_status(conn, st::NOT_SUPPORTED);
            }
            if (root != system_root || trust != roots::trust_profile()) return reply_status(conn, st::INVALID_PARAMETER);
            conn.negotiated = true;
            BufOut out;
            out.w32(st::SUCCESS);
            out.w64(instance_id);
            return reply(conn, out);
        }
        case Op::ConnectFont:
            if (in_fd >= 0) ::close(in_fd);
            if (!conn.pid || in.n || in_fd >= 0) return reply_status(conn, st::INVALID_PARAMETER);
            return connect_font(conn);
        case Op::NsiWatch: {
            if (in_fd >= 0) ::close(in_fd);
            NsiTable table;
            if (in_fd >= 0 || in.n != sizeof(table)) return reply_status(conn, st::INVALID_PARAMETER);
            std::memcpy(&table, in.p, sizeof(table));
            return nsi_watch(conn, table);
        }
        case Op::Wnf:
            if (in_fd >= 0) {
                ::close(in_fd);
                return reply_status(conn, st::INVALID_PARAMETER);
            }
            return handle_wnf(conn, in);
        case Op::Trace:
            return handle_trace(conn, in, in_fd);
        case Op::Atom: {
            if (in_fd >= 0) ::close(in_fd);
            auto it = ss.procs.find(conn.pid);
            if (it == ss.procs.end() || it->second->exited) return reply_status(conn, st::INVALID_CID);
            auto& session = ss.sessions.entries.at(it->second->proc->session_id);
            BufOut out;
            session.atoms().request(conn.pid, in, out);
            return reply(conn, out);
        }
        case Op::IpcControl: {
            if (in_fd >= 0) ::close(in_fd);
            Ipc io;
            if (!conn.pid || !io.decode(in)) return reply_status(conn, st::INVALID_PARAMETER);
            if (io.impersonation && io.action != IpcAction::Request) return reply_status(conn, st::INVALID_PARAMETER);
            int fd = -1;
            NTSTATUS status = ipc(conn, io, fd);
            BufOut out;
            out.w32(status);
            if (status == st::SUCCESS || status == st::PENDING || status == st::BUFFER_TOO_SMALL) {
                io.name.clear();
                io.encode(out);
            }
            return reply(conn, out, status == st::PENDING ? fd : -1);
        }
        case Op::Surface: {
            if (in_fd >= 0) ::close(in_fd);
            auto it = ss.procs.find(conn.pid);
            if (it == ss.procs.end() || it->second->exited || !conn.thread || conn.thread->exited)
                return reply_status(conn, 1444);
            auto& session = ss.sessions.entries.at(it->second->proc->session_id);
            return displays[session.id].surface(*this, session, conn, in);
        }
        case Op::Window: {
            if (in_fd >= 0) ::close(in_fd);
            auto it = ss.procs.find(conn.pid);
            if (it == ss.procs.end() || it->second->exited || !conn.thread || conn.thread->exited)
                return reply_status(conn, 1444); // ERROR_INVALID_THREAD_ID
            auto& session = ss.sessions.entries.at(it->second->proc->session_id);
            WindowRequest request{static_cast<WindowOp>(in.r32())};
            if (request.op == WindowOp::Lookup || request.op == WindowOp::GetPlacement) {
                request.flags = in.r32();
                request.window.hwnd = in.r64();
            } else {
                request.window = proto::read_window(in, request.op == WindowOp::Create);
                request.value = in.r64();
                request.index = in.ri32();
                request.flags = in.r32();
                request.name = in.rstr();
                if (request.op == WindowOp::SetPlacement) request.placement = proto::read_placement(in);
            }
            if (!in.ok || in.at != in.n) return reply_status(conn, 87);
            auto& display = displays[session.id];
            auto result = SessionUser{*this, session, display}.request(conn, request);
            if (result.error) return reply_status(conn, result.error);
            BufOut out;
            out.b.reserve(256);
            out.w32(0);
            // Activation handles are addresses in the creating process.
            if (result.window.pid != conn.pid) result.window.activation_context = 0;
            proto::write_window(out, result.window);
            out.w32(result.window.dark_caption);
            out.w64(result.value);
            out.w32(result.handles.size());
            for (auto handle : result.handles) out.w64(handle);
            if (request.op == WindowOp::GetPlacement) proto::write_placement(out, result.placement);
            if (out.b.size() > proto::kMaxPayload) return reply_status(conn, 122);
            return reply(conn, out);
        }
        case Op::PublishCursor: {
            auto image = std::make_shared<CursorBitmap>();
            image->fd = in_fd;
            auto handle = in.r64();
            image->width = in.r32();
            image->height = in.r32();
            image->x = in.r32();
            image->y = in.r32();
            if (!in.ok || in.at != in.n || in_fd < 0) return reply_status(conn, st::INVALID_PARAMETER);
            auto it = ss.procs.find(conn.pid);
            if (it == ss.procs.end() || it->second->exited || !conn.thread || conn.thread->exited)
                return reply_status(conn, st::INVALID_CID);
            auto& table = *ss.sessions.entries.at(it->second->proc->session_id).user_table;
            return reply_status(conn, table.publish_cursor(conn.pid, handle, image) ? st::SUCCESS : st::INVALID_PARAMETER);
        }
        case Op::UserShared:
        case Op::CreateMenu:
        case Op::DestroyMenu:
        case Op::ChangeMenu:
        case Op::SystemIcon:
        case Op::CreateCursor:
        case Op::PublishAnimation:
        case Op::DestroyCursor:
        case Op::UserQueue: {
            if (in_fd >= 0) ::close(in_fd);
            auto it = ss.procs.find(conn.pid);
            if (it == ss.procs.end() || it->second->exited || !conn.thread || conn.thread->exited)
                return reply_status(conn, st::INVALID_CID);
            auto& session = ss.sessions.entries.at(it->second->proc->session_id);
            if (op == Op::UserQueue) {
                const auto& desktop = conn.thread->desktop ? conn.thread->desktop : it->second->default_desktop;
                return handle_queue(conn, in, session, desktop);
            }
            auto& table = *session.user_table;
            BufOut out;
            if (op == Op::PublishAnimation) {
                auto handle = in.r64();
                u32 images = in.r32(), count = in.r32();
                if (!in.ok || !CursorSequence::valid_counts(images, count) || in.n - in.at != (images + count) * 8)
                    return reply_status(conn, st::INVALID_PARAMETER);
                CursorSequence sequence;
                sequence.frames.reserve(images);
                sequence.steps.reserve(count);
                for (u32 i = 0; i < images; ++i) sequence.frames.push_back(in.r64());
                for (u32 i = 0; i < count; ++i) sequence.steps.push_back({in.r32(), in.r32()});
                return reply_status(conn, table.publish_animation(conn.pid, handle, std::move(sequence))
                                          ? st::SUCCESS : st::INVALID_PARAMETER);
            }
            if (op == Op::UserShared) {
                if (table.fd() < 0) return reply_status(conn, st::NO_MEMORY);
                if (displays[session.id].await_output(*this, session, conn)) return;
                out.w32(st::SUCCESS);
                return reply(conn, out, table.fd());
            }
            if (op == Op::SystemIcon) {
                auto type = in.r32();
                auto id = in.r32();
                if (!in.ok || in.at != in.n) return reply_status(conn, st::INVALID_PARAMETER);
                auto handle = table.system_icon(type, id);
                if (!handle) return reply_status(conn, st::INVALID_PARAMETER);
                out.w32(st::SUCCESS);
                out.w32(handle);
                return reply(conn, out);
            }
            if (op == Op::ChangeMenu) {
                u64 handle = in.r64();
                u32 action = in.r32(), item = in.r32(), flags = in.r32();
                UserMenuItem v{};
                v.type = in.r32();
                v.state = in.r32();
                v.id = in.r32();
                v.submenu = in.r64();
                v.checked = in.r64();
                v.unchecked = in.r64();
                v.data = in.r64();
                v.bitmap = in.r64();
                v.caption_width = in.r32();
                v.shortcut_width = in.r32();
                v.text_height = in.r32();
                auto text = in.rstr();
                if (!in.ok || in.at != in.n) return reply_status(conn, st::INVALID_PARAMETER);
                // Command lookup may have selected a submenu rather than the requested root.
                u64 reflow = 0;
                auto result = table.change_menu(conn.pid, handle, action, item, flags, v, text, reflow);
                if (reflow) session.windows.refresh_menu_rows(table, reflow);
                out.w32(st::SUCCESS);
                out.w32(result);
                return reply(conn, out);
            }
            if (op == Op::CreateMenu || op == Op::CreateCursor) {
                bool popup = op == Op::CreateMenu && in.r32() != 0;
                if (!in.ok || in.at != in.n) return reply_status(conn, st::INVALID_PARAMETER);
                auto handle = op == Op::CreateMenu ? table.create_menu(conn.pid, popup) : table.create_cursor(conn.pid);
                if (!handle) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
                out.w32(st::SUCCESS);
                out.w32(handle);
                return reply(conn, out);
            }
            auto handle = in.r64();
            if (!in.ok || in.at != in.n) return reply_status(conn, st::INVALID_PARAMETER);
            if (op == Op::DestroyCursor)
                return reply_status(conn, table.destroy_cursor(conn.pid, handle) ? st::SUCCESS : st::INVALID_HANDLE);
            return reply_status(conn, table.destroy_menu(conn.pid, handle) ? st::SUCCESS : st::INVALID_HANDLE);
        }
        case Op::UserObject:
            if (in_fd >= 0) ::close(in_fd);
            return handle_user(conn, in);
        case Op::ConsoleHostPid: {
            if (in_fd >= 0) ::close(in_fd);
            auto object = in.r64();
            if (!in.ok || in.at != in.n) return reply_status(conn, st::INVALID_PARAMETER);
            NTSTATUS status;
            auto proc = lookup_held(conn, object, ObjType::Process, status);
            if (!proc) return reply_status(conn, status);
            BufOut out;
            out.w32(st::SUCCESS);
            out.w64(console_host_pid(static_cast<Process&>(*proc).pid));
            return reply(conn, out);
        }
        case Op::GetConsole: {
            if (in_fd >= 0) ::close(in_fd);
            auto caller = ss.procs.find(conn.pid);
            if (caller == ss.procs.end() || caller->second->exited)
                return reply_status(conn, st::INVALID_CID);
            if (conn.host_socket || !caller->second->system_kind.empty())
                return reply_status(conn, st::ACCESS_DENIED);
            u64 pid = in.r64();
            if (!in.ok || in.at != in.n) return reply_status(conn, st::INVALID_PARAMETER);
            auto target = ss.procs.find(pid);
            if (target == ss.procs.end() || target->second->exited)
                return reply_status(conn, st::INVALID_CID);
            const auto& ps = *target->second;
            if (!ps.system_kind.empty() || services.contains(pid)) return reply_status(conn, st::ACCESS_DENIED);
            if (ps.proc->session_id != caller->second->proc->session_id) return reply_status(conn, st::ACCESS_DENIED);
            if (ps.live_console.empty()) return reply_status(conn, st::INVALID_HANDLE);
            caller->second->attach_console_key = ps.live_console;
            BufOut out;
            out.w32(st::SUCCESS);
            out.wbytes(ps.live_console);
            return reply(conn, out);
        }
        case Op::Registry:
            return registry.dispatch(*this, conn, in, in_fd);
        case Op::ConDrv:
            return handle_condrv(conn, in, in_fd);
        case Op::DriverResolve:
        case Op::DriverIo:
        case Op::DriverService:
            return handle_driver(conn, op, in, in_fd);
        case Op::SpawnConsole:
            return spawn_console(conn, in, in_fd);
        case Op::BindPackage: {
            PackageIdentity package{};
            for (auto& byte : package.package_sid) byte = in.r8();
            std::array<u64, 6> objects;
            for (auto& id : objects) id = in.r64();
            if (!in.ok || in.at != in.n || !package.active() || !package.valid())
                return reply_status(conn, st::INVALID_PARAMETER);
            if (!validate_package(conn.pid, package, objects)) return reply_status(conn, st::ACCESS_DENIED);
            for (auto id : objects) ss.acquire(conn.pid, id);
            return reply_status(conn, st::SUCCESS);
        }
        case Op::IssueLogon: {
            if (in_fd >= 0) ::close(in_fd);
            LogonToken data;
            if (in_fd >= 0 || in.n != sizeof(data)) return reply_status(conn, st::INVALID_PARAMETER);
            std::memcpy(&data, in.p, sizeof(data));
            u64 id;
            auto status = issue_logon(conn.pid, data, id);
            if (!ok(status)) return reply_status(conn, status);
            BufOut out;
            out.w32(status);
            out.w64(id);
            return reply(conn, out);
        }
        case Op::DuplicateSessionToken: {
            if (in_fd >= 0) ::close(in_fd);
            auto request = in.r32();
            auto handle = in.r64();
            if (in_fd >= 0 || !in.ok || in.at != in.n || bool(request) == bool(handle))
                return reply_status(conn, st::INVALID_PARAMETER);
            u64 id, luid;
            auto status = duplicate_session_token(conn.pid, request, handle, id, luid);
            if (!ok(status)) return reply_status(conn, status);
            BufOut out;
            out.w32(status);
            out.w64(id);
            out.w64(luid);
            return reply(conn, out);
        }
        case Op::SetTokenPolicy: {
            if (in_fd >= 0) ::close(in_fd);
            const auto id = in.r64();
            const auto cls = in.r32();
            const auto value = in.r64();
            if (!id && cls == 2 && in.ok && in.at == in.n && in_fd < 0) {
                // A shared service host adjusts its own primary's service groups
                // as members enter and leave. Only LSASS-assigned SIDs qualify.
                auto it = ss.procs.find(conn.pid);
                if (it == ss.procs.end() || it->second->exited || !it->second->logon)
                    return reply_status(conn, st::ACCESS_DENIED);
                auto& primary = it->second->logon;
                u32 allowed = primary->available_groups & cm::service_groups & ~primary->restrictions.deny_only;
                if (value & ~u64(allowed)) return reply_status(conn, st::ACCESS_DENIED);
                auto updated = std::make_shared<LogonToken>(*primary);
                updated->groups = (primary->groups & ~cm::service_groups) | u32(value);
                primary = std::move(updated);
                return reply_status(conn, st::SUCCESS);
            }
            if (cls == 6 && in.ok && in_fd < 0) {
                // The wire value for TokenDefaultDacl is the caller's handle.
                // Validate the grant independently of the token object ID.
                if (!conn.pid || !ss.procs.contains(conn.pid)) return reply_status(conn, st::ACCESS_DENIED);
                const auto& handles = ss.procs.at(conn.pid)->transfers.all();
                auto it = handles.find(value);
                if (it == handles.end() || it->second.objid != id || !(it->second.access & 0x80))
                    return reply_status(conn, st::ACCESS_DENIED);
                NTSTATUS status;
                auto obj = lookup_held(conn, id, ObjType::Token, status);
                if (!obj) return reply_status(conn, status);
                std::span<const u8> acl(in.p + in.at, in.n - in.at);
                if (acl.size() > proto::kMaxMessage - sizeof(LogonToken) - 64 || !cm::valid_dacl(acl))
                    return reply_status(conn, cm::invalid_acl);
                static_cast<IssuedToken&>(*obj).default_dacl =
                    std::make_shared<const std::vector<u8>>(acl.begin(), acl.end());
                return reply_status(conn, st::SUCCESS);
            }
            if (!in.ok || in.at != in.n || in_fd >= 0) return reply_status(conn, st::INVALID_PARAMETER);
            NTSTATUS status;
            auto obj = lookup_held(conn, id, ObjType::Token, status);
            if (!obj) return reply_status(conn, status);
            auto& data = static_cast<IssuedToken&>(*obj).data;
            if (!is_authority(conn.pid)) {
                // DcomLaunch reasserts the session of its WTS primary. Do
                // not permit a privileged service to retarget the login.
                auto owner = static_cast<IssuedToken&>(*obj).session_owner;
                if (cls != 12 || !owner || value != data.session || value != ss.sessions.active_console_id ||
                    !hosts_service(owner, u"LSM", 18) || !activation_client(conn.pid, conn.mapper_request))
                    return reply_status(conn, st::ACCESS_DENIED);
            }
            if (cls == 27 && value <= 3) data.mandatory_policy = value;
            else if (cls == 17 && !data.origin) data.origin = value;
            else if (cls == 12 && (value == 0 || value == ss.sessions.active_console_id)) data.session = value;
            else return reply_status(conn, st::INVALID_PARAMETER);
            return reply_status(conn, st::SUCCESS);
        }
        case Op::ReadLogon: {
            if (in_fd >= 0) ::close(in_fd);
            auto id = in.r64();
            if (!in.ok || in.at != in.n || in_fd >= 0) return reply_status(conn, st::INVALID_PARAMETER);
            NTSTATUS status;
            auto obj = lookup_held(conn, id, ObjType::Token, status);
            if (!obj) return reply_status(conn, status);
            BufOut out;
            out.w32(st::SUCCESS);
            const auto& token = static_cast<const IssuedToken&>(*obj);
            out.raw(&token.data, sizeof(LogonToken));
            if (token.default_dacl) out.raw(token.default_dacl->data(), token.default_dacl->size());
            return reply(conn, out);
        }
        case Op::NewProcess:
            if (!desktop_logon) {
                if (in_fd >= 0) ::close(in_fd);
                return reply_status(conn, st::ACCESS_DENIED);
            }
            [[fallthrough]];
        case Op::SetProcessImage:
        case Op::OpenProcess:
        case Op::QueryServiceToken:
        case Op::OpenThread:
        case Op::TerminateThread:
        case Op::TerminateProcess:
        case Op::ListProcesses:
        case Op::ProcessStatus:
        case Op::CreateProcess:
        case Op::Bootstrap:
        case Op::PublishHost:
        case Op::AttachProcess:
        case Op::SetProcessReady:
        case Op::ProcessState:
            return handle_process(conn, op, in, in_fd);
        case Op::AttachFactory:
        case Op::CreateThread:
        case Op::AttachThread:
        case Op::QueryThread:
        case Op::SetThreadSuspended:
        case Op::SetThreadInfo:
            return handle_thread(conn, op, in, in_fd);
        case Op::OpenFile:
        case Op::FileRange:
        case Op::SetFileDelete:
        case Op::QueryFile:
        case Op::RenameFile:
        case Op::SetPipeMode:
        case Op::ListenPipe:
        case Op::CreatePipe:
        case Op::WaitPipe:
        case Op::OpenPipe:
        case Op::OpenPipeDirectory:
            return handle_file(conn, op, in, in_fd);
        case Op::RemoteAlloc:
        case Op::RemoteFree:
        case Op::RemoteProtect:
        case Op::RemoteQuery:
        case Op::CreateSection:
        case Op::OpenSection:
        case Op::PublishSessionBitmap:
        case Op::FetchSessionBitmap:
        case Op::ClearSessionBitmap:
        case Op::RegisterThemeHook:
        case Op::PublishCaptionGlyphs:
        case Op::ExtendSection:
            return handle_memory(conn, op, in, in_fd);
        case Op::JobMemory:
            return handle_job_memory(conn, in);
        case Op::DescribeObject:
        case Op::GetNtsyncDevice:
        case Op::GetSyncFd:
        case Op::LookupName:
        case Op::ReleaseObject:
        case Op::PublishHandle:
        case Op::DuplicateHandle:
        case Op::LookupHandle:
        case Op::HandleEpoch:
        case Op::ObjectCounts:
        case Op::ListTransfers:
        case Op::FileCompletion:
        case Op::JobControl:
        case Op::AcquireObject:
        case Op::CreateDirectory:
        case Op::CreateLink:
        case Op::ListDirectory:
            return handle_object(conn, op, in, in_fd);
        case Op::CreateEvent:
        case Op::ObjectSecurity:
        case Op::CreateMutant:
        case Op::CreateSemaphore:
        case Op::TakeTimerApc:
        case Op::QueryTimer:
        case Op::UpdateTimer:
        case Op::CreateWaitPacket:
        case Op::CancelWaitPacket:
        case Op::AssociateWaitPacket:
        case Op::CreateTimer:
        case Op::CreateCompletion:
        case Op::PostCompletion:
        case Op::QueryCompletion:
        case Op::ObserveCompletion:
        case Op::SetCompletionConcurrency:
        case Op::CompletionActivity:
        case Op::FactoryPacket:
        case Op::RemoveCompletion:
            return handle_sync(conn, op, in, in_fd);
        case Op::AllocateLuids: {
            if (in_fd >= 0) ::close(in_fd);
            if (in_fd >= 0 || in.n) return reply_status(conn, st::INVALID_PARAMETER);
            if (next_luid > UINT64_MAX - proto::kLuidBatch) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
            BufOut out;
            out.w32(st::SUCCESS);
            out.w64(next_luid);
            next_luid += proto::kLuidBatch;
            return reply(conn, out);
        }
        case Op::SessionChange: {
            if (in_fd >= 0) ::close(in_fd);
            auto id = in.r32(), sequence = in.r32(), event = in.r32(), state = in.r32(), previous = in.r32();
            if (in_fd >= 0 || !in.ok || in.at != in.n) return reply_status(conn, st::INVALID_PARAMETER);
            if (!hosts_service(conn.pid, u"LSM", 18)) return reply_status(conn, st::ACCESS_DENIED);
            auto it = ss.sessions.entries.find(id);
            if (it == ss.sessions.entries.end()) return reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
            auto& session = it->second;
            if (sequence) {
                LOG_TRACE("[session] id=%u sequence=%u event=%u state=%u previous=%u", id, sequence, event, state, previous);
                session.notifier = conn.pid;
                session.sequence = sequence;
                session.state = state;
            }
            return reply_status(conn, st::SUCCESS);
        }
        case Op::ConnectKsec:
        case Op::RegisterSecurityProvider:
            if (in_fd >= 0) ::close(in_fd);
            if (in_fd >= 0 || in.at != in.n) return reply_status(conn, st::INVALID_PARAMETER);
            return reply_status(conn, register_security_provider(conn.pid, op == Op::ConnectKsec));
        case Op::KsecMemory: {
            if (in_fd >= 0) ::close(in_fd);
            auto it = ss.procs.find(conn.pid);
            if (it == ss.procs.end() || it->second->exited) return reply_status(conn, st::INVALID_CID);
            const auto& identity = it->second->identity;
            u32 flags = in.r32();
            if (!in.ok || flags > 3 || identity.empty() || in.at == in.n ||
                (in.n - in.at) % 8 || in.n - in.at > proto::kMaxMessage - 16)
                return reply_status(conn, st::INVALID_PARAMETER);
            // One console logon per server. Only SYSTEM may also act for
            // the desktop user when impersonating an ALPC client.
            bool desktop = std::ranges::equal(identity, cm::profile_sid());
            if ((flags & 2) && !desktop && !std::ranges::equal(identity, kLocalSystemSid))
                return reply_status(conn, st::ACCESS_DENIED);
            static std::map<std::vector<u8>, MemoryProtector> keys;
            static const std::vector<u8> console(cm::profile_sid().begin(), cm::profile_sid().end());
            const auto& scope = keys[flags & 2 ? console : identity];
            BufOut out;
            out.w32(st::SUCCESS);
            const int length = in.n - in.at;
            out.b.resize(sizeof(u32) + length);
            auto* data = out.b.data() + sizeof(u32);
            if (!scope.transform(flags & 1, in.p + in.at, data, length))
                return reply_status(conn, st::UNSUCCESSFUL);
            reply(conn, out);
            if (!out.b.empty()) OPENSSL_cleanse(data, length); // delayed replies own the moved buffer
            return;
        }
        default:
            if (in_fd >= 0) ::close(in_fd);
            reply_status(conn, st::NOT_IMPLEMENTED);
    }
}

}  // namespace nt::server

namespace nt {

namespace {
volatile sig_atomic_t stop_event = -1;
void request_stop(int) {
    int saved = errno;
    if (stop_event >= 0) ::eventfd_write(stop_event, 1);
    errno = saved;
}
}  // namespace

int run_server(const InstancePaths& paths, const std::string& profile, bool account_only, int listener, int private_fd) {
    const auto& [root, registry, directory, provisioning] = paths;
    using namespace server;
    signal(SIGPIPE, SIG_IGN);

    // Own the entire instance from stale socket cleanup through the last
    // registry flush. A missing socket alone never authorizes a second boot.
    struct Publication {
        int dir, lock = -1, listener = -1;
        bool bound = false;
        int control_fd = -1;
        ~Publication() { release(); }
        void release() {
            if (dir < 0) return;
            if (control_fd >= 0) {
                ::close(control_fd);
                ::unlinkat(dir, control::socket_name, 0);
            }
            if (listener >= 0) ::close(listener);
            if (bound) ::unlinkat(dir, server_socket, 0);
            if (lock >= 0) ::close(lock);
            ::close(dir);
            dir = -1;
        }
    } publication{::open(directory.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC)};
    if (publication.dir < 0) return 1;
    publication.lock = ::openat(publication.dir, "registry/owner.lock", O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (publication.lock < 0) return 1;
    if (::flock(publication.lock, LOCK_EX | LOCK_NB)) {
        std::fprintf(stderr, "cannot acquire instance %s: %s\n", directory.c_str(), strerror(errno));
        return 1;
    }

    struct stat st{};
    for (const char* name : {server_socket, control::socket_name}) {
        if (!::fstatat(publication.dir, name, &st, AT_SYMLINK_NOFOLLOW)) {
            if (!S_ISSOCK(st.st_mode) || ::unlinkat(publication.dir, name, 0)) return 1;
        } else if (errno != ENOENT) return 1;
    }
    int lfd = publication.listener = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    auto addr = instance_address(publication.dir);
    if (lfd < 0 || ::bind(lfd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr))) return 1;
    publication.bound = true;
    if (::fchmodat(publication.dir, server_socket, 0600, 0) || ::listen(lfd, 64)) return 1;

    // The broker holds wait objects and sockets for every Session 0 service
    // before the first desktop process starts. A shell's 1024-fd soft limit
    // can be exhausted by autostart alone. Leave the hard limit unchanged.
    rlimit files{};
    if (::getrlimit(RLIMIT_NOFILE, &files) == 0 && files.rlim_cur < files.rlim_max) {
        files.rlim_cur = files.rlim_max;
        if (::setrlimit(RLIMIT_NOFILE, &files) < 0)
            LOG_INFO("[server] cannot raise RLIMIT_NOFILE: %s", std::strerror(errno));
    }
    auto* srv = new Server();
    srv->system_root = root;
    srv->profile_name = profile;
    srv->provisioning = provisioning;
    if (::getrandom(&srv->instance_id, sizeof(u64), 0) != sizeof(u64) || !srv->instance_id) {
        delete srv;
        return 1;
    }
    srv->epoll_fd = ::epoll_create1(EPOLL_CLOEXEC);
    srv->timer_fd = ::timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
    if (srv->epoll_fd < 0 || srv->timer_fd < 0) {
        delete srv;
        return 1;
    }
    srv->init_namespace();
    // Publish before login: even a shutdown racing the guest's first wait
    // remains visible. Only SYSTEM needs access to this manual-reset event.
    std::shared_ptr<Event> logoff;
    if (!account_only) {
        logoff = std::make_shared<Event>();
        logoff->permanent = true;
        logoff->sync_fd = srv->make_wait_fd();
        srv->ss.add_object(logoff);
        std::shared_ptr<Object> existing;
        if (logoff->sync_fd < 0 ||
            !ok(cm::create_object_security(kLocalSystemSid, logoff->security, cm::event_mapping)) ||
            !srv->k.ns().insert(u"\\BaseNamedObjects\\NtemuLogoff", logoff, existing)) {
            delete srv;
            return 1;
        }
    }
    // UXInit can connect to the display while logging in. Set policy before
    // its first capability report, rather than overwriting it at readiness.
    if (!account_only) srv->configure_frame();
    if (!srv->registry.start(root, registry, srv->trace) || !srv->ss.files.start()) {
        delete srv;
        return 1;
    }
    if (!srv->watch_fd(srv->ss.files.ready) || !srv->watch_fd(srv->registry.ready) ||
        !srv->watch_fd(lfd) || !srv->watch_fd(srv->timer_fd)) {
        delete srv;
        return 1;
    }
    int stop = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (stop < 0 || !srv->watch_fd(stop)) {
        if (stop >= 0) ::close(stop);
        delete srv;
        return 1;
    }
    stop_event = stop;
    signal(SIGINT, request_stop);
    signal(SIGTERM, request_stop);

    auto armed = Clock::time_point::max();
    auto arm_timer = [&](Clock::time_point wake) {
        // An earlier deadline still services this wake. In particular, don't push
        // the periodic host check forward with every RPC in a busy instance.
        if (armed <= wake) return;
        itimerspec its{};
        auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(wake - Clock::now()).count();
        if (ns < 1) ns = 1;
        its.it_value.tv_sec = static_cast<time_t>(ns / 1000000000LL);
        its.it_value.tv_nsec = static_cast<long>(ns % 1000000000LL);
        if (::timerfd_settime(srv->timer_fd, 0, &its, nullptr) == 0) armed = wake;
    };

    Conn boot{};
    bool ready = false, stopping = false;
    Clock::time_point logoff_deadline{};
    std::shared_ptr<Process> login;
    int result = 0;
    auto shutdown = [&] {
        if (!stopping && !account_only && private_fd < 0) activation::stopping();
        if (stopping) return;
        stopping = true;
        srv->logging_off = true;
        // The shared font worker uses the desktop token but isn't a guest
        // child. EOF ends its request loop; let the normal process drain
        // release its profile handles before signaling the login client.
        srv->close_fd(srv->font_control);
        // Account verification never starts SCM or loads a profile.
        // Once admitted, a lost login client is a failed logoff, not a
        // successful account-only shutdown. Before SCM there is no profile.
        if (ready || (!account_only && srv->desktop_logon && srv->hosts.contains(Identity::System)))
            logoff_deadline = Clock::now() + std::chrono::seconds(2);
        else srv->begin_service_shutdown(Clock::now());
    };
    auto finish_logoff = [&](Clock::time_point now, u32 status) {
        if (status) {
            std::fprintf(stderr, "Runtime logoff failed: %08x\n", status);
            if (!result) result = 1;
        } else LOG_TRACE("[logon] profile unloaded");
        logoff_deadline = {};
        login.reset();
        srv->begin_service_shutdown(now);
    };
    auto advance_boot = [&]() -> NTSTATUS {
        if (!account_only) {
            auto status = srv->boot_drivers();
            if (status != st::SUCCESS) return status;
        }
        auto start = [&](Identity role, u64& generation) {
            auto status = srv->bootstrap(boot, role, generation);
            if (status == st::PENDING) generation = srv->hosts.at(role).generation;
            return status;
        };
        auto status = start(Identity::Authority, boot.authority_generation);
        if (status != st::SUCCESS) return status;
        if (srv->account_status == st::PENDING) {
            auto login = srv->bootstrap(boot, Identity::Logon, 0);
            if (!ok(login)) return login;
        }
        if (srv->account_status != st::SUCCESS || account_only) return srv->account_status;
        return start(Identity::System, boot.scm_generation);
    };
    for (;;) {
        auto now = Clock::now();
        if (!ready && !stopping) {
            auto status = advance_boot();
            if (status == st::SUCCESS && account_only) shutdown();
            else if (status == st::SUCCESS && private_fd >= 0) {
                ready = true;
                srv->controls.insert(private_fd);
                srv->watch_fd(private_fd);
                if (!control::send(private_fd, control::Op::Ready, 0, srv->instance_id)) shutdown();
            }
            else if (status == st::SUCCESS) {
                publication.control_fd = control::listen_instance(publication.dir);
                if (publication.control_fd >= 0) srv->watch_fd(publication.control_fd);
                if (publication.control_fd < 0) { result = 1; shutdown(); }
                else {
                    ready = true;
                    if (listener >= 0) srv->watch_fd(listener);
                    activation::ready();
                    std::fprintf(stderr, "Runtime ready: %s boot=%llu\n", directory.c_str(),
                                 static_cast<unsigned long long>(srv->instance_id));
                }
            } else if (status != st::PENDING) {
                std::fprintf(stderr, "Runtime boot failed: %08x\n", status);
                result = 70;
                shutdown();
            }
        }
        Clock::time_point next_wake = srv->ss.expire_timers(now);
        std::erase_if(srv->unwatched_helpers, [](auto& helper) { return helper->reap(); });
        if (!srv->unwatched_helpers.empty())
            next_wake = std::min(next_wake, now + std::chrono::milliseconds(50));
        for (auto& [fd, helper] : srv->consoles) {
            if (now >= helper->deadline) {
                helper->terminate();
                helper->deadline = Clock::time_point::max();
            }
            next_wake = std::min(next_wake, helper->deadline);
        }
        bool running = false;
        for (auto& [id, host] : srv->hosts) {
            next_wake = std::min(next_wake, srv->monitor_host(host, now));
            running |= host.child != 0;
        }
        for (auto& [session, host] : srv->csr_hosts) {
            next_wake = std::min(next_wake, srv->monitor_host(host, now));
            running |= host.child != 0;
        }
        srv->monitor_services(now);
        srv->monitor_drivers(now, next_wake);
        bool draining = logoff_deadline != Clock::time_point{} && !login;
        bool desktop_busy = false;
        for (auto it = srv->guests.begin(); it != srv->guests.end();) {
            auto& host = it->second;
            // This includes detached and service-activated desktop processes,
            // but not Session 0 helpers, CSR or the supervised login client.
            bool desktop = false;
            if (draining) {
                auto p = srv->ss.procs.find(it->first);
                desktop = p == srv->ss.procs.end() ||
                          p->second->proc->session_id == srv->ss.sessions.active_console_id;
            }
            if (desktop || now >= host.deadline || (stopping && srv->services.empty())) host.terminate();
            if (host.reap()) {
                auto p = srv->ss.procs.find(it->first);
                if (p != srv->ss.procs.end() && !p->second->host_pid && !p->second->exited)
                    srv->cleanup_process(*p->second);
                it = srv->guests.erase(it);
            } else {
                desktop_busy |= desktop;
                running = true;
                next_wake = std::min(next_wake, now + std::chrono::milliseconds(50));
                ++it;
            }
        }
        // A private run can reap the last child before entering shutdown.
        // Let EPOLLHUP finish releasing its registry handles as well.
        if (draining && !desktop_busy) {
            for (const auto& [pid, ps] : srv->ss.procs) {
                if (!ps->finalized && ps->proc->session_id == srv->ss.sessions.active_console_id &&
                    !srv->reservation(pid) && !srv->csr_reservation(pid)) {
                    desktop_busy = true;
                    break;
                }
            }
        }
        if (logoff_deadline != Clock::time_point{}) {
            auto& host = srv->hosts.at(Identity::Logon);
            if (login && !host.child) {
                finish_logoff(now, login->exit_status.load());
            } else if (now >= logoff_deadline) {
                host.terminate();
                finish_logoff(now, st::TIMEOUT);
            } else if (draining && !desktop_busy) {
                auto p = srv->ss.procs.find(host.pid);
                if (p == srv->ss.procs.end() || p->second->exited || ntsync::event_set(logoff->sync_fd)) {
                    finish_logoff(now, st::UNSUCCESSFUL);
                } else {
                    // Keep the NT exit status independent of ProcState cleanup.
                    login = p->second->proc;
                    logoff_deadline = now + std::chrono::seconds(5);
                    LOG_TRACE("[logon] requested profile unload");
                }
            }
        }
        // A private Runtime accepts one launch. Its lifetime includes detached
        // ordinary descendants, but never SCM workers or their helpers.
        if (private_fd >= 0 && ready && !stopping && !srv->controls.contains(private_fd) &&
            srv->launches.empty() && std::none_of(srv->guests.begin(), srv->guests.end(), [&](const auto& guest) {
                auto proc = srv->ss.procs.find(guest.first);
                return proc != srv->ss.procs.end() && proc->second->workload;
            })) shutdown();
        if (!srv->services.empty()) {
            running = true;
            next_wake = std::min(next_wake, now + std::chrono::milliseconds(50));
        }
        if (stopping && !running && srv->ss.files.idle()) break;
        if (stopping || !ready) next_wake = std::min(next_wake, now + std::chrono::milliseconds(50));
        for (auto& [id, display] : srv->displays)
            display.collect(*srv, srv->ss.sessions.entries.at(id), next_wake);
        for (auto& [id, session] : srv->ss.sessions.entries)
            collect_user_timers(session, Clock::now(), next_wake);
        arm_timer(next_wake);

        epoll_event events[64];
        int n = ::epoll_wait(srv->epoll_fd, events, 64, -1);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < n; ++i) {
            int fd = events[i].data.fd;
            bool requested = stopping;
            if (srv->dispatch_control(fd, fd == listener ? listener : publication.control_fd, requested)) {
                if (requested) shutdown();
                continue;
            }
            if (fd == stop) {
                eventfd_t value;
                ::eventfd_read(stop, &value);
                shutdown();
                continue;
            }
            if (srv->nsi_changes.dispatch(*srv, fd)) continue;
            if (auto it = srv->driver_channels.find(fd); it != srv->driver_channels.end()) {
                it->second->dispatch(fd, events[i].events);
                continue;
            }
            if (srv->reap_console(fd)) continue;
            if (fd == srv->font.exit_watch) {
                srv->stop_font();
                continue;
            }
            bool display_event = false;
            for (auto& [id, display] : srv->displays) {
                if (fd != display.socket) continue;
                display.dispatch(*srv, srv->ss.sessions.entries.at(id), events[i].events);
                display_event = true;
                break;
            }
            if (display_event) continue;
            if (fd == srv->ss.files.ready) {
                srv->ss.files.complete(*srv);
                continue;
            }
            if (fd == srv->registry.ready) {
                srv->registry.complete(*srv);
                continue;
            }
            if (fd == lfd) {
                int cfd = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
                if (cfd >= 0) {
                    auto c = std::make_unique<Conn>();
                    c->fd = cfd;
                    // A host worker can open a separate connection without
                    // attaching an NT thread. Classify by kernel credentials
                    // while the actual child is still reserved, not by NT pid.
                    ucred peer{};
                    socklen_t len = sizeof(peer);
                    if (!::getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &peer, &len)) {
                        if (peer.pid == srv->font.child) c->host_socket = true;
                        for (const auto& [session, host] : srv->csr_hosts)
                            if (host.child > 0 && host.child == peer.pid) c->host_socket = true;
                        for (const auto& [identity, host] : srv->hosts)
                            if (host.child > 0 && host.child == peer.pid) c->host_socket = true;
                        for (const auto& [pid, service] : srv->services)
                            if (service.child == peer.pid) c->host_socket = true;
                    }
                    c->serial = srv->next_connection++;
                    if (!srv->watch_fd(cfd)) {
                        ::close(cfd);
                        continue;
                    }
                    srv->ss.conns[cfd] = std::move(c);
                }
                continue;
            }
            if (fd == srv->timer_fd) {
                u64 expirations = 0;
                ssize_t r = ::read(fd, &expirations, sizeof(expirations));
                if (r == sizeof(expirations)) armed = Clock::time_point::max();
                continue;
            }
            auto it = srv->ss.conns.find(fd);
            if (it == srv->ss.conns.end()) {
                srv->handle_pidfd(fd);
                continue;
            }
            Conn& conn = *it->second;
            if (events[i].events & (EPOLLHUP | EPOLLERR)) {
                srv->close_conn(fd);
                continue;
            }
            if (conn.delayed) {
                if (events[i].events & EPOLLOUT) srv->flush_reply(conn);
                continue;
            }
            if (events[i].events & EPOLLIN) {
                Op op{};
                std::span<const u8> body;
                int in_fd = -1;
                if (!proto::recv_message(fd, op, body, in_fd, srv->recv_buffer)) {
                    if (errno == EAGAIN) continue;
                    srv->close_conn(fd);
                    continue;
                }
                BufIn in(body);
                srv->handle(conn, op, in, in_fd);
                if (conn.dead) {
                    srv->close_conn(fd);
                    continue;
                }
            }
        }
        srv->reap_dead();
        // Releasing inherited handles can terminate another job. Drain outside
        // the member iteration and allow cleanup to enqueue further children.
        auto& aborted = srv->ss.aborted_starts;
        while (!aborted.empty()) {
            auto it = srv->ss.procs.find(aborted.back());
            aborted.pop_back();
            if (it != srv->ss.procs.end()) {
                srv->cleanup_process(*it->second);
            }
        }
    }

    stop_event = -1;
    ::close(stop);
    srv->console_devices.clear();
    srv->drivers.reset();
    // Guests have closed their pipes. Allow bridges to drain and restore
    // termios before HostSupervisor's unconditional kill on teardown.
    auto drain_helpers = [&] {
        auto deadline = Clock::now() + std::chrono::milliseconds(250);
        for (auto& [fd, helper] : srv->consoles) {
            while (!helper->reap()) {
                auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now()).count();
                if (left <= 0) return;
                pollfd watch{fd, POLLIN, 0};
                if (::poll(&watch, 1, left) < 0 && errno != EINTR) break;
            }
        }
    };
    drain_helpers();
    // A blocked display may never drain. SIGTERM wakes the bridge's signalfd
    // even then, allowing the same termios restoration as a normal EOF.
    for (auto& [fd, helper] : srv->consoles) helper->terminate(SIGTERM);
    drain_helpers();
    srv->consoles.clear();
    srv->stop_font();
    int reply = srv->shutdown_reply;
    delete srv;
    publication.release();
    if (reply >= 0) {
        if (result) control::send(reply, control::Op::Error, result, 0, 0, "runtime logoff failed");
        else control::send(reply, control::Op::Ready);
        ::close(reply);
    }
    return result;
}

}  // namespace nt
