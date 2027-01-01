#include "server.hpp"
#include <sys/file.h>
#include "memory_protector.hpp"
#include "key_security.hpp"
#include "process_start.hpp"
#include "registry_roots.hpp"
#include "server_internal.hpp"
#include "window_wire.hpp"

namespace nt::server {

void Server::handle(Conn& conn, Op op, BufIn& in, int in_fd) {
    // Registry peers have their own root-scoped election and never attach NT processes.
    if (!conn.registry_peer && !conn.negotiated && op != Op::Hello) {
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
            if (conn.negotiated || in_fd >= 0 || !in.ok || in.at != in.n ||
                version != proto::kProtocolVersion || profile != proto::kAbiProfile)
                return reply_status(conn, st::NOT_SUPPORTED);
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
            return handle_wnf(conn, in, in_fd);
        case Op::Trace:
            return handle_trace(conn, in, in_fd);
        case Op::PublishServiceState:
        case Op::QueryServiceState:
        case Op::UnwatchServiceState:
            return handle_service_state(conn, op, in, in_fd);
        case Op::ServiceDemand: {
            if (in_fd >= 0) ::close(in_fd);
            auto slot = in.r32();
            if (!in.ok || in.n != in.at || slot > std::size(service_interfaces) || in_fd >= 0)
                return reply_status(conn, st::INVALID_PARAMETER);
            if (!conn.pid || stopping_services()) return reply_status(conn, st::ACCESS_DENIED);
            const auto& scm = hosts[Identity::System];
            // Dynamic demands originate on an authenticated EPM connection.
            if (!slot) {
                if (!conn.host_socket || !is_scm(conn) || scm.ready) return reply_status(conn, st::ACCESS_DENIED);
            } else if (!scm.ready || scm.draining || !service_interfaces[slot - 1].port) {
                return reply_status(conn, st::ACCESS_DENIED);
            }
            int pair[2];
            if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair))
                return reply_status(conn, st::INSUFFICIENT_RESOURCES);
            if (!slot) {
                close_fd(service_control);
                service_control = pair[1];
            } else if (native_scm) {
                // Native SCM owns demand start. Only report an already published
                // endpoint belonging to a live worker of this SCM generation.
                auto& service = service_interfaces[slot - 1];
                std::shared_ptr<Object> obj;
                std::u16string path = service.port;
                if (ok(k.ns().resolve(path, true, true, obj)) && obj) {
                    for (auto& [pid, worker] : services) {
                        if (worker.owner != scm.pid || !worker.ready || worker.name != service.name ||
                            !owns_listener(obj->server_obj, pid)) continue;
                        u32 owner = pid;
                        ::send(pair[1], &owner, sizeof(owner), MSG_NOSIGNAL);
                        break;
                    }
                }
                ::close(pair[1]);
            } else {
                BufOut request;
                request.raw(in.p, in.n);
                bool queued = proto::send_message(service_control, op, request.b, pair[1]);
                ::close(pair[1]);
                if (!queued) {
                    ::close(pair[0]);
                    return reply_status(conn, st::UNSUCCESSFUL);
                }
            }
            BufOut out;
            out.w32(st::SUCCESS);
            reply(conn, out, pair[0]);
            ::close(pair[0]);
            return;
        }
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
            int fd = -1;
            NTSTATUS status = ipc(conn, io, fd);
            BufOut out;
            out.w32(status);
            if (status == st::SUCCESS || status == st::PENDING || status == st::BUFFER_TOO_SMALL) {
                io.name.clear();
                io.encode(out);
            }
            if (io.action == IpcAction::MapDemand && status == st::PENDING) {
                reply(conn, out, fd);
                ::close(fd);
                return;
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
            request.window = proto::read_window(in, request.op == WindowOp::Create);
            request.value = in.r64();
            request.index = in.ri32();
            request.flags = in.r32();
            request.name = in.rstr();
            if (request.op == WindowOp::SetPlacement) request.placement = proto::read_placement(in);
            if (!in.ok || in.at != in.n) return reply_status(conn, 87);
            auto& display = displays[session.id];
            auto result = SessionUser{*this, session, display}.request(conn, request);
            if (result.error) return reply_status(conn, result.error);
            BufOut out;
            out.w32(0);
            // Activation handles are addresses in the creating process.
            if (result.window.pid != conn.pid) result.window.activation_context = 0;
            proto::write_window(out, result.window);
            out.w32(result.window.dark_caption);
            out.w64(result.value);
            out.w32(result.handles.size());
            for (auto handle : result.handles) out.w64(handle);
            if (request.op == WindowOp::GetPlacement) proto::write_placement(out, result.placement);
            if (out.b.size() > proto::kMaxMessage) return reply_status(conn, 122);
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
                // The publisher and its dependencies need USER during startup too.
                if (theme_ready >= 0 && !conn.host_socket && session.id == ss.sessions.active_console_id) {
                    theme_waiters[conn.fd] = conn.serial;
                    return;
                }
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
        case Op::SetConsole:
        case Op::GetConsole: {
            if (in_fd >= 0) ::close(in_fd);
            auto caller = ss.procs.find(conn.pid);
            if (caller == ss.procs.end() || caller->second->exited)
                return reply_status(conn, st::INVALID_CID);
            if (conn.host_socket || !caller->second->system_kind.empty())
                return reply_status(conn, st::ACCESS_DENIED);
            if (op == Op::SetConsole) {
                auto sock = in.rbytes();
                if (!in.ok || in.at != in.n || sock.size() > proto::kMaxMessage - 16)
                    return reply_status(conn, st::INVALID_PARAMETER);
                caller->second->live_console = std::move(sock);
                return reply_status(conn, st::SUCCESS);
            }
            u64 pid = in.r64();
            if (!in.ok || in.at != in.n) return reply_status(conn, st::INVALID_PARAMETER);
            auto target = ss.procs.find(pid);
            if (target == ss.procs.end() || target->second->exited)
                return reply_status(conn, st::INVALID_CID);
            const auto& ps = *target->second;
            if (!ps.system_kind.empty() || services.contains(pid)) return reply_status(conn, st::ACCESS_DENIED);
            if (ps.proc->session_id != caller->second->proc->session_id) return reply_status(conn, st::ACCESS_DENIED);
            if (ps.live_console.empty()) return reply_status(conn, st::INVALID_HANDLE);
            BufOut out;
            out.w32(st::SUCCESS);
            out.wbytes(ps.live_console);
            return reply(conn, out);
        }
        case Op::Registry:
            return registry.dispatch(*this, conn, in, in_fd);
        case Op::EnsureDesktop:
            if (in_fd >= 0) ::close(in_fd);
            if (in_fd >= 0 || in.n || conn.pid) return reply_status(conn, st::INVALID_PARAMETER);
            return ensure_desktop(conn);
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
            if (!is_authority(conn.pid)) return reply_status(conn, st::ACCESS_DENIED);
            NTSTATUS status;
            auto obj = lookup_held(conn, id, ObjType::Token, status);
            if (!obj) return reply_status(conn, status);
            auto& data = static_cast<IssuedToken&>(*obj).data;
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
        case Op::LaunchService:
        case Op::TerminateService:
        case Op::Bootstrap:
        case Op::LiveEndpoints:
        case Op::WatchEndpoints:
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

int run_server(const InstancePaths& paths) {
    const auto& [root, registry, socket_path, provisioning] = paths;
    using namespace server;
    signal(SIGPIPE, SIG_IGN);

    if (socket_path.size() + 1 > sizeof(sockaddr_un::sun_path)) return 2;
    int lfd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (lfd < 0) return 1;

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, socket_path.c_str(), socket_path.size() + 1);
    socklen_t addrlen = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + socket_path.size() + 1);

    // A racing launcher can see a bound but not yet listening socket and
    // mistake ECONNREFUSED for a stale path. Serialize probe through listen.
    auto slash = socket_path.rfind('/');
    auto dir = slash == std::string::npos ? "." : socket_path.substr(0, slash + 1);
    struct Publication {
        int fd;
        ~Publication() { if (fd >= 0) ::close(fd); }
    } publication{::open(dir.c_str(), O_DIRECTORY | O_RDONLY | O_CLOEXEC)};
    if (publication.fd < 0 || ::flock(publication.fd, LOCK_EX)) {
        ::close(lfd);
        return 1;
    }
    // If another server already owns the socket, stay out of the way.
    struct stat st{};
    if (::stat(socket_path.c_str(), &st) == 0 && S_ISSOCK(st.st_mode)) {
        int probe = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (probe >= 0) {
            if (::connect(probe, reinterpret_cast<sockaddr*>(&addr), addrlen) == 0) {
                ::close(probe);
                ::close(lfd);
                return 0;
            }
            ::close(probe);
        }
        ::unlink(socket_path.c_str());
    }
    if (::bind(lfd, reinterpret_cast<sockaddr*>(&addr), addrlen) != 0) {
        ::close(lfd);
        return 1;
    }
    ::chmod(socket_path.c_str(), 0600);
    if (::listen(lfd, 64) != 0) {
        ::close(lfd);
        ::unlink(socket_path.c_str());
        return 1;
    }

    ::close(publication.fd);
    publication.fd = -1;
    g_verbose = std::getenv("NTEMU_LOG") ? std::atoi(std::getenv("NTEMU_LOG")) : 0;
    ::setenv("NTEMU_SERVER", socket_path.c_str(), 1);
    auto* srv = new Server();
    srv->system_root = root;
    srv->provisioning = provisioning;
    if (const char* mode = std::getenv("NTEMU_NATIVE_SCM")) srv->native_scm = std::strcmp(mode, "0") != 0;
    if (::getrandom(&srv->instance_id, sizeof(u64), 0) != sizeof(u64) || !srv->instance_id) {
        ::close(lfd);
        ::unlink(socket_path.c_str());
        delete srv;
        return 1;
    }
    srv->epoll_fd = ::epoll_create1(EPOLL_CLOEXEC);
    srv->timer_fd = ::timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
    if (srv->epoll_fd < 0 || srv->timer_fd < 0) {
        delete srv;
        ::close(lfd);
        ::unlink(socket_path.c_str());
        return 1;
    }
    srv->init_namespace();
    if (!srv->registry.start(root, registry) || !srv->ss.files.start()) {
        delete srv;
        ::close(lfd);
        ::unlink(socket_path.c_str());
        return 1;
    }
    srv->watch_fd(srv->ss.files.ready);
    srv->watch_fd(srv->registry.ready);
    if (srv->registry.listener >= 0) srv->watch_fd(srv->registry.listener);
    srv->watch_fd(lfd);
    srv->watch_fd(srv->timer_fd);
    srv->start_theme();

    auto arm_timer = [&](Clock::time_point wake) {
        itimerspec its{};
        if (wake != Clock::time_point::max()) {
            auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(wake - Clock::now()).count();
            if (ns < 1) ns = 1;
            its.it_value.tv_sec = static_cast<time_t>(ns / 1000000000LL);
            its.it_value.tv_nsec = static_cast<long>(ns % 1000000000LL);
        }
        ::timerfd_settime(srv->timer_fd, 0, &its, nullptr);
    };

    auto started = Clock::now();
    // Registry clients retain the root owner, not its local service hosts.
    auto has_clients = [&](bool registry) {
        for (auto& [fd, c] : srv->ss.conns) {
            if (c->host_socket || c->registry_peer != registry) continue;
            // A service can keep a worker alive until SCM sends STOP. Do
            // not count its authenticated children as interactive clients.
            auto it = srv->ss.procs.find(c->pid);
            if (it == srv->ss.procs.end() || !it->second->service_owner) return true;
        }
        return false;
    };
    constexpr auto grace = std::chrono::milliseconds(300);
    auto had_client = false;
    Clock::time_point idle_since;
    for (;;) {
        auto now = Clock::now();
        Clock::time_point next_wake = srv->ss.expire_timers(now);
        if (srv->theme_ready >= 0) {
            if (now >= srv->theme.deadline) srv->finish_theme_start(false);
            else next_wake = std::min(next_wake, srv->theme.deadline);
        }
        bool running = false, draining = false;
        for (auto& [id, host] : srv->hosts) {
            next_wake = std::min(next_wake, srv->monitor_host(host, now));
            running |= host.child != 0;
            draining |= host.draining;
        }
        for (auto& [session, host] : srv->csr_hosts) {
            next_wake = std::min(next_wake, srv->monitor_host(host, now));
            running |= host.child != 0;
            draining |= host.draining;
        }
        srv->monitor_services(now);
        if (!srv->services.empty()) {
            running = true;
            next_wake = std::min(next_wake, now + std::chrono::milliseconds(50));
        }
        if (has_clients(false)) idle_since = {};
        else if (!draining && !srv->stopping_services()) {
            if (had_client && idle_since == Clock::time_point{}) idle_since = now;
            if (running || !has_clients(true))
                next_wake = std::min(next_wake, had_client ? idle_since + grace : started + std::chrono::seconds(5));
        }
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
            if (srv->nsi_changes.dispatch(*srv, fd)) continue;
            if (fd == srv->theme_ready) {
                char byte;
                srv->finish_theme_start(::read(fd, &byte, 1) == 1 && byte == 'R');
                continue;
            }
            if (fd == srv->theme.exit_watch) {
                srv->finish_theme_start(false);
                srv->stop_theme();
                continue;
            }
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
            if (fd == srv->registry.listener) {
                srv->registry.accept_peer(*srv);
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
                        if (peer.pid == srv->theme.child || peer.pid == srv->font.child) c->host_socket = true;
                        for (const auto& [session, host] : srv->csr_hosts)
                            if (host.child > 0 && host.child == peer.pid) c->host_socket = true;
                        for (const auto& [identity, host] : srv->hosts)
                            if (host.child > 0 && host.child == peer.pid) c->host_socket = true;
                        for (const auto& [pid, service] : srv->services)
                            if (service.child == peer.pid) c->host_socket = true;
                    }
                    c->serial = srv->next_connection++;
                    srv->watch_fd(cfd);
                    srv->ss.conns[cfd] = std::move(c);
                }
                continue;
            }
            if (fd == srv->timer_fd) {
                u64 expirations = 0;
                ssize_t r = ::read(fd, &expirations, sizeof(expirations));
                (void)r;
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
                std::vector<u8> body;
                int in_fd = -1;
                if (!proto::recv_message(fd, op, body, in_fd)) {
                    if (in_fd >= 0) ::close(in_fd);
                    srv->close_conn(fd);
                    continue;
                }
                if (!conn.registry_peer && !conn.host_socket) had_client = true;
                BufIn in(body);
                if (conn.registry_peer && op != Op::Registry) {
                    if (in_fd >= 0) ::close(in_fd);
                    srv->close_conn(fd);
                    continue;
                }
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
        // The timer may be delivered before the registry listener in this
        // epoll batch. Admit queued elections before deciding to drain. The
        // peer receives its ack only after insertion in ss.conns.
        auto now2 = Clock::now();
        if (srv->registry.listener >= 0 && !has_clients(false) &&
            (had_client ? idle_since != Clock::time_point{} && now2 - idle_since >= grace
                        : now2 - started >= std::chrono::seconds(5)))
            srv->registry.accept_peer(*srv);
        if (!has_clients(false) && srv->ss.files.idle()) {
            if (had_client) {
                if (idle_since == Clock::time_point{}) idle_since = now2;
                if (now2 - idle_since >= grace) {
                    // The built-in dispatcher consumes our stop notification.
                    // Windows SCM has no such channel. Retire its reservation
                    // first; monitor_services reaps only that generation.
                    if (srv->native_scm && !srv->services.empty()) {
                        auto& scm = srv->hosts[Identity::System];
                        if (scm.child && !scm.draining) {
                            scm.draining = true;
                            scm.ready = false;
                            scm.deadline = now2 + std::chrono::milliseconds(500);
                            scm.terminate(SIGTERM);
                        }
                    }
                    if (!srv->services.empty()) {
                        if (!srv->stopping_services()) {
                            srv->service_deadline = now2 + std::chrono::seconds(2);
                            srv->ss.invalidate_endpoints();
                        }
                        continue;
                    }
                    if (!running && !has_clients(true)) break;
                    for (auto& [id, host] : srv->hosts) {
                        if (!host.child || host.draining) continue;
                        host.draining = true;
                        host.ready = false;
                        srv->ss.invalidate_endpoints();
                        host.deadline = now2 + std::chrono::milliseconds(500);
                        host.terminate(SIGTERM);
                    }
                    for (auto& [session, host] : srv->csr_hosts) {
                        if (!host.child || host.draining) continue;
                        host.draining = true;
                        host.ready = false;
                        srv->ss.invalidate_endpoints();
                        host.deadline = now2 + std::chrono::milliseconds(500);
                        host.terminate(SIGTERM);
                    }
                }
            } else if (!has_clients(true) && now2 - started >= std::chrono::seconds(5)) {
                break;
            }
        } else {
            idle_since = Clock::time_point{};
        }
    }

    ::close(lfd);
    ::unlink(socket_path.c_str());
    srv->stop_theme();
    srv->stop_font();
    delete srv;
    return 0;
}

}  // namespace nt
