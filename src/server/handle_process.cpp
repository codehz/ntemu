#include "server_internal.hpp"
#include "host_spawn.hpp"
#include "wire/process.hpp"
#include "host.hpp"
#include "csr.hpp"
#include "key_security.hpp"
#include "restrictions_wire.hpp"
#include <sys/mman.h>
#include <openssl/evp.h>

namespace nt::server {

namespace {

static u64 make_token() {
    u64 v = 0;
    if (::getrandom(&v, sizeof(v), 0) != static_cast<ssize_t>(sizeof(v))) v = 0;
    if (!v) v = system_time_100ns() ^ (static_cast<u64>(::getpid()) << 32) ^ 0x9E3779B97F4A7C15ull;
    return v ? v : 1;
}

bool service_image(std::u16string_view image) {
    if (image.size() < 4 || image.size() > 32764 || image[1] != u':' || image[2] != u'\\' ||
        image.back() == u'\\' || image.back() == u' ') return false;
    auto drive = image.front();
    if (!(drive >= u'A' && drive <= u'Z') && !(drive >= u'a' && drive <= u'z')) return false;
    return image.find_first_of(u"\"<>|?*/:", 2) == image.npos &&
           std::none_of(image.begin(), image.end(), [](char16_t c) { return c < 32; });
}

bool peer_is(const Conn& conn, pid_t pid) {
    ucred peer{};
    socklen_t len = sizeof(peer);
    return !::getsockopt(conn.fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) && peer.pid == pid;
}

// Bootstrap primary for the two LocalSystem PE hosts.
void system_service_token(LogonToken& token) {
    const Token::State state;
    token.kind = 1;
    token.authentication_id = 0x3e7;
    std::memcpy(token.sid, kLocalSystemSid, sizeof(kLocalSystemSid));
    token.groups = state.groups;
    token.available_groups = state.available_groups;
    constexpr u32 privileges = (1u << 7) | (1u << 21); // SeTcb, SeAudit
    token.privileges = state.privileges | privileges;
    token.available_privileges = state.available_privileges | privileges | (1u << 8); // SeSecurity, disabled
    token.mandatory_policy = state.mandatory_policy;
    token.integrity = 0x4000;
}

}  // namespace

void Server::wake_host(Reservation& host) {
    if (host.event < 0) return;
    while (::eventfd_write(host.event, 1) < 0 && errno == EINTR) {}
    close_fd(host.event);
}

NTSTATUS Server::bootstrap(Conn& c, Identity identity, u64 generation, bool csr) {
    const bool logon = identity == Identity::Logon;
    const auto session = csr ? ss.procs.at(c.pid)->proc->session_id :
        logon && !provisioning ? ss.sessions.active_console_id : SessionManager::services;
    if (csr) csr_hosts[session].session_id = session;
    const bool scm = !csr && identity == Identity::System;
    Reservation& host = csr ? static_cast<Reservation&>(csr_hosts[session]) : hosts[identity];
    // A process can reconnect as soon as its old endpoint disconnects,
    // before the periodic supervisor tick observes the child's exit.
    if (!logon && host.child) monitor_host(host, Clock::now());
    if (host.draining) {
        if (host.event < 0) host.event = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        return host.event < 0 ? st::INSUFFICIENT_RESOURCES : st::PENDING;
    }
    if (generation && (generation != host.generation || !host.pid)) return st::UNSUCCESSFUL;
    if (csr && host.pid == c.pid) return st::OBJECT_NAME_NOT_FOUND;
    // Only desktop launchers wait here. Session 0 processes attach directly
    // and can call SCM while it is still starting its early services.
    if (scm && host.ready && host.event >= 0) return st::PENDING;
    if (host.pid) return host.ready ? st::SUCCESS : st::PENDING;
    if (csr) {
        std::shared_ptr<Object> existing;
        auto path = session_prefix(session) + u"\\Windows\\ApiPort";
        auto s = k.ns().resolve(path, true, true, existing);
        if (!ok(s) || existing) return s;
    }
    auto ps = std::make_unique<ProcState>();
    auto p = ps->proc = std::make_shared<Process>();
    p->session_id = session;
    auto t = std::make_shared<Thread>();
    auto binding = bind_user(*ps, nullptr, nullptr, *t);
    if (!ok(binding)) return binding;
    p->sync_fd = make_wait_fd();
    t->sync_fd = make_wait_fd();
    host.event = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (host.event < 0 || p->sync_fd < 0 || t->sync_fd < 0) {
        wake_host(host);
        return st::INSUFFICIENT_RESOURCES;
    }
    auto pid = p->pid = t->pid = k.alloc_process_id();
    auto tid = ps->initial_tid = t->tid = k.alloc_thread_id();
    if (csr) ps->system_kind = "csr";
    ps->identity.assign(std::begin(kLocalSystemSid), std::end(kLocalSystemSid));
    ps->authentication_id = 0x3e7;
    // The ALPC access checks and the PE host must see the same primary.
    {
        auto token = std::make_shared<LogonToken>();
        system_service_token(*token);
        token->session = p->session_id;
        if (logon && !provisioning) {
            // userenv enables Backup and Restore on the calling thread.
            token->available_privileges |= (1u << 17) | (1u << 18);
        }
        if (scm) {
            // LSASS derives LocalSystem service logons from the SCM token.
            // CreatePermanent is required by SystemEventsBroker in the shared
            // DcomLaunch host. AssignPrimaryToken, IncreaseQuota, Backup and
            // Restore must be explicitly enabled.
            constexpr u32 enabled = (1u << 16) | (1u << 20) | (1u << 29) | (1u << 30);
            token->privileges |= enabled;
            token->available_privileges |= enabled | (1u << 3) | (1u << 5) | (1u << 10) | (1u << 17) | (1u << 18);
        }
        ps->logon = std::move(token);
    }
    ps->auth = make_token();
    if (csr) p->image_path = u"csrss.exe";
    else {
        ps->boot_cwd = u"C:\\Windows\\System32\\";
        p->image_path = ps->boot_cwd + (logon ? u"ntlogon.exe" : scm ? u"services.exe" : u"lsass.exe");
        p->command_line = logon ? (provisioning ? u"setup" : u"login") : p->image_path;
    }
    ps->create_time = p->create_time = t->create_time = system_time_100ns();
    ps->threads[tid] = t;
    ss.acquire(pid, ps->proc_obj = ss.add_object(p));
    ss.acquire(pid, ps->thread_objs[tid] = ss.add_object(t));
    ss.procs[pid] = std::move(ps);
    if (!csr) create_gate(*ss.procs.at(pid), tid, false);
    host.pid = pid;
    auto& reserved = *ss.procs.at(pid);
    int child;
    if (logon) {
        int input = ::open((system_root + "/../login.key").c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        struct stat sb{};
        account_result = ::memfd_create("ntemu-account", MFD_CLOEXEC);
        child = input >= 0 && account_result >= 0 && !::fstat(input, &sb) && S_ISREG(sb.st_mode) &&
                sb.st_size == 32 && sb.st_uid == ::getuid() && !(sb.st_mode & 077) && sb.st_nlink == 1
            ? spawn_detached(nullptr, pid, reserved.auth, account_result, input) : -1;
        close_fd(input);
        if (child < 0) close_fd(account_result);
    } else child = spawn_detached(csr ? "csr" : nullptr, pid, reserved.auth);
    host.adopt(child, Clock::now() + std::chrono::seconds(10));
    LOG_TRACE("[host] instance=%d kind=%s generation=%llu pid=%llu session=%u", ::getpid(),
              csr ? "csr" : logon ? "logon" : scm ? "services.exe" : "lsass.exe",
              (unsigned long long)host.generation, (unsigned long long)pid, session);
    if (host.child > 0) return st::PENDING;
    host.pid = 0;
    wake_host(host);
    cleanup_process(*ss.procs.at(pid));
    return st::UNSUCCESSFUL;
}

// Only CSR publishes explicitly. Verify the reserved host owns the session's ApiPort.
NTSTATUS Server::publish_csr_host(Conn& conn) {
    auto* host = csr_reservation(conn.pid);
    if (!host || !conn.pid || !conn.host_socket || host->draining || !host->pid || conn.pid != host->pid)
        return st::ACCESS_DENIED;
    auto pit = ss.procs.find(conn.pid);
    if (pit == ss.procs.end() || pit->second->exited || !pit->second->ready || host->ready)
        return st::ACCESS_DENIED;
    auto path = session_prefix(host->session_id) + u"\\Windows\\ApiPort";
    std::shared_ptr<Object> obj;
    if (!ok(k.ns().resolve(path, true, true, obj)) || !obj || obj->type != ObjType::Port)
        return st::ACCESS_DENIED;
    if (!ss.holds_ref(conn.pid, obj->server_obj) || !owns_listener(obj->server_obj, conn.pid))
        return st::INVALID_HANDLE;
    host->mark_ready();
    wake_host(*host);
    return st::SUCCESS;
}

void Server::publish_authority(Reservation& host) {
    bool manual, signaled;
    if (!authority_ready || ntsync::event_read(authority_ready->sync_fd, manual, signaled) || !signaled) return;
    host.mark_ready();
    wake_host(host);
    LOG_TRACE("[host] LSASS ready pid=%llu", (unsigned long long)host.pid);
}

struct AccountResult { u64 authentication_id; u32 sid[7], error; };

void Server::finish_account() {
    AccountResult result{};
    const bool complete = ::pread(account_result, &result, sizeof(result), 0) == sizeof(result);
    account_status = st::ACCESS_DENIED;
    if (!complete || result.error) {
        LOG_TRACE("[logon] helper failed: complete=%d error=%08x", complete, result.error);
    } else if (provisioning) {
        auto fd = ::open((system_root + "/../account.sid").c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd >= 0 && ::write(fd, result.sid, sizeof(result.sid)) == sizeof(result.sid)) account_status = st::SUCCESS;
        close_fd(fd);
    } else if (candidate && candidate->kind == 1 &&
               candidate->authentication_id == result.authentication_id &&
               !std::memcmp(candidate->sid, result.sid, sizeof(result.sid)) &&
               std::ranges::equal(candidate->sid, cm::profile_sid())) {
        desktop_logon = candidate;
        account_status = st::SUCCESS;
    }
    if (!desktop_logon) close_fd(account_result);
    candidate.reset();
}

Clock::time_point Server::monitor_host(Reservation& host, Clock::time_point now) {
    if (!host.child) return Clock::time_point::max();
    const auto authority = hosts.find(Identity::Authority);
    bool lsa = authority != hosts.end() && &authority->second == &host;
    if (host.reap()) {
        if (hosts.contains(Identity::Logon) && &hosts.at(Identity::Logon) == &host) {
            if (provisioning && account_result >= 0) finish_account();
            else {
                u32 error;
                if (account_result >= 0 && ::pread(account_result, &error, sizeof(error), sizeof(AccountResult)) == sizeof(error))
                    LOG_TRACE("[logon] session setup failed: Win32 error %u", error);
                close_fd(account_result);
                candidate.reset();
                desktop_logon.reset();
                account_status = host.draining ? st::PENDING : st::ACCESS_DENIED;
            }
        }
        if (lsa) {
            candidate.reset();
            if (desktop_logon) {
                desktop_logon.reset();
                account_status = host.draining ? st::PENDING : st::ACCESS_DENIED;
            }
            authority_ready.reset();
            std::u16string path = u"\\SECURITY\\LSA_AUTHENTICATION_INITIALIZED";
            std::shared_ptr<Object> obj;
            if (ok(k.ns().resolve(path, true, true, obj)) && obj) ntsync::event_reset(obj->sync_fd);
        }
        auto it = ss.procs.find(host.pid);
        if (it != ss.procs.end()) {
            auto& ps = *it->second;
            ps.auth = 0;
            if (!ps.host_pid) cleanup_process(ps);
            else while (ss.procs.count(host.pid) && !ss.procs.at(host.pid)->conns.empty())
                close_conn((*ss.procs.at(host.pid)->conns.begin())->fd);
        }
        wake_host(host);
        host.pid = 0;
        host.draining = false;
        return Clock::time_point::max();
    }
    if (is_logon(host.pid) && !provisioning && !host.ready && !host.draining && account_result >= 0) {
        struct stat info{};
        if (!::fstat(account_result, &info) && info.st_size) {
            finish_account();
            if (ok(account_status)) {
                host.mark_ready();
                login_deadline = now + std::chrono::seconds(20);
            } else host.terminate();
            wake_host(host);
        }
    }
    if (lsa && !host.ready && !host.draining) publish_authority(host);
    if (is_logon(host.pid) && host.ready && account_result >= 0 && now >= login_deadline) {
        LOG_TRACE("[logon] profile or session initialization timed out");
        account_status = st::UNSUCCESSFUL;
        host.terminate();
    }
    if (host.event >= 0 && !host.draining && reservation(host.pid) == &host &&
        hosts.contains(Identity::System) && &host == &hosts.at(Identity::System)) {
        // Session 0 can use the real SCM listener immediately. Desktop
        // admission waits on the original eventfd through the early phase.
        std::u16string path = u"\\RPC Control\\ntsvcs";
        std::shared_ptr<Object> obj;
        if (ok(k.ns().resolve(path, true, true, obj)) && obj && owns_listener(obj->server_obj, host.pid)) {
            if (!host.ready) host.mark_ready();
            path = u"\\BaseNamedObjects\\SC_AutoStartPhase1Done";
            bool manual, signaled;
            const auto& console = ss.sessions.entries.at(ss.sessions.active_console_id);
            u64 completed = 0;
            if (ok(k.ns().resolve(path, true, true, obj)) && obj && obj->type == ObjType::Event &&
                ss.holds_ref(host.pid, obj->server_obj) && !ntsync::event_read(obj->sync_fd, manual, signaled) && signaled &&
                desktop_logon && console.state == 6 && hosts_service(console.notifier, u"LSM", 18) &&
                ::pread(account_result, &completed, sizeof(completed), sizeof(AccountResult)) == sizeof(completed) &&
                completed == desktop_logon->authentication_id) {
                if (!read_environment(account_result, desktop_environment)) {
                    account_status = st::INVALID_PARAMETER;
                    close_fd(account_result);
                    return now;
                }
                close_fd(account_result);
                LOG_TRACE("[host] SCM early services ready pid=%llu", (unsigned long long)host.pid);
                wake_host(host);
            }
        }
    }
    if (!host.ready && now >= host.deadline) host.terminate();
    return now + std::chrono::milliseconds(50);
}

const ProcState* Server::service_worker(u64 pid) const {
    auto worker = services.find(pid);
    if (worker == services.end() || !worker->second.ready) return nullptr;
    auto scm = hosts.find(Identity::System);
    if (scm == hosts.end() || scm->second.pid != worker->second.owner || scm->second.draining) return nullptr;
    auto proc = ss.procs.find(pid);
    if (proc == ss.procs.end() || proc->second->exited || !proc->second->logon ||
        proc->second->proc->session_id != SessionManager::services) return nullptr;
    return proc->second.get();
}

// A dynamic RPC binding names a logon, not a transferable primary. Require
// an unambiguous live LSASS grant in the sending SCM worker's handle table.
const IssuedToken* Server::service_logon(u64 pid, u64 luid) const {
    auto owner = service_worker(pid);
    if (!owner || owner->draining || !owner->logon->system_account() || owner->logon->restrictions.filtered ||
        !(owner->logon->groups & ~owner->logon->restrictions.deny_only & cm::service_groups)) return nullptr;
    const IssuedToken* result = nullptr;
    for (const auto& [handle, slot] : owner->transfers.all()) {
        if (slot.staged || (slot.access & 3) != 3 || !ss.holds_ref(pid, slot.objid)) continue;
        auto obj = ss.find_object(slot.objid);
        if (!obj || obj->type != ObjType::Token) continue;
        const auto& issued = static_cast<const IssuedToken&>(*obj);
        const auto& token = issued.data;
        if (!issued.default_dacl || issued.session_owner || token.session || token.restrictions.filtered ||
            token.authentication_id != luid || !token.service_account() || (token.available_groups & cm::service_groups))
            continue;
        if (result && result != &issued) return nullptr;
        result = &issued;
    }
    return result;
}

// CreateProcessAsUser probes the registry and image while impersonating the
// new account. Authenticate that subject before applying the normal ACL.
bool Server::service_logon_read(const Conn& conn, const cm::Subject& subject, bool file) const {
    if (subject.system || (subject.service_account != 19 && subject.service_account != 20)) return false;
    auto issued = conn.mapper_request ? activation_logon(conn.pid, conn.mapper_request) : nullptr;
    if (!issued && !file) issued = service_logon(conn.pid, subject.service_account == 19 ? 0x3e5 : 0x3e4);
    if (!issued) return false;
    const auto& token = issued->data;
    u32 parts[2];
    std::memcpy(parts, token.logon_sid + 12, sizeof(parts));
    return subject.service_account == token.service_account() &&
        (file || subject.logon_id == ((u64(parts[0]) << 32) | parts[1])) && subject.groups == token.groups &&
        subject.service_sid == token.service_sid && subject.extra_sids == token.extra_sids &&
        subject.privileges == token.privileges && subject.integrity == token.integrity &&
        restrictions_wire::sender_matches(&token.restrictions, subject.restrictions);
}

// A shared host can have several enabled service groups. Never infer them
// from its executable, command line, or the order of service registration.
bool Server::hosts_service(u64 pid, std::u16string_view uppercase_name, u32 account) const {
    auto proc = service_worker(pid);
    if (!proc || proc->account != account) return false;
    ServiceSid sid{1, 6, 0, 0, 0, 0, 0, 5, 80};
    if (!EVP_Digest(uppercase_name.data(), uppercase_name.size() * sizeof(char16_t),
                    sid.data() + 12, nullptr, EVP_sha1(), nullptr))
        return false;
    const auto& token = *proc->logon;
    return token.groups & ~token.restrictions.deny_only & cm::service_sid_bit(token.service_sid, token.extra_sids, sid);
}

bool Server::is_scm(const Conn& conn) {
    auto scm = hosts.find(Identity::System);
    auto caller = ss.procs.find(conn.pid);
    return conn.pid && scm != hosts.end() && scm->second.pid == conn.pid && !scm->second.draining &&
           caller != ss.procs.end() && !caller->second->exited && peer_is(conn, scm->second.child);
}

// The session manager notifies the real SCM, not individual services.
// Keep the SCM, RPC hosts and their ports usable while handlers run.
void Server::begin_service_shutdown(Clock::time_point now) {
    service_deadline = now;
    if (services.empty()) return;
    auto& scm = hosts.at(Identity::System);
    auto it = ss.procs.find(scm.pid);
    if (!scm.ready || it == ss.procs.end() || it->second->shutdown_fd < 0) return;
    constexpr u8 shutdown = 6; // CTRL_SHUTDOWN_EVENT
    if (::send(it->second->shutdown_fd, &shutdown, 1, MSG_NOSIGNAL | MSG_DONTWAIT) == 1) {
        service_deadline = now + std::chrono::seconds(3);
        LOG_TRACE("[host] SCM shutdown pid=%llu", (unsigned long long)scm.pid);
    }
}

// Keep the fork result independent of ProcState: exec or boot may fail before
// AttachProcess, and the last connection may close before the child exits.
void Server::monitor_services(Clock::time_point now) {
    if (stopping_services() && !services.empty()) {
        auto& scm = hosts.at(Identity::System);
        auto it = ss.procs.find(scm.pid);
        if (scm.child && !scm.draining && it != ss.procs.end()) {
            char byte;
            int fd = it->second->shutdown_fd;
            if (now >= service_deadline || fd < 0 || ::recv(fd, &byte, 1, MSG_DONTWAIT) == 0) {
                scm.draining = true;
                scm.ready = false;
                scm.deadline = now + std::chrono::milliseconds(500);
                scm.terminate(SIGTERM);
            }
        }
    }
    const bool expired = stopping_services() && now >= service_deadline;
    for (auto it = services.begin(); it != services.end();) {
        auto& [pid, service] = *it;
        auto owner = ss.procs.find(service.owner);
        if (expired || owner == ss.procs.end() || owner->second->exited || !reservation(service.owner))
            service.terminate();
        if (!service.reap()) {
            ++it;
            continue;
        }
        // The service had its chance to shut down its workers. A detached
        // child can still be asleep in a local wait with no broker traffic.
        // Signal only the pidfd captured on authenticated process attach.
        for (auto& [id, child] : ss.procs) {
            if (child->service_owner != pid || child->exited) continue;
            if (child->proc_pidfd >= 0) ::pidfd_send_signal(child->proc_pidfd, SIGKILL, nullptr, 0);
        }
        auto proc = ss.procs.find(pid);
        if (proc != ss.procs.end()) {
            auto& ps = *proc->second;
            ps.auth = 0;
            if (!ps.host_pid && !ps.exited) cleanup_process(ps);
            else while (ss.procs.count(pid) && !ss.procs.at(pid)->conns.empty())
                close_conn((*ss.procs.at(pid)->conns.begin())->fd);
        }
        it = services.erase(it);
    }
    if (services.empty() && stopping_services()) {
        // The login client and CSR connect to LSM once per lifetime. Once
        // shutdown starts, finish retiring them even if a client reconnects.
        bool running = false;
        auto drain = [&](Reservation& host) {
            if (!host.child) return;
            running = true;
            if (host.draining) return;
            host.draining = true;
            host.ready = false;
            host.deadline = now + std::chrono::milliseconds(500);
            host.terminate(SIGTERM);
        };
        for (auto& [id, host] : hosts) drain(host);
        for (auto& [id, host] : csr_hosts) drain(host);
        if (running) return;

        // This event belongs to the kernel namespace, which can outlive
        // the LSM that signaled it.
        std::u16string path = u"\\BaseNamedObjects\\TermSrvReadyEvent";
        std::shared_ptr<Object> obj;
        if (ok(k.ns().resolve(path, true, true, obj)) && obj) ntsync::event_reset(obj->sync_fd);
        for (auto& [id, session] : ss.sessions.entries) {
            session.notifier = 0;
            session.sequence = session.state = 0;
        }
        service_deadline = {};
    }
}

bool Server::validate_package(u64 pid, const PackageIdentity& package, const std::array<u64, 6>& objects) {
    auto it = ss.procs.find(pid);
    if (it == ss.procs.end() || it->second->exited) return false;
    auto root = u"\\Sessions\\" + widen(std::to_string(it->second->proc->session_id)) +
                u"\\AppContainerNamedObjects\\" + cm::sid_text(package.sid());
    constexpr std::u16string_view suffixes[] = {u"", u"\\RPC Control", u"\\Global", u"\\Local", u"\\Session"};
    for (size_t i = 0; i < objects.size(); ++i) {
        if (!ss.holds_ref(pid, objects[i])) return false;
        auto obj = ss.find_object(objects[i]);
        if (!obj) return false;
        if (i == 5) {
            if (obj->type != ObjType::PipeDirectory ||
                static_cast<PipeDirectory&>(*obj).key != upcase(u"\\Device\\NamedPipe" + root)) return false;
        } else {
            if (obj->name != std::u16string(root).append(suffixes[i])) return false;
            if (i < 3) {
                if (obj->type != ObjType::Directory) return false;
            } else if (obj->type != ObjType::SymbolicLink || static_cast<SymbolicLink&>(*obj).target != root) {
                return false;
            }
        }
    }
    return true;
}

void Server::handle_process(Conn& conn, Op op, BufIn& in, int in_fd) {
    NTSTATUS s;
    auto close_in_fd = [&] {
        if (in_fd >= 0) {
            ::close(in_fd);
            in_fd = -1;
        }
    };
    switch (op) {
        case Op::NewProcess: {
            auto req = wire::request<wire::NewProcess<>>(in, in_fd);
            u64 host_pid = req.host_pid.value, host_tid = req.host_tid.value;
            auto& image = req.image;
            auto& cmdline = req.cmdline;
            if (!in.ok || conn.pid != 0) {
                close_in_fd();
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            // Only the embedded font helper uses this operation. Applications
            // attach to an NT process reserved before posix_spawn instead.
            if (!conn.host_socket || logging_off || !desktop_logon || host_tid != host_pid ||
                font.child <= 0 || host_pid != static_cast<u64>(font.child) ||
                !peer_is(conn, static_cast<pid_t>(host_pid)))
                return reply_status(conn, st::ACCESS_DENIED);
            auto p = std::make_shared<Process>();
            p->session_id = ss.sessions.active_console_id;
            p->pid = k.alloc_process_id();
            p->parent_pid = 0;
            p->host_pid = host_pid;
            p->image_path = image;
            p->command_line = cmdline;
            p->create_time = system_time_100ns();
            auto t = std::make_shared<Thread>();
            t->pid = p->pid;
            t->tid = k.alloc_thread_id();
            t->create_time = p->create_time;
            int pfd = make_wait_fd();
            int tfd = make_wait_fd();
            if (pfd < 0 || tfd < 0) {
                if (pfd >= 0) ::close(pfd);
                if (tfd >= 0) ::close(tfd);
                reply_status(conn, sync_status(pfd < 0 ? pfd : tfd));
                break;
            }
            p->sync_fd = pfd;
            t->sync_fd = tfd;
            u64 pid = p->pid, tid = t->tid;
            auto ps = std::make_unique<ProcState>();
            ps->proc = p;
            auto status = bind_user(*ps, nullptr, nullptr, *t);
            if (!ok(status)) return reply_status(conn, status);
            u64 proc_obj = ss.add_object(p);
            u64 thread_obj = ss.add_object(t);
            ps->proc_obj = proc_obj;
            ps->parent_pid = 0;
            ps->create_time = p->create_time;
            ps->host_pid = host_pid;
            ps->logon = desktop_logon;
            ps->authentication_id = desktop_logon->authentication_id;
            ps->identity.assign(std::begin(desktop_logon->sid), std::end(desktop_logon->sid));
            u64 auth = make_token();
            ps->auth = auth;
            ps->initial_tid = tid;
            ps->threads[tid] = t;
            ps->thread_objs[tid] = thread_obj;
            ps->conns.insert(&conn);
            ss.procs[pid] = std::move(ps);
            conn.pid = pid;
            conn.tid = tid;
            conn.host_pid = host_pid;
            conn.host_tid = host_tid;
            conn.thread = t;
            ensure_process_pidfd(*ss.procs[pid]);
            ensure_thread_pidfd(*ss.procs[pid], tid, host_tid);
            create_gate(*ss.procs[pid], tid, false);
            ss.acquire(pid, proc_obj);
            ss.acquire(pid, thread_obj);
            auto o = wire::success(wire::NewReply<true>{
                {wire::Pid{pid}, wire::Tid{tid}, wire::ObjectId{proc_obj}, wire::ObjectId{thread_obj}, auth},
                wire::Session{p->session_id}, wire::Session{ss.sessions.active_console_id},
                ss.procs.at(pid)->desktop_name, *desktop_logon});
            reply(conn, o);
            break;
        }
        case Op::SetProcessImage: {
            u64 pid = in.r64();
            std::u16string image = in.rstr();
            std::u16string cmdline = in.rstr();
            close_in_fd();
            auto it = ss.procs.find(pid);
            if (!in.ok || it == ss.procs.end() || conn.pid == 0) {
                reply_status(conn, st::NOT_FOUND);
                break;
            }
            it->second->proc->image_path = image;
            it->second->proc->command_line = cmdline;
            reply_status(conn, st::SUCCESS);
            break;
        }
        case Op::OpenProcess: {
            u64 pid = in.r64();
            close_in_fd();
            auto it = ss.procs.find(pid);
            if (!in.ok || it == ss.procs.end() || conn.pid == 0) {
                reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                break;
            }
            ProcState& ps = *it->second;
            ss.acquire(conn.pid, ps.proc_obj);
            BufOut o;
            o.w32(st::SUCCESS);
            o.w64(ps.proc_obj);
            o.w64(pid);
            o.w64(ps.parent_pid);
            o.w32(ps.proc->session_id);
            o.w64(ps.create_time);
            o.wstr(ps.proc->image_path);
            o.w64(ps.proc->host_pid);
            o.wstr(ps.proc->command_line);
            reply(conn, o);
            break;
        }
        case Op::QueryServiceToken: {
            auto req = wire::request<wire::QueryServiceToken>(in, in_fd);
            close_in_fd();
            if (!in.ok) return reply_status(conn, st::INVALID_PARAMETER);
            if (req.request) {
                // A delegated query is a read-only snapshot of a process in
                // the same desktop logon. Never return a duplicable primary.
                auto caller = delegated_client(conn.pid, req.request);
                if (!caller || (req.access & ~0x20008u) || !(req.access & 8)) return reply_status(conn, st::ACCESS_DENIED);
                auto obj = lookup_held(conn, req.object.value, ObjType::Process, s);
                if (!obj) return reply_status(conn, s);
                auto it = ss.procs.find(static_cast<Process&>(*obj).pid);
                if (it == ss.procs.end() || it->second->proc != obj || it->second->exited || !it->second->logon)
                    return reply_status(conn, st::INVALID_HANDLE);
                const auto& target = *it->second;
                if (target.authentication_id != caller->authentication_id || target.identity != caller->identity ||
                    target.proc->session_id != caller->proc->session_id || target.logon->integrity > caller->logon->integrity)
                    return reply_status(conn, st::ACCESS_DENIED);
                auto result = wire::success(wire::ServiceTokenReply{*target.logon});
                return reply(conn, result);
            }

            if (req.access == 0x20008 && ss.holds_ref(conn.pid, req.object.value)) {
                auto object = ss.find_object(req.object.value);
                if (object && object->type == ObjType::Process) {
                    auto pid = static_cast<Process&>(*object).pid;
                    auto target = ss.procs.find(pid);
                    if (target != ss.procs.end() && !target->second->exited && target->second->logon &&
                        target->second->proc == object && console_client(conn.pid, pid)) {
                        auto result = wire::success(wire::ServiceTokenReply{*target->second->logon});
                        return reply(conn, result);
                    }
                }
            }

            // Account and session alone are inherited by descendants. Require
            // both endpoints to be live, attached SCM children of one generation.
            auto managed = [&](u64 pid) -> ServiceChild* {
                auto worker = services.find(pid);
                auto it = ss.procs.find(pid);
                if (worker == services.end() || !worker->second.ready || it == ss.procs.end()) return nullptr;
                const auto& ps = *it->second;
                if (ps.exited || ps.draining || ps.proc->session_id != SessionManager::services ||
                    ps.host_pid != static_cast<u64>(worker->second.child)) return nullptr;
                return &worker->second;
            };
            auto caller = managed(conn.pid);
            if (!caller || ss.procs.at(conn.pid)->account != 18 || !peer_is(conn, caller->child) || stopping_services())
                return reply_status(conn, st::ACCESS_DENIED);
            auto obj = ss.find_object(req.object.value);
            if (!obj || !ss.holds_ref(conn.pid, req.object.value)) return reply_status(conn, st::INVALID_HANDLE);
            bool thread = obj->type == ObjType::Thread;
            if (!thread && obj->type != ObjType::Process) return reply_status(conn, st::OBJECT_TYPE_MISMATCH);
            const auto pid = thread ? static_cast<Thread&>(*obj).pid : static_cast<Process&>(*obj).pid;
            if (req.access == 0xe) {
                auto it = ss.procs.find(pid);
                bool impersonating = false;
                u64 tid = thread ? static_cast<Thread&>(*obj).tid : 0;
                if (it == ss.procs.end() || it->second->exited || !it->second->logon || !desktop_logon ||
                    it->second->proc->session_id != ss.sessions.active_console_id ||
                    // UXInit publishes the initial style from the supervised
                    // SYSTEM login client, before user impersonation. Themes
                    // probes that sender's thread, then its primary token.
                    (it->second->authentication_id != desktop_logon->authentication_id && !is_logon(pid)) ||
                    !theme_request(conn.pid, pid, tid, &impersonating)) return reply_status(conn, st::ACCESS_DENIED);
                if (impersonating) return reply_status(conn, st::NOT_SUPPORTED);
                if (thread) return reply_status(conn, st::NO_TOKEN);
                auto out = wire::success(wire::ServiceTokenReply{*it->second->logon});
                return reply(conn, out);
            }
            if (thread || (req.access & ~0x20008u) || !(req.access & 8)) return reply_status(conn, st::ACCESS_DENIED);
            // The system notification subscriber checks the primary (not
            // impersonation) token of the live, supervised login process.
            if (is_logon(pid) && desktop_logon &&
                (hosts_service(conn.pid, u"LSM", 18) || theme_request(conn.pid, pid))) {
                auto it = ss.procs.find(pid);
                if (it == ss.procs.end() || it->second->proc != obj || it->second->exited || !it->second->logon)
                    return reply_status(conn, st::INVALID_HANDLE);
                auto out = wire::success(wire::ServiceTokenReply{*it->second->logon});
                return reply(conn, out);
            }
            auto target = managed(pid);
            if (!target || target == caller || target->owner != caller->owner)
                return reply_status(conn, st::ACCESS_DENIED);
            const auto& ps = *ss.procs.at(pid);
            if (ps.proc != obj) return reply_status(conn, st::INVALID_HANDLE);

            if (!ps.logon) return reply_status(conn, st::NO_TOKEN);
            wire::ServiceTokenReply snapshot;
            snapshot.logon = *ps.logon;
            if (!target->snapshot_id) {
                if (next_luid == UINT64_MAX) return reply_status(conn, st::INSUFFICIENT_RESOURCES);
                target->snapshot_id = next_luid++;
            }
            snapshot.logon.token_id = target->snapshot_id;
            snapshot.logon.session = ps.proc->session_id;
            auto out = wire::success(snapshot);
            return reply(conn, out);
        }
        case Op::OpenThread: {
            u64 pid = in.r64();
            u64 tid = in.r64();
            close_in_fd();
            if (!in.ok || conn.pid == 0) {
                reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                break;
            }
            ProcState* psp = nullptr;
            if (pid) {
                auto it = ss.procs.find(pid);
                if (it != ss.procs.end()) psp = it->second.get();
            } else {
                for (auto& [p, candidate] : ss.procs) {
                    if (candidate->threads.find(tid) != candidate->threads.end()) {
                        psp = candidate.get();
                        break;
                    }
                }
            }
            if (!psp) {
                reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                break;
            }
            ProcState& ps = *psp;
            auto tit = ps.threads.find(tid);
            if (tit == ps.threads.end()) {
                reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
                break;
            }
            u64 objid = ps.thread_objs[tid];
            ss.acquire(conn.pid, objid);
            BufOut o;
            o.w32(st::SUCCESS);
            bool last = last_thread_of(ps, *tit->second);
            put_thread_tail(o, *tit->second, objid, last);
            reply(conn, o);
            break;
        }
        case Op::TerminateThread: {
            u64 objid = in.r64();
            u32 status = in.r32();
            close_in_fd();
            auto obj = lookup_held(conn, objid, ObjType::Thread, s);
            if (!obj) {
                reply_status(conn, s);
                break;
            }
            auto th = std::static_pointer_cast<Thread>(obj);
            bool self = conn.pid == th->pid && conn.tid == th->tid;
            bool last = false;
            bool remote = false;
            u64 target_host_tid = 0, host_pid = 0;
            int target_pidfd = -1;
            {
                auto pit = ss.procs.find(th->pid);
                if (pit != ss.procs.end()) {
                    ProcState& ps = *pit->second;
                    auto pfit = ps.thread_pidfds.find(th->tid);
                    if (pfit != ps.thread_pidfds.end()) target_pidfd = pfit->second;
                    remote = conn.pid != ps.proc->pid;
                    host_pid = ps.host_pid;
                    for (Conn* c : ps.conns) {
                        if (c->tid == th->tid) {
                            target_host_tid = c->host_tid;
                            break;
                        }
                    }
                    last = last_thread_of(ps, *th);
                    if (th->exited || ps.draining) {
                        target_pidfd = -1;
                        target_host_tid = 0;
                        host_pid = 0;
                    } else if (self || !target_host_tid) {
                        commit_thread_exit(ps, *th, status);
                        if (last) commit_process_exit(ps, th->exit_status.load());
                    } else if (last && remote) {
                        ss.request_exit(ps, th->terminating ? th->termination_status : status, true);
                        host_pid = 0;
                    } else if (!th->exited && !th->terminating) {
                        // The target may hold host locks or be between an RPC
                        // request and reply. Signal its waiters only on detach.
                        th->terminating = true;
                        th->termination_status = status;
                        auto gate = ps.thread_gates.find(th->tid);
                        if (gate != ps.thread_gates.end()) {
                            __atomic_store_n(&gate->second.page->terminate, 1u, __ATOMIC_RELEASE);
                            set_gate_state(ps, th->tid, false);
                        }
                    } else {
                        target_pidfd = -1;
                        target_host_tid = 0;
                    }
                }
            }
            BufOut o;
            o.w32(st::SUCCESS);
            o.w8(last ? 1 : 0);
            reply(conn, o);
            if (!self && host_pid) {
                if (target_pidfd >= 0) {
                    ::syscall(SYS_pidfd_send_signal, target_pidfd, SIGUSR1, nullptr, 0);
                } else if (target_host_tid) {
                    ::syscall(SYS_tgkill, static_cast<pid_t>(host_pid), static_cast<pid_t>(target_host_tid),
                              SIGUSR1);
                }
            }
            break;
        }
        case Op::TerminateProcess: {
            u64 objid = in.r64();
            u32 status = in.r32();
            close_in_fd();
            auto obj = lookup_held(conn, objid, ObjType::Process, s);
            if (!obj) {
                reply_status(conn, s);
                break;
            }
            auto proc = std::static_pointer_cast<Process>(obj);
            auto pit = ss.procs.find(proc->pid);
            if (pit == ss.procs.end()) {
                reply_status(conn, st::SUCCESS);
                break;
            }
            ProcState& ps = *pit->second;
            bool remote = conn.pid != ps.proc->pid;
            bool requested = ss.request_exit(ps, status, remote);
            reply_status(conn, st::SUCCESS);
            if (requested && ps.conns.empty()) cleanup_process(ps);
            break;
        }
        case Op::ListProcesses: {
            close_in_fd();
            if (!in.ok) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            BufOut o;
            std::vector<ProcState*> live;
            for (auto& [pid, ps] : ss.procs)
                if (!ps->exited) live.push_back(ps.get());
            o.w32(st::SUCCESS);
            o.w32(static_cast<u32>(live.size()));
            for (ProcState* ps : live) {
                o.w64(ps->proc->pid);
                o.w64(ps->parent_pid);
                o.w32(ps->proc->session_id);
                o.w64(ps->create_time);
                o.wstr(ps->proc->image_path);
                std::vector<u64> tids;
                for (auto& [tid, t] : ps->threads)
                    if (!t->exited) tids.push_back(tid);
                o.w32(static_cast<u32>(tids.size()));
                for (u64 tid : tids) o.w64(tid);
            }
            reply(conn, o);
            break;
        }
        case Op::ProcessStatus: {
            u64 objid = in.r64();
            close_in_fd();
            auto obj = lookup_held(conn, objid, ObjType::Process, s);
            if (!obj) {
                reply_status(conn, s);
                break;
            }
            auto proc = std::static_pointer_cast<Process>(obj);
            auto pit = ss.procs.find(proc->pid);
            u64 host_pid = proc->host_pid;
            bool ready = false, exited = proc->exit_status.load() != st::PENDING;
            if (pit != ss.procs.end()) {
                host_pid = pit->second->host_pid;
                ready = pit->second->ready;
                exited = pit->second->exited;
            }
            BufOut o;
            o.w32(st::SUCCESS);
            o.w32(proc->exit_status.load());
            o.w64(host_pid);
            o.w8(ready ? 1 : 0);
            o.w8(exited ? 1 : 0);
            reply(conn, o);
            break;
        }
        case Op::CreateProcess: {
            auto req = wire::request<wire::CreateProcess<>>(in, in_fd);
            control::Packet files;
            bool supplied = in_fd >= 0;
            bool received = supplied && control::receive(in_fd, files, MSG_DONTWAIT);
            close_in_fd();
            auto& [image, cmdline, cwd, desktop, window_title, flags, inh, console, filter, default_dacl, primary] = req;
            if (default_dacl && !cm::valid_dacl(*default_dacl)) {
                reply_status(conn, cm::invalid_acl);
                break;
            }
            if (!in.ok || conn.pid == 0 || image.empty()) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            // A draining SCM must not fall through to ordinary, unsupervised creation.
            const auto scm = hosts.find(Identity::System);
            const bool service = scm != hosts.end() && scm->second.pid == conn.pid;
            struct stat block{};
            if (service ? supplied : (!received || files.op != control::Op::Launch || files.fds.size() != 5 ||
                    files.status > 3 ||
                    ::fstat(files.fds[3], &block) ||
                    !S_ISREG(block.st_mode) || block.st_size < 4 || block.st_size % 2 ||
                    static_cast<size_t>(block.st_size) > kMaxEnvironmentBytes))
                return reply_status(conn, st::INVALID_PARAMETER);
            bool run_as = primary.handle && !service;
            u32 account = 0;
            std::shared_ptr<const LogonToken> service_token;
            const ProcState* activation = nullptr;
            if (primary.activation || primary.handle || service) {
                if (filter || !inh.empty() || stopping_services() || !image.starts_with(u"\\??\\") ||
                    !service_image(std::u16string_view(image).substr(4))) return reply_status(conn, st::ACCESS_DENIED);
                if (primary.activation) {
                    activation = activation_client(conn.pid, primary.activation);
                    if (!activation) activation = delegated_client(conn.pid, primary.activation);
                    if (service) return reply_status(conn, st::ACCESS_DENIED);
                    if (activation) {
                        default_dacl = activation->default_dacl;
                    } else {
                        if (!hosts_service(conn.pid, u"DCOMLAUNCH", 18)) return reply_status(conn, st::ACCESS_DENIED);
                        auto issued = activation_logon(conn.pid, primary.activation);
                        if (!issued) return reply_status(conn, st::ACCESS_DENIED);
                        service_token = std::make_shared<LogonToken>(issued->data);
                        account = service_token->service_account();
                        default_dacl = issued->default_dacl;
                        run_as = true;
                    }
                } else if (run_as) {
                    if (!activation_client(conn.pid, conn.mapper_request)) return reply_status(conn, st::ACCESS_DENIED);
                } else {
                    if (!service || !is_scm(conn)) return reply_status(conn, st::ACCESS_DENIED);
                    image.erase(0, 4);
                }
            }
            if (service && !primary.handle) {
                // Plain LocalSystem services use CreateProcess rather than
                // CreateProcessAsUser. Inherit the authenticated SCM primary;
                // this grants no service SID or fixed RPC listener identity.
                const auto& parent = *ss.procs.at(conn.pid);
                if (!parent.logon || !parent.logon->system_account() || parent.logon->session)
                    return reply_status(conn, st::ACCESS_DENIED);
                account = 18;
                service_token = parent.logon;
                default_dacl = parent.default_dacl;
            } else if (primary.handle) {
                const auto& handles = ss.procs.at(conn.pid)->transfers.all();
                auto it = handles.find(primary.handle);
                if (it == handles.end() || !(it->second.access & 1)) return reply_status(conn, st::ACCESS_DENIED);
                auto obj = lookup_held(conn, it->second.objid, ObjType::Token, s);
                if (!obj) return reply_status(conn, s);
                const auto& issued = static_cast<const IssuedToken&>(*obj);
                const auto& data = issued.data;
                account = data.system_account() ? 18 : data.service_account();
                bool interactive = run_as && issued.session_owner && desktop_logon && !account &&
                    data.session == ss.sessions.active_console_id && data.authentication_id == desktop_logon->authentication_id &&
                    hosts_service(issued.session_owner, u"LSM", 18);
                if ((!interactive && (!account || data.session)) || data.restrictions.filtered || (service && !issued.default_dacl) ||
                    (run_as && (account == 18 || (data.available_groups & cm::service_groups))) ||
                    (primary.available_privileges & ~data.available_privileges) ||
                    (primary.privileges & ~(data.privileges & primary.available_privileges)))
                    return reply_status(conn, st::ACCESS_DENIED);
                auto token = std::make_shared<LogonToken>(data);
                token->available_privileges = primary.available_privileges;
                token->privileges = primary.privileges;
                service_token = std::move(token);
                default_dacl = issued.default_dacl;
            }
            bool refs_ok = true;
            std::set<u64> slots;
            for (auto& h : inh) {
                if (!h.handle || (h.handle & 3) || h.handle >= 0x80000000 || !slots.insert(h.handle).second) {
                    refs_ok = false;
                    break;
                }
                if (h.kind == 0) {
                    if (!h.objid || !ss.holds_ref(conn.pid, h.objid) || !ss.find_object(h.objid)) {
                        refs_ok = false;
                        break;
                    }
                } else if (h.kind != 1 && (h.kind != 2 || h.objid)) {
                    refs_ok = false;
                    break;
                }
            }
            if (!refs_ok) {
                reply_status(conn, st::INVALID_HANDLE);
                break;
            }
            auto parent = ss.procs.find(conn.pid);
            if (parent == ss.procs.end() || parent->second->exited) {
                reply_status(conn, st::PROCESS_IS_TERMINATING);
                break;
            }
            const auto& owner = *parent->second;
            const auto& principal = activation ? *activation : owner;
            auto child_logon = principal.logon;
            if (filter) {
                // Only reductions of the broker's own authenticated parent
                // snapshot are supported. Do not take a primary identity from
                // the child request or turn a deny-only group back into a grant.
                const auto& f = *filter;
                if (!child_logon || child_logon->restrictions.filtered ||
                    f.available_groups != child_logon->available_groups ||
                    (f.groups & ~child_logon->groups) || (f.restrictions.deny_only & ~f.available_groups) ||
                    (f.groups & f.restrictions.deny_only) ||
                    ((child_logon->groups & ~f.groups) & ~f.restrictions.deny_only) ||
                    (f.restrictions.package.active() && (f.integrity > 0x1000 ||
                        !validate_package(conn.pid, f.restrictions.package, f.package_objects))) ||
                    f.integrity > child_logon->integrity ||
                    (f.available_privileges & ~child_logon->available_privileges) ||
                    (f.privileges & ~(child_logon->privileges & f.available_privileges))) {
                    reply_status(conn, st::ACCESS_DENIED);
                    break;
                }
                auto reduced = std::make_shared<LogonToken>(*child_logon);
                reduced->groups = f.groups;
                reduced->privileges = f.privileges;
                reduced->available_privileges = f.available_privileges;
                reduced->integrity = f.integrity;
                reduced->restrictions = f.restrictions;
                child_logon = std::move(reduced);
            }
            decltype(parent->second->jobs) jobs;
            if (!service) jobs = parent->second->jobs;
            while (!jobs.empty() && ((jobs.back()->flags & 0x1000) ||
                   ((flags & 1) && (jobs.back()->flags & 0x800)))) jobs.pop_back();
            if ((flags & 1) && !jobs.empty() && jobs.size() == parent->second->jobs.size()) {
                reply_status(conn, st::ACCESS_DENIED);
                break;
            }
            auto full = std::find_if(jobs.begin(), jobs.end(), [](const auto& job) { return job->full(); });
            if (full != jobs.end()) {
                (*full)->notify(3, 0);
                reply_status(conn, st::ACCESS_DENIED);
                break;
            }
            auto p = std::make_shared<Process>();
            p->session_id = service_token ? service_token->session : principal.proc->session_id;
            if (logging_off && p->session_id == ss.sessions.active_console_id) {
                reply_status(conn, st::PROCESS_IS_TERMINATING);
                break;
            }
            p->pid = k.alloc_process_id();
            p->parent_pid = conn.pid;
            p->image_path = image;
            p->command_line = cmdline;
            p->create_time = system_time_100ns();
            auto t = std::make_shared<Thread>();
            t->pid = p->pid;
            t->tid = k.alloc_thread_id();
            t->create_time = p->create_time;
            t->suspended.store((flags & 0x200u) != 0);
            int pfd = make_wait_fd();
            int tfd = make_wait_fd();
            if (pfd < 0 || tfd < 0) {
                if (pfd >= 0) ::close(pfd);
                if (tfd >= 0) ::close(tfd);
                reply_status(conn, sync_status(pfd < 0 ? pfd : tfd));
                break;
            }
            p->sync_fd = pfd;
            t->sync_fd = tfd;
            u64 pid = p->pid, tid = t->tid;
            auto ps = std::make_unique<ProcState>();
            ps->proc = p;
            ps->desktop_name = std::move(desktop);
            ps->window_title = std::move(window_title);
            // A creator's inherited station name is local to its session.
            // Resolve the target's input desktop instead when crossing sessions.
            if (run_as && owner.proc->session_id != p->session_id && ps->desktop_name == owner.desktop_name)
                ps->desktop_name.clear();
            s = bind_user(*ps, service || run_as ? nullptr : parent->second.get(), conn.thread.get(), *t);
            if (!ok(s)) {
                reply_status(conn, s);
                break;
            }
            int notification = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
            if (notification < 0) {
                reply_status(conn, sync_status(-errno));
                break;
            }
            // Reserve before launch. From here on, even a failed spawn goes
            // through cleanup_process, including children that never Connect.
            if (!inherit_console(conn.pid, *p, console.key, inh)) {
                ::close(notification);
                return reply_status(conn, st::INVALID_HANDLE);
            }
            u64 proc_obj = ss.add_object(p);
            u64 thread_obj = ss.add_object(t);
            ps->proc_obj = proc_obj;
            ps->parent_pid = conn.pid;
            ps->workload = owner.workload;
            ps->create_time = p->create_time;
            ps->host_pid = 0;
            ps->auth = make_token();
            ps->initial_tid = tid;
            ps->boot_cwd = cwd;
            ps->boot_console = std::move(console.key);
            ps->new_console = console.allocation;
            ps->boot_console_flags = console.flags;
            ps->boot_console_group = console.group;
            ps->boot_std[0] = console.input.value;
            ps->boot_std[1] = console.output.value;
            ps->boot_std[2] = console.error.value;
            ps->default_dacl = std::move(default_dacl);
            if (service || run_as) {
                if (run_as) ps->service_owner = conn.pid;
                ps->account = account;
                ps->logon = std::move(service_token);
                auto length = account ? sizeof(kLocalSystemSid) : sizeof(ps->logon->sid);
                ps->identity.assign(ps->logon->sid, ps->logon->sid + length);
                ps->authentication_id = ps->logon->authentication_id;
                LOG_TRACE("[scm] %s pid=%llu account=%u command=%s", run_as ? "RunAs" : "service",
                          (unsigned long long)pid, account, narrow(cmdline).c_str());
            } else {
                ps->logon = std::move(child_logon);
                if (!activation) ps->service_owner = services.contains(conn.pid) ? conn.pid : owner.service_owner;
                if (ps->logon && ps->logon->restrictions.package.active()) {
                    ps->package_objects = filter ? filter->package_objects : owner.package_objects;
                    for (auto id : ps->package_objects) ss.acquire(pid, id);
                }
                ps->authentication_id = principal.authentication_id;
                ps->identity = principal.identity;
                ps->account = principal.account;
            }
            ps->inherited = inh;
            for (const auto& h : inh) {
                if (h.kind != 0) continue;
                auto obj = ss.find_object(h.objid);
                if (obj && transferable_type(obj->type))
                    ps->transfers.inherit(h.handle, {h.objid, h.access, h.attributes});
            }
            ps->threads[tid] = t;
            ps->thread_objs[tid] = thread_obj;
            ps->jobs = std::move(jobs);
            for (auto& job : ps->jobs) job->join(pid);
            ss.procs[pid] = std::move(ps);
            create_gate(*ss.procs[pid], tid, (flags & 0x200u) != 0);
            u64 auth = ss.procs[pid]->auth;
            ss.acquire(pid, proc_obj);
            ss.acquire(pid, thread_obj);
            auto child = spawn_host(getpid(), instance_id, pid, auth, nullptr, system_root,
                                    service ? g_verbose : static_cast<int>(files.status),
                                    service ? -1 : files.fds[0], service ? -1 : files.fds[1],
                                    service ? -1 : files.fds[2], service ? -1 : files.fds[3],
                                    service ? STDERR_FILENO : files.fds[4]);
            if (child < 0) {
                ::close(notification);
                cleanup_process(*ss.procs.at(pid));
                return reply_status(conn, st::INSUFFICIENT_RESOURCES);
            }
            if (service) services.try_emplace(pid, conn.pid).first->second.adopt(child);
            else guests[pid].adopt(child, Clock::now() + std::chrono::seconds(10));
            ss.procs.at(pid)->ready_fd = notification;
            auth = 0;
            ss.acquire(conn.pid, proc_obj);
            ss.acquire(conn.pid, thread_obj);
            for (auto& h : inh)
                if (h.kind == 0) ss.acquire(pid, h.objid);
            auto o = wire::success(wire::CreateReply{
                {wire::Pid{pid}, wire::Tid{tid}, wire::ObjectId{proc_obj}, wire::ObjectId{thread_obj}, auth},
                p->create_time, wire::Session{p->session_id}});
            reply(conn, o, notification);
            if (conn.dead) {
                if (service) services.at(pid).terminate();
                else guests.at(pid).terminate();
            }
            break;
        }
        case Op::Bootstrap: {
            close_in_fd();
            auto name = in.rstr();
            auto generation = in.r64();
            if (!in.ok || !conn.pid) return reply_status(conn, st::INVALID_PARAMETER);
            auto session = ss.procs.at(conn.pid)->proc->session_id;
            if (upcase(name) != upcase(session_prefix(session) + u"\\Windows\\ApiPort"))
                return reply_status(conn, st::ACCESS_DENIED);
            s = bootstrap(conn, Identity::System, generation, true);
            if (s == st::PENDING) {
                BufOut out;
                out.w32(s);
                auto& host = csr_hosts.at(session);
                out.w64(host.draining ? 0 : host.generation);
                reply(conn, out, host.event);
            } else reply_status(conn, s);
            break;
        }
        case Op::PublishHost: {
            close_in_fd();
            const auto mask = in.r32();
            reply_status(conn, in.ok && in.at == in.n && !mask ? publish_csr_host(conn) : st::ACCESS_DENIED);
            break;
        }
        case Op::AttachProcess: {
            auto req = wire::request<wire::AttachProcess<>>(in, in_fd);
            close_in_fd();
            u64 pid = req.pid.value, auth = req.auth;
            u64 host_pid = req.host_pid.value, host_tid = req.host_tid.value;
            const auto& kind = req.kind;
            if (!in.ok || conn.pid != 0 || auth == 0) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            auto pit = ss.procs.find(pid);
            if (pit == ss.procs.end() || pit->second->auth != auth || pit->second->system_kind != kind) {
                reply_status(conn, st::ACCESS_DENIED);
                break;
            }
            ProcState& ps = *pit->second;
            if (ps.draining || ps.exited || (logging_off && ps.proc->session_id == ss.sessions.active_console_id)) {
                reply_status(conn, st::PROCESS_IS_TERMINATING);
                break;
            }
            if (auto guest = guests.find(pid); guest != guests.end() &&
                (host_pid != static_cast<u64>(guest->second.child) || !peer_is(conn, guest->second.child)))
                return reply_status(conn, st::ACCESS_DENIED);
            if (ps.service_owner && (!services.contains(ps.service_owner) || host_pid > INT32_MAX ||
                                     !peer_is(conn, static_cast<pid_t>(host_pid)))) {
                reply_status(conn, st::ACCESS_DENIED);
                break;
            }
            auto service = services.find(pid);
            if (service != services.end() && (host_pid != static_cast<u64>(service->second.child) ||
                                              !peer_is(conn, service->second.child))) {
                reply_status(conn, st::ACCESS_DENIED);
                break;
            }
            auto host = reservation(pid);
            if (!host && kind.empty() && service == services.end() && !guests.contains(pid))
                return reply_status(conn, st::ACCESS_DENIED);
            if (host && (host->draining || !kind.empty() || host_pid != static_cast<u64>(host->child) ||
                         !peer_is(conn, host->child) || Clock::now() >= host->deadline)) {
                reply_status(conn, st::ACCESS_DENIED);
                break;
            }
            if (kind == "csr") {
                auto* csr = csr_reservation(pid);
                if (!csr || csr->draining || !peer_is(conn, csr->child) || csr->child != static_cast<int>(host_pid) ||
                    Clock::now() >= csr->deadline || ps.proc->session_id != csr->session_id) {
                    reply_status(conn, st::ACCESS_DENIED);
                    break;
                }
            }
            if (ps.host_pid != 0) {
                reply_status(conn, st::INVALID_PARAMETER);
                break;
            }
            auto tit = ps.threads.find(ps.initial_tid);
            if (tit == ps.threads.end()) {
                reply_status(conn, st::NOT_FOUND);
                break;
            }
            auto thread_obj = ps.thread_objs[ps.initial_tid];
            conn.pid = pid;
            conn.tid = ps.initial_tid;
            conn.host_pid = host_pid;
            conn.host_tid = host_tid;
            conn.thread = tit->second;
            ps.host_pid = host_pid;
            ps.proc->host_pid = host_pid;
            if (ps.service_owner)
                LOG_TRACE("[scm] service=%llu child=%llu host=%llu image=%s", (unsigned long long)ps.service_owner,
                          (unsigned long long)pid, (unsigned long long)host_pid, narrow(ps.proc->image_path).c_str());
            ps.conns.insert(&conn);
            tit->second->host_tid.store(host_tid);
            ensure_process_pidfd(ps);
            ensure_thread_pidfd(ps, ps.initial_tid, host_tid);
            auto o = wire::success(wire::AttachReply<true>{
                {wire::Pid{pid}, wire::Tid{ps.initial_tid}, wire::ObjectId{ps.proc_obj}, wire::ObjectId{thread_obj}, ps.auth},
                wire::Pid{ps.parent_pid}, wire::Session{ps.proc->session_id}, wire::Session{ss.sessions.active_console_id},
                ps.authentication_id,
                ps.create_time, ps.proc->image_path, ps.proc->command_line, ps.boot_cwd, ps.desktop_name,
                ps.window_title, tit->second->suspended.load() != 0, ps.inherited,
                {ps.boot_console, wire::Handle{ps.boot_std[0]}, wire::Handle{ps.boot_std[1]}, wire::Handle{ps.boot_std[2]},
                 ps.boot_console_flags, ps.boot_console_group, ps.new_console}, std::ranges::equal(ps.identity, kLocalSystemSid),
                service != services.end(), ps.account, ps.logon != nullptr, ps.logon ? *ps.logon : LogonToken{},
                ps.default_dacl});
            reply(conn, o);
            break;
        }
        case Op::SetProcessReady: {
            u64 proc_objid = in.r64();
            u64 peb = in.r64();
            u64 image_base = in.r64();
            u64 pp = in.r64();
            u64 arena_base = in.r64();
            u64 arena_size = in.r64();
            close_in_fd();
            auto obj = lookup_held(conn, proc_objid, ObjType::Process, s);
            if (!obj) {
                reply_status(conn, s);
                break;
            }
            auto proc = std::static_pointer_cast<Process>(obj);
            auto pit = ss.procs.find(proc->pid);
            if (pit == ss.procs.end()) {
                reply_status(conn, st::NOT_FOUND);
                break;
            }
            if (!in.ok || pit->first != conn.pid || pit->second->ready)
                return reply_status(conn, st::INVALID_PARAMETER);
            proc->peb = peb;
            proc->image_base = image_base;
            pit->second->boot_pp = pp;
            pit->second->arena_base = arena_base;
            pit->second->arena_size = arena_size;
            pit->second->ready = true;
            if (auto it = guests.find(pit->first); it != guests.end()) it->second.mark_ready();
            launch_event(*pit->second);
            if (auto it = services.find(pit->first); it != services.end()) it->second.mark_ready();
            signal_ready(*pit->second);
            // A separate process-bound channel is required even for a
            // detached SCM with no ConDrv console. Never expose it to a
            // caller holding a handle to someone else's process.
            if (pit->first == conn.pid && is_scm(conn) && pit->second->shutdown_fd < 0) {
                int pair[2];
                if (!::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) {
                    pit->second->shutdown_fd = pair[0];
                    BufOut out;
                    out.w32(st::SUCCESS);
                    reply(conn, out, pair[1]);
                    ::close(pair[1]);
                    break;
                }
            }
            reply_status(conn, st::SUCCESS);
            break;
        }
        case Op::ProcessState: {
            u64 proc_objid = in.r64();
            close_in_fd();
            auto obj = lookup_held(conn, proc_objid, ObjType::Process, s);
            if (!obj) {
                reply_status(conn, s);
                break;
            }
            auto proc = std::static_pointer_cast<Process>(obj);
            auto pit = ss.procs.find(proc->pid);
            bool ready = false, exited = proc->exit_status.load() != st::PENDING;
            u64 pp = 0, host_pid = proc->host_pid, arena_base = 0, arena_size = 0;
            if (pit != ss.procs.end()) {
                ready = pit->second->ready;
                exited = pit->second->exited;
                pp = pit->second->boot_pp;
                host_pid = pit->second->host_pid;
                arena_base = pit->second->arena_base;
                arena_size = pit->second->arena_size;
            }
            BufOut o;
            o.w32(st::SUCCESS);
            o.w32(proc->exit_status.load());
            o.w64(host_pid);
            o.w64(proc->peb);
            o.w64(proc->image_base);
            o.w64(pp);
            o.w8(ready ? 1 : 0);
            o.w8(exited ? 1 : 0);
            o.w64(arena_base);
            o.w64(arena_size);
            reply(conn, o);
            break;
        }
        default: {
            close_in_fd();
            reply_status(conn, st::NOT_IMPLEMENTED);
            break;
        }
    }
}

}  // namespace nt::server
