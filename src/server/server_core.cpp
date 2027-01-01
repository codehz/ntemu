#include "server_internal.hpp"
#include "key_security.hpp"
#include "process_start.hpp"
#include "csr.hpp"

namespace nt::server {

Server::Server() {
    if (const char* path = std::getenv("NTEMU_SERVER_STATS"); path && *path) {
        stats = std::fopen(path, "wex");
        if (stats) std::fprintf(stats, "pid\tobjects\tpermanent\tnames\texpired\tprocs\towners\tfiles\tpipes\t"
                                       "heap_used\theap_free\texit_ports\texit_packets\tshared_ports\t"
                                       "preserved_packets\tsurviving_ports\tthreads\tprocess_refs\tkernel_pins\t"
                                       "staged\tref_mismatches\tfont_generation\n");
    }
}

void Server::sample_retention(u64 pid, const KernelState::ExitIo& io) {
    size_t permanent = 0, surviving = 0;
    for (const auto& [id, obj] : ss.registered()) {
        permanent += obj->permanent;
        if (obj->type == ObjType::IoCompletion)
            surviving += static_cast<ServerCompletion&>(*obj).survived_exit;
    }
    auto [names, expired] = k.ns().temporary_names();
    const size_t owners = ss.owners();
    size_t threads = 0, staged = 0;
    for (const auto& [id, ps] : ss.procs) {
        threads += ps->threads.size();
        for (const auto& [h, slot] : ps->transfers.all()) staged += slot.staged;
    }
    auto [process_refs, kernel_pins, mismatches] = ss.audit_references();
    auto heap = ::mallinfo2();
    std::fprintf(stats, "%llu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu"
                        "\t%zu\t%zu\t%zu\t%zu\t%zu\t%llu\n",
                 static_cast<unsigned long long>(pid), ss.registered().size(), permanent,
                 names, expired, ss.procs.size(), owners, ss.file_groups.size(),
                 ss.pipes.size(), heap.uordblks, heap.fordblks, io.ports, io.packets,
                 io.shared, io.preserved, surviving, threads, process_refs, kernel_pins, staged, mismatches,
                 static_cast<unsigned long long>(font.generation));
    std::fflush(stats);
}

int Server::ntsync_device() {
    if (ntsync_fd < 0) ntsync_fd = ntsync::open_device();
    return ntsync_fd;
}

int Server::make_wait_fd() {
    int dev = ntsync_device();
    if (dev < 0) return -ENODEV;
    return ntsync::create_event(dev, true, false);
}

NTSTATUS Server::sync_status(int r) {
    if (r >= 0) return st::SUCCESS;
    switch (-r) {
        case EINVAL: return st::INVALID_PARAMETER;
        case EOVERFLOW: return st::SEMAPHORE_LIMIT_EXCEEDED;
        case EPERM: return st::MUTANT_NOT_OWNED;
        case EOWNERDEAD: return st::ABANDONED;
        case ENOMEM: return st::NO_MEMORY;
        case EMFILE:
        case ENFILE: return st::TOO_MANY_OPENED_FILES;
        case ENODEV: return st::NOT_SUPPORTED;
        default: return st::UNSUCCESSFUL;
    }
}

void Server::signal_exit(Object& obj) {
    if (obj.sync_fd >= 0) ntsync::event_set(obj.sync_fd, nullptr);
}

void Server::watch_fd(int fd) {
    if (epoll_fd < 0 || fd < 0) return;
    epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.fd = fd;
    ::epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &ev);
}

void Server::unwatch_fd(int fd) {
    if (epoll_fd >= 0 && fd >= 0) ::epoll_ctl(epoll_fd, EPOLL_CTL_DEL, fd, nullptr);
}

void Server::init_namespace() {
    auto publish = [&](const std::u16string& path, const std::shared_ptr<Object>& obj) {
        obj->permanent = true;
        ss.add_object(obj);
        std::shared_ptr<Object> existing;
        if (!k.ns().insert(path, obj, existing)) _exit(70);
    };
    auto directory = [&](const std::u16string& path, u32 access = 0x2000f) {
        auto dir = std::make_shared<ObjectDirectory>();
        if (path == u"\\KnownDlls") dir->security = cm::known_dll_directory_security();
        else if (path == u"\\RPC Control") dir->security = cm::rpc_directory_security();
        else if (!ok(cm::create_object_security(kLocalSystemSid, dir->security, cm::directory_mapping, {}, access)))
            _exit(70);
        publish(path, dir);
    };
    for (const char16_t* path : {u"\\", u"\\KnownDlls", u"\\KernelObjects", u"\\??", u"\\GLOBAL??",
                                  u"\\RPC Control", u"\\SECURITY", u"\\Sessions"}) {
        directory(path);
    }
    // Query/traverse only for ordinary callers; no user-created driver entries.
    for (auto path : {u"\\DriverStore", u"\\DriverStore\\Nodes", u"\\Driver", u"\\FileSystem",
                      u"\\UMDFCommunicationPorts"}) directory(path, 0x20003);
    // Permanently resident device backends handled by nt_file.cpp.
    for (auto path : {u"\\Driver\\AFD", u"\\Driver\\nsiproxy"})
        publish(path, std::make_shared<Object>(ObjType::Driver));
    publish(u"\\KnownDlls\\KnownDllPath", std::make_shared<SymbolicLink>(u"C:\\Windows\\System32"));
    auto monitor = std::make_shared<Port>();
    publish(u"\\SeRmCommandPort", monitor);
    rm_port = monitor->server_obj;
    publish(u"\\SmApiPort", std::make_shared<Port>());

    for (auto& [id, session] : ss.sessions.entries) {
        const auto prefix = session_prefix(id);
        // Session zero has global BaseNamedObjects but package objects
        // always live under a numbered session, including Session 0.
        const auto numbered = id ? prefix : std::u16string(u"\\Sessions\\0");
        directory(numbered);
        const auto base = prefix + u"\\BaseNamedObjects";
        directory(base);
        auto restricted = std::make_shared<ObjectDirectory>();
        restricted->security = cm::restricted_directory_security();
        publish(base + u"\\Restricted", restricted);
        directory(numbered + u"\\AppContainerNamedObjects");
        directory(prefix + u"\\Windows");
        directory(prefix + u"\\Windows\\WindowStations");
        init_user(session);
        publish(base + u"\\Global", std::make_shared<SymbolicLink>(u"\\BaseNamedObjects"));
        publish(base + u"\\Local", std::make_shared<SymbolicLink>(base));

        auto section = std::make_shared<ServerSection>();
        section->fd = csr_create_section(base);
        section->attrs = SEC_COMMIT;
        section->prot = PAGE_READONLY;
        section->size = csr_section_size;
        section->nt_path = csr_section_name(prefix);
        publish(section->nt_path, section);
    }

    auto notification_event = [&](const char16_t* path, bool signaled) {
        int dev = ntsync_device();
        if (dev < 0) return;
        auto event = std::make_shared<Event>();
        if (!ok(cm::create_object_security(kLocalSystemSid, event->security, cm::event_mapping, {}, 0x120001))) return;
        event->sync_fd = ntsync::create_event(dev, true, signaled);
        if (event->sync_fd >= 0) publish(path, event);
    };
    // SystemMemoryUsageInformation reports committed <= physical, limit = 2 * physical.
    notification_event(u"\\KernelObjects\\MaximumCommitCondition", false);

    notification_event(u"\\SECURITY\\LSA_AUTHENTICATION_INITIALIZED", false);
    // Created before services start. LSM opens and signals it after publishing RPC.
    notification_event(u"\\BaseNamedObjects\\TermSrvReadyEvent", false);
}

void Server::reply(Conn& conn, BufOut& o, int fd) {
    // Synchronous protocol: at most one reply per connection. Own the fd
    // while stalled; the caller may close its original as soon as we return.
    if (conn.delayed || o.b.size() + 8 > proto::kMaxMessage) {
        conn.dead = true;
        return;
    }
    if (proto::send_message(conn.fd, Op(0), o.b, fd)) return;
    if (errno != EAGAIN) {
        conn.dead = true;
        return;
    }
    auto pending = std::make_unique<Conn::Reply>();
    if (fd >= 0 && (pending->fd = ::fcntl(fd, F_DUPFD_CLOEXEC, 0)) < 0) {
        conn.dead = true;
        return;
    }
    pending->bytes = std::move(o.b);
    conn.delayed = std::move(pending);
    epoll_event ev{};
    ev.data.fd = conn.fd;
    ev.events = EPOLLOUT;
    if (::epoll_ctl(epoll_fd, EPOLL_CTL_MOD, conn.fd, &ev)) conn.dead = true;
}

void Server::flush_reply(Conn& conn) {
    auto& r = *conn.delayed;
    if (!proto::send_message(conn.fd, Op(0), r.bytes, r.fd)) {
        if (errno != EAGAIN) conn.dead = true;
        return;
    }
    conn.delayed.reset();
    epoll_event ev{};
    ev.data.fd = conn.fd;
    ev.events = EPOLLIN;
    if (::epoll_ctl(epoll_fd, EPOLL_CTL_MOD, conn.fd, &ev)) conn.dead = true;
}

void Server::reply_status(Conn& conn, NTSTATUS s) {
    BufOut o;
    o.w32(s);
    reply(conn, o);
}

std::shared_ptr<Object> Server::lookup_held(Conn& conn, u64 id, ObjType kind, NTSTATUS& s) {
    if (!ss.holds_ref(conn.pid, id)) {
        s = st::INVALID_HANDLE;
        return nullptr;
    }
    auto o = ss.find_object(id);
    if (!o) {
        s = st::INVALID_HANDLE;
        return nullptr;
    }
    if (o->type != kind) {
        s = st::OBJECT_TYPE_MISMATCH;
        return nullptr;
    }
    s = st::SUCCESS;
    return o;
}

// Resolve the published handle as well as the object ID: a concurrent close
// and handle reuse must not redirect notifications to a different event.
NTSTATUS Server::notification_event(Conn& conn, BufIn& in, std::shared_ptr<Event>& event) {
    const u64 handle = in.r64() & ~3ull;
    const u64 id = in.r64();
    if (!in.ok || in.at != in.n) return st::INVALID_PARAMETER;
    const auto& handles = ss.procs.at(conn.pid)->transfers.all();
    auto it = handles.find(handle);
    if (it == handles.end() || it->second.objid != id) return st::INVALID_HANDLE;
    NTSTATUS s;
    auto obj = lookup_held(conn, id, ObjType::Event, s);
    if (!obj) return s;
    if (!(it->second.access & 2)) return st::ACCESS_DENIED; // EVENT_MODIFY_STATE
    event = std::static_pointer_cast<Event>(std::move(obj));
    return st::SUCCESS;
}

void Server::put_section_reply(BufOut& o, NTSTATUS status, u64 id, const ServerSection& sec) {
    o.w32(status);
    o.w64(id);
    o.w8(sec.image ? 1 : 0);
    o.w32(sec.attrs);
    o.w32(sec.prot);
    o.w64(sec.size);
    o.wstr(sec.nt_path);
    o.wstr(sec.host_path);
    o.wstr(sec.name);
}

void Server::send_section_reply(Conn& conn, NTSTATUS status, u64 id, const ServerSection& sec, bool with_fd) {
    BufOut o;
    put_section_reply(o, status, id, sec);
    int sendfd = -1;
    if (with_fd && sec.fd >= 0) sendfd = ::dup(sec.fd);
    reply(conn, o, sendfd);
    if (sendfd >= 0) ::close(sendfd);
}

void Server::put_thread_tail(BufOut& o, const Thread& t, u64 id, bool last) {
    o.w64(id);
    o.w64(t.pid);
    o.w64(t.tid);
    o.w64(t.start);
    o.w64(t.param);
    o.w64(t.teb);
    o.w64(t.stack_base);
    o.w64(t.stack_alloc);
    o.w64(t.create_time);
    o.w32(t.exit_status.load());
    o.w8(t.exited ? 1 : 0);
    o.w8(t.suspended.load() ? 1 : 0);
    o.w8(last ? 1 : 0);
}

void Server::abandon_mutants(u64 tid) {
    u32 owner = static_cast<u32>(tid);
    if (!owner) return;
    for (auto& [id, o] : ss.registered()) {
        if (o->type != ObjType::Mutant || o->sync_fd < 0) continue;
        ntsync::mutex_kill(o->sync_fd, owner);
    }
}

void Server::signal_ready(ProcState& ps) {
    if (ps.ready_fd < 0) return;
    u64 one = 1;
    ssize_t r = ::write(ps.ready_fd, &one, sizeof(one));
    (void)r;
}

void Server::close_fd(int& fd) {
    if (fd >= 0) {
        unwatch_fd(fd);
        ::close(fd);
        fd = -1;
    }
}

void Server::ensure_process_pidfd(ProcState& ps) {
    if (ps.proc_pidfd < 0 && ps.host_pid) {
        ps.proc_pidfd = ::pidfd_open(static_cast<pid_t>(ps.host_pid), 0);
        if (ps.proc_pidfd >= 0) watch_fd(ps.proc_pidfd);
    }
}

void Server::ensure_thread_pidfd(ProcState& ps, u64 tid, u64 host_tid) {
    if (!host_tid) return;
    auto it = ps.thread_pidfds.find(tid);
    if (it != ps.thread_pidfds.end() && it->second >= 0) return;
    int fd = ::pidfd_open(static_cast<pid_t>(host_tid), PIDFD_THREAD);
    if (fd >= 0) watch_fd(fd);
    ps.thread_pidfds[tid] = fd;
}

void Server::close_thread_pidfd(ProcState& ps, u64 tid) {
    auto it = ps.thread_pidfds.find(tid);
    if (it == ps.thread_pidfds.end()) return;
    close_fd(it->second);
    ps.thread_pidfds.erase(it);
}

void Server::close_all_pidfds(ProcState& ps) {
    close_fd(ps.proc_pidfd);
    for (auto& [tid, fd] : ps.thread_pidfds) close_fd(fd);
    ps.thread_pidfds.clear();
}

void Server::create_gate(ProcState& ps, u64 tid, bool suspended) {
    int fd = static_cast<int>(::syscall(SYS_memfd_create, "tgate", MFD_CLOEXEC | MFD_NOEXEC_SEAL));
    if (fd < 0) return;
    if (ftruncate(fd, 0x1000) != 0) {
        ::close(fd);
        return;
    }
    void* p = ::mmap(nullptr, 0x1000, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) {
        ::close(fd);
        return;
    }
    auto* page = static_cast<ThreadControl*>(p);
    __atomic_store_n(&page->in_job, ps.jobs.empty() ? 0u : 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&page->suspended, suspended ? 1u : 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&page->parked, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&page->apply, 0u, __ATOMIC_RELEASE);
    ps.thread_gates[tid] = ThreadGate{fd, page};
}

void Server::set_gate_state(ProcState& ps, u64 tid, bool suspended) {
    auto it = ps.thread_gates.find(tid);
    if (it == ps.thread_gates.end() || !it->second.page) return;
    __atomic_store_n(&it->second.page->suspended, suspended ? 1u : 0u, __ATOMIC_RELEASE);
    if (!suspended)
        ::syscall(SYS_futex, &it->second.page->suspended, FUTEX_WAKE, 1u, nullptr, nullptr, 0);
}

void Server::commit_thread_exit(ProcState& ps, Thread& th, u32 status) {
    if (th.exited) return;
    th.exited = true;
    for (Conn* c : ps.conns)
        if (c->thread.get() == &th) c->release_completion();
    th.exit_status = th.terminating ? th.termination_status : status;
    auto& session = ss.sessions.entries.at(ps.proc->session_id);
    session.windows.release_thread(*session.user_table, th.tid);
    th.desktop.reset();
    session.release_queue(th.tid);
    abandon_mutants(th.tid);
    signal_exit(th);
}

void Server::commit_process_exit(ProcState& ps, u32 status) {
    if (ps.exited) return;
    if (ps.draining) status = ps.requested_status;
    for (auto& [tid, t] : ps.threads) commit_thread_exit(ps, *t, status);
    ps.proc->exit_status = status;
    ss.mark_exited(ps);
    signal_ready(ps);
}

bool Server::last_thread_of(ProcState& ps, const Thread& th) {
    if (th.exited) return false;
    int live = 0;
    for (auto& [tid, t] : ps.threads) {
        if (!t->exited && ++live > 1) return false;
    }
    return live == 1;
}

void Server::cleanup_process(ProcState& ps) {
    if (ps.finalized) return;
    ps.finalized = true;
    u64 pid = ps.proc->pid;
    commit_process_exit(ps, st::ACCESS_VIOLATION);
    for (auto& job : ps.jobs) {
        job->members.erase(pid);
        job->notify(7, pid);
        if (job->members.empty()) job->notify(4, 0);
    }
    ps.jobs.clear();
    trace.detach(pid);
    wnf.detach(pid);
    ps.wnf_event.reset();
    close_all_pidfds(ps);
    close_fd(ps.ready_fd);
    ps.transfers.clear();
    ps.inherited.clear();
    ps.remote_allocs.clear();
    // Release mappings, locks and pipes before waking process waiters.
    // Dropping the implicit reference may erase ps itself.
    auto proc = ps.proc;
    KernelState::ExitIo io;
    ss.release_all(pid, stats ? &io : nullptr);
    ss.files.after_release(pid, [this, pid, proc, io] {
        if (stats) sample_retention(pid, io);
        signal_exit(*proc);
    });
}

void Server::close_conn(int fd) {
    auto it = ss.conns.find(fd);
    if (it == ss.conns.end()) return;
    std::unique_ptr<Conn> conn = std::move(it->second);
    ss.conns.erase(it);
    conn->release_completion();
    close_fd(conn->fd);
    for (const auto& token : conn->peer_watches) registry.cancel(token);
    for (u64 id : conn->peer_transactions) registry.release_transaction(id);
    if (conn->thread && conn->thread->alert_fd >= 0) {
        std::erase_if(ss.timer_apcs, [&](const auto& item) {
            if (item.second.thread != conn->thread.get()) return false;
            ss.timers.erase(item.first);
            return true;
        });
        close_fd(conn->thread->alert_fd);
    }
    if (conn->pid) {
        auto pit = ss.procs.find(conn->pid);
        if (pit != ss.procs.end()) {
            ProcState& ps = *pit->second;
            if (conn->thread && !conn->thread->exited) {
                bool last = last_thread_of(ps, *conn->thread);
                commit_thread_exit(ps, *conn->thread, ps.draining ? ps.requested_status : st::ACCESS_VIOLATION);
                if (last) commit_process_exit(ps, conn->thread->exit_status.load());
            }
            close_thread_pidfd(ps, conn->tid);
            if (conn->thread) {
                auto gate = ps.thread_gates.extract(conn->tid);
                if (gate) {
                    ::close(gate.mapped().fd);
                    ::munmap(gate.mapped().page, 0x1000);
                }
                ss.release(conn->pid, ps.thread_objs.at(conn->tid));
            }
            ps.conns.erase(conn.get());
            if (ps.conns.empty()) cleanup_process(ps);
        }
    }
}

void Server::reap_dead() {
    std::vector<int> dead;
    for (auto& [fd, c] : ss.conns)
        if (c->dead) dead.push_back(fd);
    for (int fd : dead) close_conn(fd);
}

void Server::handle_pidfd(int fd) {
    for (auto& [pid, psp] : ss.procs) {
        ProcState& ps = *psp;
        if (ps.proc_pidfd == fd) {
            close_fd(ps.proc_pidfd);
            commit_process_exit(ps, st::ACCESS_VIOLATION);
            close_all_pidfds(ps);
            return;
        }
        auto it = ps.thread_pidfds.begin();
        for (; it != ps.thread_pidfds.end(); ++it)
            if (it->second == fd) break;
        if (it == ps.thread_pidfds.end()) continue;
        u64 tid = it->first;
        close_fd(it->second);
        ps.thread_pidfds.erase(it);
        auto tit = ps.threads.find(tid);
        if (tit != ps.threads.end()) {
            bool last = last_thread_of(ps, *tit->second);
            commit_thread_exit(ps, *tit->second, ps.draining ? ps.requested_status : st::ACCESS_VIOLATION);
            if (last) commit_process_exit(ps, tit->second->exit_status.load());
        }
        return;
    }
}

}  // namespace nt::server
