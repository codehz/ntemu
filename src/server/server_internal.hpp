#pragma once

#include "server_state.hpp"

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif

namespace nt::server {

struct Server {
    Session ss;
    Kernel& k = kernel();
    int epoll_fd = -1;
    int timer_fd = -1;
    int ntsync_fd = -1;
    FILE* stats = nullptr;

    // Opt-in, one sample after releasing each process's references. A
    // private soak session owns the file; never truncate an existing path.
    Server() {
        if (const char* path = std::getenv("NTEMU_SERVER_STATS"); path && *path) {
            stats = std::fopen(path, "wex");
            if (stats) std::fprintf(stats, "pid\tobjects\tpermanent\tnames\texpired\tprocs\towners\tfiles\tpipes\t"
                                           "heap_used\theap_free\texit_ports\texit_packets\tshared_ports\t"
                                           "preserved_packets\tsurviving_ports\n");
        }
    }

    void sample_retention(u64 pid, const Session::ExitIo& io) {
        size_t permanent = 0, surviving = 0;
        for (const auto& [id, obj] : ss.objects) {
            permanent += obj->permanent;
            if (obj->type == ObjType::IoCompletion)
                surviving += static_cast<ServerCompletion&>(*obj).survived_exit;
        }
        auto [names, expired] = k.ns().temporary_names();
        auto heap = ::mallinfo2();
        std::fprintf(stats, "%llu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\n",
                     static_cast<unsigned long long>(pid), ss.objects.size(), permanent,
                     names, expired, ss.procs.size(), ss.user_refs.size(), ss.file_groups.size(),
                     ss.pipes.size(), heap.uordblks, heap.fordblks, io.ports, io.packets,
                     io.shared, io.preserved, surviving);
        std::fflush(stats);
    }

    ~Server() {
        if (stats) std::fclose(stats);
        if (epoll_fd >= 0) ::close(epoll_fd);
        if (timer_fd >= 0) ::close(timer_fd);
        if (ntsync_fd >= 0) ::close(ntsync_fd);
    }

    int ntsync_device() {
        if (ntsync_fd < 0) ntsync_fd = ntsync::open_device();
        return ntsync_fd;
    }

    int make_wait_fd() {
        int dev = ntsync_device();
        if (dev < 0) return -ENODEV;
        return ntsync::create_event(dev, true, false);
    }

    static NTSTATUS sync_status(int r) {
        if (r >= 0) return st::SUCCESS;
        switch (-r) {
            case EINVAL: return st::INVALID_PARAMETER;
            case EOVERFLOW: return st::SEMAPHORE_LIMIT_EXCEEDED;
            case EPERM: return st::MUTANT_NOT_OWNED;
            case EOWNERDEAD: return st::ABANDONED;
            case ENOMEM:
            case EMFILE:
            case ENFILE: return st::NO_MEMORY;
            case ENODEV: return st::NOT_SUPPORTED;
            default: return st::UNSUCCESSFUL;
        }
    }

    static void signal_exit(Object& obj) {
        if (obj.sync_fd >= 0) ntsync::event_set(obj.sync_fd, nullptr);
    }

    void watch_fd(int fd) {
        if (epoll_fd < 0 || fd < 0) return;
        epoll_event ev{};
        ev.events = EPOLLIN;
        ev.data.fd = fd;
        ::epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &ev);
    }

    void unwatch_fd(int fd) {
        if (epoll_fd >= 0 && fd >= 0) ::epoll_ctl(epoll_fd, EPOLL_CTL_DEL, fd, nullptr);
    }

    void init_namespace() {
        for (const char16_t* path : {u"\\KnownDlls", u"\\BaseNamedObjects", u"\\KernelObjects", u"\\??", u"\\GLOBAL??",
                                      u"\\Sessions", u"\\Sessions\\1", u"\\Sessions\\1\\BaseNamedObjects",
                                      u"\\Sessions\\1\\AppContainerNamedObjects", u"\\Sessions\\1\\Windows"}) {
            std::shared_ptr<Object> existing;
            auto d = std::make_shared<Object>(ObjType::Directory);
            d->permanent = true;
            ss.add_object(d);
            k.ns().insert(path, d, existing);
        }
        std::shared_ptr<Object> existing;
        auto link = std::make_shared<SymbolicLink>(u"C:\\Windows\\System32");
        link->permanent = true;
        ss.add_object(link);
        k.ns().insert(u"\\KnownDlls\\KnownDllPath", link, existing);
    }

    void reply(Conn& conn, BufOut& o, int fd = -1) {
        if (!proto::send_message(conn.fd, Op(0), o.b, fd)) conn.dead = true;
    }

    void reply_status(Conn& conn, NTSTATUS s) {
        BufOut o;
        o.w32(s);
        reply(conn, o);
    }

    std::shared_ptr<Object> lookup_held(Conn& conn, u64 id, ObjType kind, NTSTATUS& s) {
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

    static void put_section_reply(BufOut& o, NTSTATUS status, u64 id, const ServerSection& sec) {
        o.w32(status);
        o.w64(id);
        o.w8(sec.image ? 1 : 0);
        o.w32(sec.attrs);
        o.w32(sec.prot);
        o.w64(sec.size);
        o.wstr(sec.nt_path);
        o.wstr(sec.host_path);
    }

    void send_section_reply(Conn& conn, NTSTATUS status, u64 id, const ServerSection& sec, bool with_fd) {
        BufOut o;
        put_section_reply(o, status, id, sec);
        int sendfd = -1;
        if (with_fd && sec.fd >= 0) sendfd = ::dup(sec.fd);
        reply(conn, o, sendfd);
        if (sendfd >= 0) ::close(sendfd);
    }

    std::unique_ptr<ProcState> make_proc_state() { return std::make_unique<ProcState>(); }

    static void put_thread_tail(BufOut& o, const Thread& t, u64 id, bool last) {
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

    void abandon_mutants(u64 tid) {
        u32 owner = static_cast<u32>(tid);
        if (!owner) return;
        for (auto& [id, o] : ss.objects) {
            if (o->type != ObjType::Mutant || o->sync_fd < 0) continue;
            ntsync::mutex_kill(o->sync_fd, owner);
        }
    }

    static void signal_ready(ProcState& ps) {
        if (ps.ready_fd < 0) return;
        u64 one = 1;
        ssize_t r = ::write(ps.ready_fd, &one, sizeof(one));
        (void)r;
    }

    void close_fd(int& fd) {
        if (fd >= 0) {
            unwatch_fd(fd);
            ::close(fd);
            fd = -1;
        }
    }

    void ensure_process_pidfd(ProcState& ps) {
        if (ps.proc_pidfd < 0 && ps.host_pid) {
            ps.proc_pidfd = ::pidfd_open(static_cast<pid_t>(ps.host_pid), 0);
            if (ps.proc_pidfd >= 0) watch_fd(ps.proc_pidfd);
        }
    }

    void ensure_thread_pidfd(ProcState& ps, u64 tid, u64 host_tid) {
        if (!host_tid) return;
        auto it = ps.thread_pidfds.find(tid);
        if (it != ps.thread_pidfds.end() && it->second >= 0) return;
        int fd = ::pidfd_open(static_cast<pid_t>(host_tid), PIDFD_THREAD);
        if (fd >= 0) watch_fd(fd);
        ps.thread_pidfds[tid] = fd;
    }

    void close_thread_pidfd(ProcState& ps, u64 tid) {
        auto it = ps.thread_pidfds.find(tid);
        if (it == ps.thread_pidfds.end()) return;
        close_fd(it->second);
        ps.thread_pidfds.erase(it);
    }

    void close_all_pidfds(ProcState& ps) {
        close_fd(ps.proc_pidfd);
        for (auto& [tid, fd] : ps.thread_pidfds) close_fd(fd);
        ps.thread_pidfds.clear();
    }

    static void create_gate(ProcState& ps, u64 tid, bool suspended) {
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
        __atomic_store_n(&page->suspended, suspended ? 1u : 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&page->parked, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&page->apply, 0u, __ATOMIC_RELEASE);
        ps.thread_gates[tid] = ThreadGate{fd, page};
    }

    static void set_gate_state(ProcState& ps, u64 tid, bool suspended) {
        auto it = ps.thread_gates.find(tid);
        if (it == ps.thread_gates.end() || !it->second.page) return;
        __atomic_store_n(&it->second.page->suspended, suspended ? 1u : 0u, __ATOMIC_RELEASE);
        if (!suspended)
            ::syscall(SYS_futex, &it->second.page->suspended, FUTEX_WAKE, 1u, nullptr, nullptr, 0);
    }


    bool mark_thread_exited_locked(ProcState& ps, const std::shared_ptr<Thread>& th, u32 status) {
        if (!th->exited) {
            if (th->terminating) status = th->termination_status;
            th->exited = true;
            th->exit_status = status;
            // Abandon the thread's mutexes before waking waiters on the thread object;
            // a waiter that sees the thread exit may immediately wait on the mutex.
            abandon_mutants(th->tid);
            signal_exit(*th);
        }
        bool last = true;
        for (auto& [tid, t] : ps.threads) {
            if (!t->exited) {
                last = false;
                break;
            }
        }
        if (last && !ps.exited) {
            ps.exited = true;
            ps.proc->exit_status = status;
            signal_ready(ps);
        }
        return last;
    }

    bool last_thread_of(ProcState& ps, const Thread& th) {
        if (th.exited) return false;
        int live = 0;
        for (auto& [tid, t] : ps.threads) {
            if (!t->exited && ++live > 1) return false;
        }
        return live == 1;
    }

    void handle(Conn& conn, Op op, BufIn& in, int in_fd);
    void handle_process(Conn& conn, Op op, BufIn& in, int in_fd);
    void handle_thread(Conn& conn, Op op, BufIn& in, int in_fd);
    void handle_file(Conn& conn, Op op, BufIn& in, int in_fd);
    void handle_memory(Conn& conn, Op op, BufIn& in, int in_fd);
    void handle_object(Conn& conn, Op op, BufIn& in, int in_fd);
    void handle_sync(Conn& conn, Op op, BufIn& in, int in_fd);

    void cleanup_process(ProcState& ps) {
        u64 pid = ps.proc->pid;
        if (!ps.exited) {
            for (auto& [tid, t] : ps.threads) {
                if (!t->exited) {
                    t->exited = true;
                    t->exit_status = st::ACCESS_VIOLATION;
                    signal_exit(*t);
                }
                abandon_mutants(tid);
            }
            ps.exited = true;
            ps.proc->exit_status = st::ACCESS_VIOLATION;
            signal_ready(ps);
        }
        close_all_pidfds(ps);
        close_fd(ps.ready_fd);
        ps.transfers.clear();
        ps.inherited.clear();
        ps.remote_allocs.clear();
        // Release mappings, locks and pipes before waking process waiters.
        // Dropping the implicit reference may erase ps itself.
        auto proc = ps.proc;
        Session::ExitIo io;
        ss.release_all(pid, stats ? &io : nullptr);
        if (stats) sample_retention(pid, io);
        signal_exit(*proc);
    }

    void close_conn(int fd) {
        auto it = ss.conns.find(fd);
        if (it == ss.conns.end()) return;
        std::unique_ptr<Conn> conn = std::move(it->second);
        ss.conns.erase(it);
        close_fd(conn->fd);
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
                if (conn->thread && !ps.exited)
                    mark_thread_exited_locked(ps, conn->thread, st::ACCESS_VIOLATION);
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

    void reap_dead() {
        std::vector<int> dead;
        for (auto& [fd, c] : ss.conns)
            if (c->dead) dead.push_back(fd);
        for (int fd : dead) close_conn(fd);
    }

    void handle_pidfd(int fd) {
        for (auto& [pid, psp] : ss.procs) {
            ProcState& ps = *psp;
            if (ps.proc_pidfd == fd) {
                close_fd(ps.proc_pidfd);
                for (auto& [tid, t] : ps.threads) {
                    if (!t->exited) {
                        t->exited = true;
                        t->exit_status = st::ACCESS_VIOLATION;
                        signal_exit(*t);
                    }
                    abandon_mutants(tid);
                }
                if (!ps.exited) {
                    ps.exited = true;
                    ps.proc->exit_status = st::ACCESS_VIOLATION;
                }
                signal_ready(ps);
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
                mark_thread_exited_locked(ps, tit->second, st::ACCESS_VIOLATION);
            }
            return;
        }
    }
};

}  // namespace nt::server
