#pragma once
#include "control.hpp"

#include "server_state.hpp"
#include "registry_worker.hpp"

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif

#include "ipc.hpp"
#include "host.hpp"
#include "nsi_changes.hpp"
#include "presentation.hpp"
#include "trace_state.hpp"
#include "wnf_state.hpp"

namespace nt::server {
bool read_environment(int fd, std::vector<std::u16string>& out);

struct ObjectDirectory : Object {
    ObjectDirectory() : Object(ObjType::Directory) {}
    std::vector<u8> security;
    std::shared_ptr<Object> shadow;
};

struct IssuedToken : Object {
    explicit IssuedToken(const LogonToken& value) : Object(ObjType::Token), data(value) {}
    LogonToken data;
    DefaultDacl default_dacl;
    std::vector<u8> security;
    u64 session_owner = 0; // LSM generation that duplicated this primary
};

struct LaunchReply { int fd; bool detach; };
struct ConsoleDevice;
class DriverHost;
class DriverManager;
struct Server {
    std::map<u64, LaunchReply> launches;
    std::set<int> controls;
    int shutdown_reply = -1;
    bool dispatch_control(int fd, int listener, bool& shutdown);
    bool launch(int fd, const control::Packet& request);
    void launch_event(ProcState& ps);
    bool validate_package(u64 pid, const PackageIdentity& package, const std::array<u64, 6>& objects);
    NTSTATUS resolve_name(u64 pid, std::u16string& path, bool insensitive, bool follow, std::shared_ptr<Object>& obj);
    RegistryWorker registry;  // Outlives KernelState and the last key's watch cancellation.
    u64 next_connection = 1;
    u64 instance_id = 0;
    std::string profile_name;
    u64 next_luid = 0x1000; // Above the well-known system logon IDs.
    KernelState ss;
    TraceState trace;
    WnfState wnf;
    std::map<u32, Presentation> displays;
    HostSupervisor font;
    void configure_frame();
    int font_control = -1;
    void connect_font(Conn&);
    void stop_font();
    std::map<int, std::unique_ptr<HostSupervisor>> consoles; // keyed by exit pidfd
    std::vector<std::unique_ptr<HostSupervisor>> unwatched_helpers;
    std::map<int, DriverHost*> driver_channels; // work socket and active child pidfd
    std::shared_ptr<DriverManager> drivers;
    NTSTATUS boot_drivers();
    NTSTATUS attach_driver(std::u16string_view device, u64 pid, int socket, int peer, int& channel, u64& local);
    void handle_driver(Conn&, Op, BufIn&, int);
    void disconnect_driver(u64 pid);
    void driver_configured(Conn&, std::u16string service, NTSTATUS status, std::u16string image);
    void monitor_drivers(Clock::time_point now, Clock::time_point& wake);
    void spawn_console(Conn&, BufIn&, int);
    std::map<std::string, std::shared_ptr<ConsoleDevice>> console_devices;
    u64 next_console_endpoint = 1;
    bool inherit_console(u64 parent, const Process& child, const std::string& key,
                         const std::vector<InheritedHandle>& handles);
    u64 console_host_pid(u64 pid) const;
    NTSTATUS launch_conhost(Conn&, const std::string& key, int log, int trace, u64& pid,
                            proto::ConsoleMode mode, const int* tty);
    NTSTATUS create_console(Conn&, const std::string&, int log, int trace, proto::ConsoleMode, const int*, int& ready);
    void handle_condrv(Conn&, BufIn&, int);
    void disconnect_console(u64 pid);
    bool console_client(u64 host, u64 pid) const;
    bool reap_console(int fd);
    struct Reservation : HostSupervisor {
        u64 pid = 0;
        int event = -1;
        bool draining = false;
    };
    std::map<Identity, Reservation> hosts;
    std::shared_ptr<const LogonToken> desktop_logon;
    std::vector<std::u16string> desktop_environment;
    bool logging_off = false;
    Clock::time_point login_deadline = Clock::time_point::max();
    std::shared_ptr<const LogonToken> candidate;
    std::weak_ptr<IssuedToken> login_token;
    bool provisioning = false;
    int account_result = -1;
    NTSTATUS account_status = st::PENDING;
    void finish_account();
    bool is_logon(u64 pid) const {
        auto it = hosts.find(Identity::Logon);
        return pid && it != hosts.end() && it->second.pid == pid && !it->second.draining;
    }
    NTSTATUS issue_logon(u64 pid, const LogonToken& data, u64& id);
    NTSTATUS duplicate_session_token(u64 pid, u32 request, u64 handle, u64& id, u64& luid);
    struct ServiceChild : HostSupervisor {
        explicit ServiceChild(u64 owner) : owner(owner) {}
        u64 owner;
        u64 snapshot_id = 0; // Per service process, not its account's shared logon token ID.
    };
    std::map<u64, ServiceChild> services;
    std::map<u64, HostSupervisor> guests;
    const ProcState* service_worker(u64 pid) const;
    const IssuedToken* service_logon(u64 pid, u64 luid) const;
    const IssuedToken* activation_logon(u64 receiver, u32 message) const;
    bool service_logon_read(const Conn& conn, const cm::Subject& subject, bool file) const;
    bool hosts_service(u64 pid, std::u16string_view name, u32 account) const;
    bool theme_request(u64 service, u64 sender, u64 tid = 0, bool* impersonating = nullptr) const;
    const ProcState* resolver_client(u64 resolver, u32 message) const;
    const ProcState* registration_client(u64 receiver, u32 message, u32* cached_groups = nullptr) const;
    const ProcState* activation_client(u64 launcher, u32 message) const;
    const ProcState* delegated_client(u64 receiver, u32 message, u64 service = 0) const;
    bool filtered_caller(const Conn& conn, const cm::Subject& subject) const;
    bool proxy_worker(u64 pid) const { return hosts_service(pid, u"WINHTTPAUTOPROXYSVC", 19); }
    NsiChanges nsi_changes;
    void nsi_watch(Conn& conn, const NsiTable& table);
    void nsi_change(u64 listener, const NsiTable& table, std::span<const u8> key, u32 type);
    u64 rm_port = 0;
    std::shared_ptr<Event> authority_ready;
    bool is_authority(u64 pid) const {
        auto it = hosts.find(Identity::Authority);
        return pid && it != hosts.end() && it->second.pid == pid && !it->second.draining;
    }
    void publish_authority(Reservation& host);
    NTSTATUS register_security_provider(u64 pid, bool ksec);
    Clock::time_point service_deadline{};
    bool stopping_services() const { return service_deadline != Clock::time_point{}; }
    bool is_scm(const Conn& conn);
    void monitor_services(Clock::time_point now);
    void begin_service_shutdown(Clock::time_point now);
    struct CsrHost : Reservation {
        u32 session_id = 0;
    };
    std::map<u32, CsrHost> csr_hosts;
    CsrHost* csr_reservation(u64 pid) {
        for (auto& [id, h] : csr_hosts) if (pid && pid == h.pid) return &h;
        return nullptr;
    }
    int spawn_detached(const char* role, u64 pid, u64 auth, int output = -1, int input = -1);
    NTSTATUS publish_csr_host(Conn&);
    bool owns_listener(u64 port, u64 pid) const;
    Reservation* reservation(u64 pid) {
        for (auto& [id, h] : hosts) if (pid && pid == h.pid) return &h;
        return nullptr;
    }
    void wake_host(Reservation&);
    NTSTATUS bootstrap(Conn&, Identity, u64 generation, bool csr = false);
    Clock::time_point monitor_host(Reservation&, Clock::time_point now);
    std::string system_root;
    Kernel& k = kernel();
    proto::RecvBuffer recv_buffer;
    void handle_job(Conn& conn, BufIn& in);
    void handle_job_memory(Conn& conn, BufIn& in);
    NTSTATUS ipc(Conn& conn, Ipc& io, int& wait_fd);
    std::shared_ptr<Object> lookup_held(Conn& conn, u64 id, ObjType kind, NTSTATUS& s);
    int epoll_fd = -1;
    int timer_fd = -1;
    int ntsync_fd = -1;
    FILE* stats = nullptr;

    // Opt-in, one sample after releasing each process's references. A
    // private soak session owns the file; never truncate an existing path.
    Server();

    void sample_retention(u64 pid, const KernelState::ExitIo& io);

    ~Server() {
        if (stats) std::fclose(stats);
        if (epoll_fd >= 0) ::close(epoll_fd);
        if (timer_fd >= 0) ::close(timer_fd);
        if (ntsync_fd >= 0) ::close(ntsync_fd);
    }

    int ntsync_device();

    int make_wait_fd();

    static NTSTATUS sync_status(int r);

    static void signal_exit(Object& obj);

    bool watch_fd(int fd);

    void unwatch_fd(int fd);

    void init_namespace();

    void reply(Conn& conn, BufOut& o, int fd = -1);
    void flush_reply(Conn&);

    void reply_status(Conn& conn, NTSTATUS s);


    static void put_section_reply(BufOut& o, NTSTATUS status, u64 id, const ServerSection& sec);

    void send_section_reply(Conn& conn, NTSTATUS status, u64 id, const ServerSection& sec, bool with_fd);

    static void put_thread_tail(BufOut& o, const Thread& t, u64 id, bool last);

    void abandon_mutants(u64 tid);

    static void signal_ready(ProcState& ps);

    void close_fd(int& fd);

    void ensure_process_pidfd(ProcState& ps);

    void ensure_thread_pidfd(ProcState& ps, u64 tid, u64 host_tid);

    void close_thread_pidfd(ProcState& ps, u64 tid);

    void close_all_pidfds(ProcState& ps);

    static void create_gate(ProcState& ps, u64 tid, bool suspended);

    static void set_gate_state(ProcState& ps, u64 tid, bool suspended);


    void init_user(NtSession& session);
    NTSTATUS bind_user(ProcState& child, ProcState* parent, Thread* creator, Thread& initial);
    void handle_user(Conn& conn, BufIn& in);
    void handle_queue(Conn& conn, BufIn& in, NtSession& session, const std::shared_ptr<Object>& desktop);
    void handle_trace(Conn& conn, BufIn& in, int in_fd);
    void handle_wnf(Conn& conn, BufIn& in);
    NTSTATUS notification_event(Conn& conn, BufIn& in, std::shared_ptr<Event>& event);

    void commit_thread_exit(ProcState& ps, Thread& thread, u32 status);
    void commit_process_exit(ProcState& ps, u32 status);

    bool last_thread_of(ProcState& ps, const Thread& th);

    void handle(Conn& conn, Op op, BufIn& in, int in_fd);
    void handle_process(Conn& conn, Op op, BufIn& in, int in_fd);
    void handle_thread(Conn& conn, Op op, BufIn& in, int in_fd);
    void handle_file(Conn& conn, Op op, BufIn& in, int in_fd);
    void handle_memory(Conn& conn, Op op, BufIn& in, int in_fd);
    void handle_object(Conn& conn, Op op, BufIn& in, int in_fd);
    void handle_sync(Conn& conn, Op op, BufIn& in, int in_fd);

    void cleanup_process(ProcState& ps);

    void close_conn(int fd);

    void reap_dead();

    void handle_pidfd(int fd);
};

}  // namespace nt::server
