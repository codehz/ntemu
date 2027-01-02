// Kernel objects and the per-process handle table.
#pragma once
#include <atomic>
#include <condition_variable>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "nt.hpp"
#include "logon.hpp"

namespace nt {

enum class ObjType : u32 {
    File = 0, Directory, SymbolicLink, Section, Event, Mutant, Semaphore, Timer, Key,
    Process, Thread, Token, IoCompletion, Port, Pipe, Other, WaitCompletionPacket, WorkerFactory,
    RegistryTransaction, Job, WindowStation, Desktop, PipeDirectory, Driver, Session, Device
};

const char* type_name(ObjType t);

struct Thread;

inline bool is_registry_object(ObjType t) {
    return t == ObjType::Key || t == ObjType::RegistryTransaction;
}

inline bool transferable_type(ObjType t) {
    if (t == ObjType::Token || t == ObjType::Process) return true;
    if (t == ObjType::WindowStation || t == ObjType::Desktop) return true;
    if (t == ObjType::Directory || t == ObjType::SymbolicLink) return true;
    return is_registry_object(t) || t == ObjType::Event || t == ObjType::Mutant ||
           t == ObjType::Semaphore || t == ObjType::Timer || t == ObjType::IoCompletion ||
           t == ObjType::PipeDirectory ||
           t == ObjType::Pipe || t == ObjType::File || t == ObjType::Section || t == ObjType::Job;
}

inline bool duplicate_access(ObjType type, u32 source, u32& access) {
    if (type == ObjType::Process) {
        if (access & 0x02000000) access = (access & ~0x02000000u) | source;
        return !(access & ~source);
    }
    if (type == ObjType::Directory || type == ObjType::PipeDirectory) return !(access & ~source);
    if (type == ObjType::WindowStation || type == ObjType::Desktop) return !(access & ~source);
    if (type != ObjType::File && type != ObjType::Token && !is_registry_object(type)) return true;
    const bool file = type == ObjType::File, token = type == ObjType::Token;
    u32 mapped = access & 0x0dffffff;
    if (access & 0x02000000) mapped |= source;
    if (access & 0x10000000) mapped |= file ? 0x1f01ff : token ? 0xf01ff : 0xf003f;
    if (access & 0x80000000) mapped |= file ? 0x120089 : token ? 0x20008 : 0x20019;
    if (access & 0x40000000) mapped |= file ? 0x120116 : token ? 0x200e0 : 0x20006;
    if (access & 0x20000000) mapped |= file ? 0x1200a0 : token ? 0x20000 : 0x20019;
    access = mapped;
    return !(mapped & ~source);
}

inline bool is_waitable_type(ObjType t) {
    return t == ObjType::Event || t == ObjType::Mutant || t == ObjType::Semaphore ||
           t == ObjType::Process || t == ObjType::Thread || t == ObjType::Timer;
}


struct Object {
    explicit Object(ObjType t) : type(t) {}
    Object() : type(ObjType::Other) {}
    virtual ~Object();
    ObjType type;
    std::u16string name;
    u64 server_obj = 0;          // id of the owning server object, 0 for client-local objects
    int sync_fd = -1;            // ntsync object fd (master fd on the server, dup on clients)
    bool permanent = false;      // server-side: never destroyed while the session lives
};

// Duplicates share a queue, but not the lifetime of a handle slot.
struct CompletionWait : Object {
    CompletionWait() : Object(ObjType::Event) {}
    std::mutex mu;
    bool closed = false;
};

struct HandleEntry {
    std::shared_ptr<Object> obj;
    u32 access = 0;
    u32 attributes = 0;
    std::shared_ptr<CompletionWait> wait{};
    u64 validated_epoch = 0;
};

// Remote insertions cannot allocate slots in another client's dense table.
constexpr u64 kRemoteHandleBase = 0x40000000;

class HandleTable {
public:
    ~HandleTable();
    u64 insert(std::shared_ptr<Object> obj, u32 access, u32 attributes);
    bool insert_at(u64 handle, std::shared_ptr<Object> obj, u32 access, u32 attributes);
    void local_counts(const std::shared_ptr<Object>& obj, u32& handles, u32& pointers);
    std::shared_ptr<Object> get(u64 handle);
    bool entry(u64 handle, HandleEntry& out);
    NTSTATUS completion_entry(u64 handle, HandleEntry& out);
    NTSTATUS set_flags(u64 handle, bool inherit, bool protect);
    NTSTATUS close(u64 handle, u64& server_obj);
    std::vector<std::pair<u64, HandleEntry>> snapshot();
    size_t size();
    bool range_unlocked(u64 id) const;

private:
    std::atomic<const u64*> epoch_{nullptr};
    HandleEntry* lookup_locked(u64 handle);
    std::map<u64, HandleEntry> remote_;
    std::mutex mu_;
    std::vector<HandleEntry> entries_;
    std::vector<u32> free_;
};

struct UserApc {
    u64 routine, context, arg1, arg2;
};

void close_worker_factory(Object& obj);
void worker_exit(Thread& th);

struct Thread : Object {
    std::shared_ptr<struct WorkerFactory> factory;
    bool worker_ready = false, worker_counted = false;
    bool worker_entering = false;
    std::atomic<u64> worker_wait{0};
    std::shared_ptr<Object> desktop;
    Thread() : Object(ObjType::Thread) {}
    std::atomic<std::shared_ptr<struct Token>> impersonation;
    u64 pid = 0;  // owning process
    u64 tid = 0;
    u64 teb = 0;
    u64 stack_base = 0;   // high end
    u64 stack_alloc = 0;  // low end
    u64 start = 0, param = 0;
    std::atomic<u32> exit_status{st::PENDING};
    bool exited = false;
    bool terminating = false;
    u32 termination_status = 0;
    u64 create_time = 0;
    std::atomic<u64> host_tid{0};
    std::atomic<bool> suspended{false};
    ThreadControl* suspend_gate = nullptr;

    std::mutex io_mu;
    std::condition_variable io_drained;
    std::list<struct PendingOp*> issued_io;
    void rundown_io();

    // Local guest threads only. The manual event is allocated on first
    // alertable wait and tracks both pending APCs and explicit alerts.
    std::mutex alert_mu;
    std::list<UserApc> apcs;
    bool alerted = false;
    int alert_fd = -1;
    int stop_fd = -1;  // interrupts a non-alertable wait without delivering APCs
    // WaitOnAddress uses a separate, coalescing wake token, not a user APC.
    std::condition_variable address_cv;
    bool address_wake = false;
    void close_alerts();
    ~Thread() override;
};

struct Process : Object {
    u64 arena_base = 0, arena_size = 0; // broker-managed remote allocation range
    u32 session_id = 0;
    u64 authentication_id = 0;
    std::shared_ptr<const LogonToken> logon;
    DefaultDacl default_dacl{};
    u32 account = 0; // Builtin service account RID (18/19/20); 0 = logon-backed.
    Process() : Object(ObjType::Process) {}
    u64 pid = 0;
    u64 parent_pid = 0;
    u64 host_pid = 0;
    u32 console_group = 0;
    u64 peb = 0;
    u64 image_base = 0;
    std::u16string image_path;  // NT path
    std::u16string command_line;
    u64 create_time = 0;  // server registry metadata
    std::atomic<u64> exiting{0};
    std::atomic<u32> exit_status{st::PENDING};
    HandleTable handles;  // handles are per process, not per kernel (client-side table)
    u64 auth = 0;          // server-issued token authorizing new thread connections
    std::mutex threads_mu;
    std::shared_ptr<struct WorkerManager> worker_manager;
    std::map<u64, std::shared_ptr<Thread>> local_threads;  // client-side tid -> thread
};

struct FileIoState;
struct File : Object {
    File() : Object(ObjType::File) {}
    ~File() override;
    enum class Dev { Disk, Pipe, Null, Console, Other, Afd, Ksec, Cng, MountMgr, Nsi, CmApi, Driver };
    int fd = -1;
    bool owns_fd = false;
    bool directory = false;
    Dev dev = Dev::Disk;
    u8 con = 0;                  // ConKind for console file objects
    std::string con_key;        // Runtime console identity, not an address
    u64 con_object = 0;          // driver endpoint ID, never a conhost cookie
    std::string host_path;
    std::u16string nt_path;
    u32 access = 0, options = 0;
    std::u16string pipe_name;
    bool pipe_server_end = false;
    bool pipe_message = false;
    bool pipe_read_message = false;
    bool delete_on_close = false;
    std::u16string dir_pattern;  // captured on the first NtQueryDirectoryFile(Ex) call
    bool dir_pattern_set = false;
    std::mutex mu;
    i64 pos() const;
    bool set_pos(i64 p);
    std::shared_ptr<Object> completion_port;
    u64 completion_key = 0;
    static constexpr u32 skip_port_on_success = 1, skip_handle_event = 2;
    std::atomic<u32> notification_modes{0};
    std::shared_ptr<FileIoState> io_state;
    int local_close_fd = -1; // lazy eventfd shared by AFD polls observing last close
    bool locally_closed = false;
    std::shared_ptr<struct DirectoryWatch> directory_watch;
    std::shared_ptr<struct NsiSubscriptions> nsi_subscriptions;
    void close_io();
};

struct Event : Object {
    Event() : Object(ObjType::Event) {}
    std::vector<u8> security; // Server-owned self-relative descriptor.
};

struct Mutant : Object {
    Mutant() : Object(ObjType::Mutant) {}
};

struct Semaphore : Object {
    Semaphore() : Object(ObjType::Semaphore) {}
};

struct SymbolicLink : Object {
    explicit SymbolicLink(std::u16string t) : Object(ObjType::SymbolicLink), target(std::move(t)) {}
    std::u16string target;
};

bool transferable(const Object& obj);
struct InheritedHandle;
std::shared_ptr<Object> import_object(const InheritedHandle& info);

struct Key : Object {
    Key() : Object(ObjType::Key) {}
    std::atomic<u32> handle_tags{0};  // per open, not part of the hive
};

struct Port : Object {
    Port() : Object(ObjType::Port) {}
    bool csr = false;
    bool host_proxy = false;
    std::mutex security_lock;
    std::map<u64, u32> security_levels;
};

struct Token : Object {
    explicit Token(u64 id) : Object(ObjType::Token), token_id(id) {}
    const u64 token_id;
    u64 modified_id = token_id;
    u32 kind = 1, level = 0;
    u32 user_sid_len = 0;
    u8 user_sid[40] = {};  // own SID
    u8 logon_sid[20] = {};
    u32 session_id = 0;
    u32 alpc_request = 0;  // Origin of a temporary impersonation context, not an authority.
    std::shared_ptr<const u64> alpc_context; // Shared by full impersonation duplicates only.
    bool session_source = false; // supervised login impersonation or its LSM primary
    // Dropping the reference does not change the token's AuthenticationId.
    u64 authentication_id = 0;
    std::shared_ptr<const u64> logon_reference;
    struct State {
        u32 mandatory_policy = 1;
        u32 integrity = 0x2000;
        u64 origin = 0;
        u32 groups = 15, available_groups = 15;
        u32 privileges = 1u << 23;  // SeChangeNotifyPrivilege
        u32 available_privileges = (1u << 23) | (1u << 9);  // also SeTakeOwnershipPrivilege
        ServiceSid service_sid{};
        ExtraServiceSids extra_sids{};
        TokenRestrictions restrictions{};
        std::shared_ptr<const std::array<u64, 6>> package_objects{};
        DefaultDacl default_dacl{};
    } state;
    std::mutex mu;
    State snapshot() {
        std::lock_guard lock(mu);
        return state;
    }
};

std::shared_ptr<Token> current_primary_token();
std::shared_ptr<Token> make_logon_token(const LogonToken& data, u32 session);
HandleTable& handles();

template <class T>
std::shared_ptr<T> ref_as(u64 h, ObjType want, NTSTATUS& s) {
    s = st::SUCCESS;
    if (!h) {
        s = st::INVALID_HANDLE;
        return nullptr;
    }
    auto o = handles().get(h);
    if (!o) {
        s = st::INVALID_HANDLE;
        return nullptr;
    }
    if (o->type != want) {
        s = st::OBJECT_TYPE_MISMATCH;
        return nullptr;
    }
    return std::static_pointer_cast<T>(o);
}

// Named kernel objects (\KnownDlls, etc.). Owned by the server's Kernel.
class Namespace {
public:
    NTSTATUS resolve(std::u16string& path, bool insensitive, bool follow_final, std::shared_ptr<Object>& found);
    bool insert(const std::u16string& path, std::shared_ptr<Object> obj, std::shared_ptr<Object>& existing);
    bool populated(const std::u16string& path);
    u64 remove(const std::u16string& path, Object* obj);
    std::vector<std::pair<std::u16string, std::shared_ptr<Object>>> list(const std::u16string& dir);
    std::pair<size_t, size_t> temporary_names() {
        std::lock_guard lk(mu_);
        size_t expired = 0;
        for (const auto& [name, ref] : names_) expired += ref.expired();
        return {names_.size(), expired};
    }

private:
    std::mutex mu_;
    std::shared_ptr<Object> exact(const std::u16string& path);
    std::map<std::u16string, std::vector<std::u16string>> folded_;
    std::map<std::u16string, size_t> children_;
    std::map<std::u16string, std::shared_ptr<Object>> permanent_;
    std::map<std::u16string, std::weak_ptr<Object>> names_;
};

}  // namespace nt
