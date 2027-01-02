// Each client thread owns its synchronous kernel connection and reply storage.
#pragma once
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "nt.hpp"
#include "logon.hpp"
#include "window.hpp"
#include "vm.hpp"
#include "process_start.hpp"
#include "protocol.hpp"
#include "wire/inherited.hpp"
#include "paint_surface.hpp"

#include "ipc.hpp"

namespace nt {

struct UserReply {
    NTSTATUS status = st::UNSUCCESSFUL;
    u64 id = 0;
    u32 access = 0;
    bool visible = false;
    std::u16string name;
    std::vector<std::u16string> names;
};

struct ProcIds {
    std::u16string desktop;
    u32 session_id = 0, active_console_id = 0;
    u64 authentication_id = 0;
    NTSTATUS status = 0;
    u64 pid = 0, tid = 0, proc_obj = 0, thread_obj = 0, auth = 0;
    std::shared_ptr<const LogonToken> logon;
    DefaultDacl default_dacl{};
};

struct ProcessInfo {
    u32 session_id = 0;
    NTSTATUS status = 0;
    u64 objid = 0, pid = 0, parent_pid = 0, create_time = 0, host_pid = 0;
    std::u16string image_path, command_line;
    std::vector<u64> threads;
};

struct CreateProcessInfo {
    u32 session_id = 0;
    NTSTATUS status = 0;
    u64 pid = 0, tid = 0, proc_obj = 0, thread_obj = 0, create_time = 0;
    int ready_fd = -1;
};

struct AttachProcessInfo {
    u32 session_id = 0, active_console_id = 0;
    u64 authentication_id = 0;
    NTSTATUS status = 0;
    u64 pid = 0, tid = 0, proc_obj = 0, thread_obj = 0, auth = 0;
    u64 parent_pid = 0, create_time = 0;
    std::u16string image_path, cmdline, cwd;
    std::u16string desktop;
    std::u16string window_title;
    bool suspended = false;
    bool local_system = false;
    bool managed_service = false;
    u32 account = 0; // Builtin service account RID (18/19/20), or 0 for a logon-backed process.
    std::vector<InheritedHandle> inherited;
    std::string console_key;
    NewConsole new_console = NewConsole::None;
    u32 console_flags = 0;
    u32 console_group = 0;
    u64 std_handle[3] = {};
    std::shared_ptr<const LogonToken> logon;
    DefaultDacl default_dacl{};
};

struct ProcessStateInfo {
    NTSTATUS status = 0;
    u32 exit_status = 0;
    u64 host_pid = 0, peb = 0, image_base = 0, pp = 0, arena_base = 0, arena_size = 0;
    bool ready = false, exited = false;
};

struct DescribeInfo {
    NTSTATUS status = 0;
    u32 type = 0, aux = 0;
    u64 v[6] = {};
    std::string s1;
    std::u16string u1, u2;
    int fd = -1;
    std::u16string canonical;
};

struct RemoteAllocInfo {
    NTSTATUS status = 0;
    u64 base = 0, size = 0;
};

struct ThreadInfo {
    NTSTATUS status = 0;
    u64 objid = 0, pid = 0, tid = 0;
    u64 start = 0, param = 0, teb = 0, stack_base = 0, stack_alloc = 0, create_time = 0;
    u32 exit_status = 0;
    bool exited = false, suspended = false, last = false;
};

struct AttachInfo {
    NTSTATUS status = 0;
    bool exited = false;
    u32 exit_status = 0;
};

struct FileInfo {
    NTSTATUS status = 0;
    u64 objid = 0;
    u32 info = 0;
    u32 granted = 0;
    bool directory = false;
    bool delete_pending = false;
    int fd = -1;
};

struct PipeInfo {
    NTSTATUS status = 0;
    u64 objid = 0;
    std::u16string name;
    int fd = -1;
    bool message = false;
};

struct NameInfo {
    NTSTATUS status = 0;
    u64 objid = 0;
    u32 kind = 0;
    u32 aux = 0;  // backend-specific flags (Port: csr)
    std::u16string target;
    std::u16string canonical;
    int sync_fd = -1;
};

struct SectionInfo {
    NTSTATUS status = 0;
    u64 objid = 0;
    bool image = false;
    u32 attrs = 0, prot = 0;
    u64 size = 0;
    std::u16string nt_path, host_path;
    int fd = -1;
    std::u16string canonical;
};

struct DirEntry {
    std::u16string name;
    u32 kind = 0;
};

class KernelClient {
public:
    NTSTATUS add_atom(std::u16string_view name, u16& id, bool pin = false);
    NTSTATUS add_class_atom(std::u16string_view name, u16& id);
    NTSTATUS delete_class_atom(u16 id);
    NTSTATUS find_atom(std::u16string_view name, u16& id);
    NTSTATUS register_window_message(std::u16string_view name, u16& id);
    NTSTATUS delete_atom(u16 id);
    NTSTATUS query_atom(u16 id, std::u16string& name, u16* refs = nullptr, bool* pinned = nullptr);
    NTSTATUS list_atoms(std::vector<u16>& ids);
    UserReply user_object(UserOp op, u64 id = 0, u32 access = 0, std::u16string_view name = {}, u64 thread = 0);
    int user_shared_fd();
    int connect_font(u64& generation);
    u32 create_menu(bool popup);
    bool destroy_menu(u64 handle);
    u32 change_menu(u64 handle, u32 action, u32 pos, u32 flags, const struct UserMenuItem& value,
                    const std::u16string& text);
    u32 system_icon(u32 type, u32 id);
    u32 create_cursor();
    bool publish_cursor(u64 handle, u32 width, u32 height, u32 x, u32 y, std::span<const u32> pixels);
    bool publish_animation(u64 handle, const struct CursorSequence& sequence);
    bool destroy_cursor(u64 handle);
    // wait_fd borrows the thread queue event until disconnect.
    QueueReply user_queue(const QueueRequest& request, int* wait_fd = nullptr);
    WindowReply window(const WindowRequest& request);
    int window_surface(u64 hwnd, u64& generation, i32& width, i32& height, i32 x = 0, i32 y = 0,
                       SurfaceUpdate update = SurfaceUpdate::Damage, u64 cookie = 0);
    ~KernelClient() { disconnect(); }
    static KernelClient& get();
    void job_control(const proto::BufOut& request, std::vector<u8>& response);
    NTSTATUS job_memory(u64 bytes, bool release);
    NTSTATUS ipc(Ipc& io, int& wait_fd);

    void registry(std::span<const u8> body, std::span<const u8>& response, int send_fd, int& recv_fd) {
        call(proto::Op::Registry, body, response, send_fd, &recv_fd);
    }
    void start();

    ProcIds new_process(u64 host_pid, const std::u16string& image_path, const std::u16string& cmdline);
    void set_process_image(u64 pid, const std::u16string& image_path, const std::u16string& cmdline);
    ProcessInfo open_process(u64 pid);
    NTSTATUS query_service_token(u64 object, u32 access, LogonToken& data, u32 request = 0);
    bool spawn_console(const std::string& key, proto::ConsoleMode mode, std::string& error);
    proto::BufIn console_request(const proto::BufOut& out, int send_fd = -1, int* recv_fd = nullptr);
    NTSTATUS driver_service(bool unload, const std::u16string& path);
    NTSTATUS driver_resolve(const std::u16string& path, u64& device, std::u16string& suffix);
    NTSTATUS driver_request(const proto::BufOut& out, int send_fd = -1, int* recv_fd = nullptr, u64* id = nullptr);
    NTSTATUS get_console(u64 pid, std::string& key);
    NTSTATUS console_host_pid(u64 object, u64& pid);
    ThreadInfo open_thread(u64 pid, u64 tid);
    // Returns true if this was the last live thread of its process.
    bool terminate_thread(u64 thread_objid, NTSTATUS status);
    NTSTATUS terminate_process(u64 proc_objid, NTSTATUS status);
    std::vector<ProcessInfo> list_processes();

    NameInfo lookup_name(const std::u16string& name, u32 flags = 0x40, bool follow_final = true, bool sync = false);
    void release_object(u64 objid);
    NTSTATUS acquire_object(u64 objid);
    NTSTATUS publish_handle(u64 handle, u64 id, u32 access, u32 attributes, bool update = false);
    NTSTATUS file_completion(u64 file, u32 cls, u64& port, u64& key);
    NTSTATUS object_counts(u64 id, u32& handles, u32& pointers);
    std::vector<u64> list_transfers();
    const u64* map_handle_epoch();
    NTSTATUS duplicate_handle(u64 source_pid, u64 handle, u64 target_pid, u32 attributes,
                            u32 access, u32 options, u64& result);
    NTSTATUS lookup_handle(u64 handle, InheritedHandle& info);
    NameInfo create_directory(const std::u16string& name, u32 flags, const std::vector<u8>& security, u64 shadow);
    NameInfo create_link(const std::u16string& name, u32 flags, const std::u16string& target);
    std::vector<DirEntry> list_directory(u64 objid, NTSTATUS& status);
    NTSTATUS object_security(u64 id, u32 mode, u32 value, std::vector<u8>& out, u32& granted, int* event = nullptr);
    NTSTATUS check_object_access(u64 id, u32 desired, u32& granted, int* event = nullptr);

    NameInfo create_event(const std::u16string& name, bool manual, bool initial, u32 flags, std::vector<u8> security = {});
    NameInfo create_mutant(const std::u16string& name, bool initial, u32 flags);
    NameInfo create_semaphore(const std::u16string& name, i32 initial, i32 maximum, u32 flags);
    NameInfo create_completion(const std::u16string& name, u32 flags, u32 concurrency);
    NTSTATUS post_completion(u64 id, const CompletionPacket& packet, bool release = false);
    NTSTATUS remove_completion(u64 id, CompletionPacket* packets, u32 capacity, u32& count);
    NTSTATUS query_completion(u64 id, u32& depth);
    NTSTATUS observe_completion(u64 id, proto::CompletionSnapshot& snapshot, int& fd);
    NTSTATUS set_completion_concurrency(u64 id, u32 limit);
    NTSTATUS factory_packet(u64 port, u64 cookie, proto::FactoryPacket action, u32& outstanding);
    bool completion_active() const { return completion_active_; }

    class CompletionPause {
    public:
        CompletionPause() = default;
        CompletionPause(const CompletionPause&) = delete;
        CompletionPause& operator=(const CompletionPause&) = delete;
        void pause(KernelClient& owner, u64 wait_target = 0);
        ~CompletionPause();
    private:
        KernelClient* owner_ = nullptr;
    };
    NTSTATUS create_wait_packet(u64& id);
    NTSTATUS associate_wait_packet(u64 id, u64 port, u64 target, const CompletionPacket& packet, u8* signaled);
    NTSTATUS cancel_wait_packet(u64 id, bool remove);
    NameInfo create_timer(const std::u16string& name, bool manual, u32 flags);
    NTSTATUS update_timer(u64 id, bool arm, u64 deadline = 0, u64 period = 0, u8* previous = nullptr,
                          u64 routine = 0, u64 context = 0, int alert = -1);
    NTSTATUS query_timer(u64 id, i64& remaining, u8& signaled);
    bool take_timer_apc(u64& routine, u64& context, u64& time);
    NTSTATUS get_sync_fd(u64 objid, int& fd);
    int ntsync_device();

    SectionInfo create_section(const std::u16string& name, bool image, u32 flags, bool acquire, u32 attrs, u32 prot,
                               u64 size, const std::u16string& nt_path, const std::u16string& host_path, int fd);
    SectionInfo open_section(const std::u16string& name, u32 flags);
    NTSTATUS publish_session_bitmap(const SessionBitmap& info, u32& handle);
    NTSTATUS fetch_session_bitmap(u32 handle, SessionBitmap& info);
    NTSTATUS clear_session_bitmap(u32 handle);
    NTSTATUS set_theme_hook(u8 command, u32 value = UINT32_MAX);
    NTSTATUS publish_caption_glyphs(u32 bank, const CaptionGlyphs& glyphs);
    SectionInfo acquire_session_bitmap(u32 handle, SessionBitmap& info, std::span<const u64> cached, u64 expected = 0);
    NTSTATUS extend_section(u64 objid, u64 size);
    NTSTATUS process_exit_status(u64 objid, u32& exit_status);
    FileInfo open_file(const std::string& host_path, const std::u16string& nt_path, u32 access, u32 disposition,
                       u32 options, u32 share, u32 file_attributes, const std::vector<u8>& security);
    PipeInfo create_pipe(const std::u16string& name, u32 options, bool message, bool read_message,
                         bool exclusive, u32 limit, i64 timeout);
    NTSTATUS wait_pipe(const std::u16string& name, int& fd, i64& timeout);
    NTSTATUS set_pipe_mode(u64 id, bool read_message);
    PipeInfo open_pipe(const std::u16string& name, u32 options);
    FileInfo open_pipe_directory(const std::u16string& path, u32 disposition, const std::vector<u8>& security);
    NTSTATUS listen_pipe(u64 objid, int& fd);
    NTSTATUS file_range(u64 id, RangeOp op, u64 start, u64 length, u32 key, u64 ticket = 0, int* wait_fd = nullptr);
    NTSTATUS set_file_delete(u64 objid, bool pending);
    NTSTATUS query_file(u64 objid, bool& delete_pending, std::u16string* name = nullptr);
    NTSTATUS rename_file(u64 objid, const std::string& new_host_path, const std::u16string& new_nt_path, bool replace);
    NTSTATUS attach_factory(u64 pid, u64 auth);
    ThreadInfo create_thread(u64 proc_objid, u64 start, u64 param, u32 flags);
    AttachInfo attach_thread(u64 pid, u64 auth, u64 tid, u64 host_tid, u64 teb, u64 stack_base, u64 stack_alloc);
    ThreadInfo query_thread(u64 objid);
    NTSTATUS set_thread_suspended(u64 objid, bool suspended, bool* prev);
    void disconnect();
    NTSTATUS set_thread_info(u64 objid, u64 teb, u64 stack_base, u64 stack_alloc, int* gate_fd = nullptr);
    CreateProcessInfo create_process(const std::u16string& image_path, const std::u16string& cmdline,
                                     const std::u16string& cwd, const std::u16string& desktop,
                                     const std::u16string& window_title, u32 flags,
                                     const std::vector<InheritedHandle>& inherited,
                                     const std::string& console_key, u64 std_in, u64 std_out, u64 std_err,
                                     u32 console_flags, u32 console_group, NewConsole new_console, const ChildFilter* filter,
                                     ServicePrimary primary, int env_fd);
    NTSTATUS bootstrap(const std::u16string& name, u64& generation, int& fd);
    NTSTATUS ensure_csr(const std::u16string& name);
    NTSTATUS nsi_watch(const struct NsiTable& table, int& fd);
    NTSTATUS publish_host(u32 mask);
    u64 allocate_luid();
    NTSTATUS bind_package(const PackageIdentity& package, const std::array<u64, 6>& objects);
    NTSTATUS issue_logon(const LogonToken& data, u64& id);
    NTSTATUS duplicate_session_token(u32 request, u64 handle, u64& id, u64& luid);
    NTSTATUS read_logon(u64 id, LogonToken& data, DefaultDacl& dacl);
    NTSTATUS set_token_policy(u64 id, u32 cls, u64 value, const DefaultDacl& dacl = {});
    NTSTATUS register_security_provider(bool ksec = false);
    NTSTATUS session_change(u32 session, u32 sequence, u32 event, u32 state, u32 previous);
    NTSTATUS trace(const proto::BufOut& request, std::vector<u8>& response, int consumer_fd = -1);
    NTSTATUS wnf(const proto::BufOut& request, std::vector<u8>& response);
    NTSTATUS ksec_memory(bool encrypt, bool console_user, std::span<u8> data);
    AttachProcessInfo attach_process(u64 pid, u64 auth, const std::string& kind = {});
    NTSTATUS set_process_ready(u64 proc_obj, u64 peb, u64 image_base, u64 pp, u64 arena_base, u64 arena_size,
                               int* shutdown_fd = nullptr);
    ProcessStateInfo process_state(u64 proc_obj);
    DescribeInfo describe_object(u64 objid);
    RemoteAllocInfo remote_alloc(u64 proc_obj, u64 base, u64 size, u32 type, u32 prot);
    NTSTATUS remote_free(u64 proc_obj, u64 base, u64 size, u32 type);
    NTSTATUS remote_protect(u64 proc_obj, u64 base, u64 size, u32 prot, u32& old_prot);
    NTSTATUS remote_query(u64 proc_obj, u64 addr, MemInfo& out);

private:
    NTSTATUS atom_request(proto::AtomOp op, std::u16string_view name, u16& id,
                          std::u16string* result = nullptr, u16* refs = nullptr,
                          bool* pinned = nullptr, std::vector<u16>* ids = nullptr);
    NameInfo name_request(proto::Op op, const proto::BufOut& request);
    NameInfo create_sync(proto::Op op, const proto::BufOut& request, u32 kind);
    // Decode the reply before issuing another RPC on this thread.
    void call(proto::Op op, std::span<const u8> body, std::span<const u8>& rsp, int send_fd = -1, int* recv_fd = nullptr);
    template<class Request> auto typed_call(const Request& request);
    void connect_server();

    NTSTATUS completion_activity(bool active);
    bool completion_active_ = false;
    int sock_ = -1;
    int queue_event_ = -1;
    std::unique_ptr<proto::RecvBuffer> recv_buffer_;
    std::mutex mu_;
};

KernelClient& client();
int ntsync_device_fd();

}  // namespace nt
