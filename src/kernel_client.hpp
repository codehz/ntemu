// Client side of the kernel server protocol. One connection per Windows process
// (one socket per client thread in the final threading design).
#pragma once
#include <mutex>
#include <string>
#include <vector>

#include "nt.hpp"
#include "protocol.hpp"

namespace nt {

struct ProcIds {
    NTSTATUS status = 0;
    u64 pid = 0, tid = 0, proc_obj = 0, thread_obj = 0;
};

struct ProcessInfo {
    NTSTATUS status = 0;
    u64 objid = 0, pid = 0, parent_pid = 0, create_time = 0;
    std::u16string image_path;
    std::vector<u64> threads;
};

struct ThreadInfo {
    NTSTATUS status = 0;
    u64 objid = 0, pid = 0, tid = 0;
};

struct NameInfo {
    NTSTATUS status = 0;
    u64 objid = 0;
    u32 kind = 0;
    u32 aux = 0;  // backend-specific flags (Port: csr)
    std::u16string target;
};

struct SectionInfo {
    NTSTATUS status = 0;
    u64 objid = 0;
    bool image = false;
    u32 attrs = 0, prot = 0;
    u64 size = 0;
    std::u16string nt_path, host_path;
    int fd = -1;
};

struct DirEntry {
    std::u16string name;
    u32 kind = 0;
};

class KernelClient {
public:
    static KernelClient& get();

    void start();

    ProcIds new_process(u64 host_pid, const std::u16string& image_path, const std::u16string& cmdline);
    void set_process_image(u64 pid, const std::u16string& image_path, const std::u16string& cmdline);
    ProcessInfo open_process(u64 pid);
    ThreadInfo open_thread(u64 pid, u64 tid);
    // Returns true if this was the last live thread of its process.
    bool terminate_thread(u64 thread_objid, NTSTATUS status);
    void terminate_process(u64 proc_objid, NTSTATUS status);
    std::vector<ProcessInfo> list_processes();

    NameInfo lookup_name(const std::u16string& name);
    void release_object(u64 objid);
    NameInfo create_directory(const std::u16string& name, bool open_if);
    std::vector<DirEntry> list_directory(u64 objid, NTSTATUS& status);

    NameInfo create_event(const std::u16string& name, bool manual, bool initial, bool open_if);
    NTSTATUS set_event(u64 objid, bool* prev = nullptr);
    NTSTATUS clear_event(u64 objid, bool* prev = nullptr);
    NTSTATUS pulse_event(u64 objid, bool* prev = nullptr);
    NTSTATUS query_event(u64 objid, bool& manual, bool& state);
    NameInfo create_mutant(const std::u16string& name, bool initial, bool open_if);
    NTSTATUS release_mutant(u64 objid, u32* prev = nullptr);
    NTSTATUS query_mutant(u64 objid, u32& recursion);
    NameInfo create_semaphore(const std::u16string& name, i32 initial, i32 maximum, bool open_if);
    NTSTATUS release_semaphore(u64 objid, i32 count, i32* prev = nullptr);
    NTSTATUS query_semaphore(u64 objid, i32& count, i32& maximum);
    NTSTATUS wait(const std::vector<u64>& objs, bool wait_all, bool has_timeout, i64 timeout);

    SectionInfo create_section(const std::u16string& name, bool image, bool open_if, bool acquire, u32 attrs, u32 prot,
                               u64 size, const std::u16string& nt_path, const std::u16string& host_path, int fd);
    SectionInfo open_section(const std::u16string& name);
    NTSTATUS extend_section(u64 objid, u64 size);
    NTSTATUS process_exit_status(u64 objid, u32& exit_status);
    NameInfo create_port(const std::u16string& name, bool csr, bool open_if, bool acquire);

private:
    int call(proto::Op op, const std::vector<u8>& body, std::vector<u8>& rsp, int send_fd = -1, int* recv_fd = nullptr);
    void connect_server();

    int sock_ = -1;
    std::mutex mu_;
};

KernelClient& client();

}  // namespace nt
