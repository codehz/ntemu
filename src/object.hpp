// Kernel objects and the per-process handle table.
#pragma once
#include <atomic>
#include <condition_variable>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "nt.hpp"

namespace nt {

enum class ObjType : u32 {
    File = 0, Directory, SymbolicLink, Section, Event, Mutant, Semaphore, Timer, Key,
    Process, Thread, Token, IoCompletion, Port, Other
};

const char* type_name(ObjType t);

struct Thread;

// A blocked waiter registered on waitable objects. The server implements wake() to
// mark the request ready; notification is guarded by Kernel::wait_mutex().
struct Waiter {
    virtual ~Waiter() = default;
    virtual void wake() = 0;
};

struct Object {
    explicit Object(ObjType t) : type(t) {}
    Object() : type(ObjType::Other) {}
    virtual ~Object() = default;
    ObjType type;
    std::u16string name;
    u64 server_obj = 0;          // id of the owning server object, 0 for client-local objects
    bool permanent = false;      // server-side: never destroyed while the session lives
    std::vector<Waiter*> waiters;  // guarded by Kernel::wait_mutex()
    virtual bool waitable() const { return false; }
    virtual bool signaled(Thread*) const { return false; }
    virtual void consume(Thread*) {}
    virtual void set_signaled(bool) {}
};

struct HandleEntry {
    std::shared_ptr<Object> obj;
    u32 access = 0;
    u32 attributes = 0;
};

class HandleTable {
public:
    u64 insert(std::shared_ptr<Object> obj, u32 access, u32 attributes);
    bool insert_at(u64 handle, std::shared_ptr<Object> obj, u32 access, u32 attributes);
    std::shared_ptr<Object> get(u64 handle);
    bool entry(u64 handle, HandleEntry& out);
    NTSTATUS close(u64 handle);
    std::vector<std::pair<u64, HandleEntry>> snapshot();
    size_t size();

private:
    std::mutex mu_;
    std::vector<HandleEntry> entries_;
    std::vector<u32> free_;
};

struct Thread : Object {
    Thread() : Object(ObjType::Thread) {}
    u64 pid = 0;  // owning process
    u64 tid = 0;
    u64 teb = 0;
    u64 stack_base = 0;   // high end
    u64 stack_alloc = 0;  // low end
    u64 start = 0, param = 0;
    std::atomic<u32> exit_status{st::PENDING};
    bool exited = false;  // guarded by Kernel::wait_mutex()
    u64 create_time = 0;
    std::atomic<u64> host_tid{0};
    std::atomic<bool> suspended{false};
    std::atomic<bool> exit_requested{false};
    std::mutex gate_mu;
    std::condition_variable gate_cv;
    bool waitable() const override { return true; }
    bool signaled(Thread*) const override { return exited; }
};

struct Process : Object {
    Process() : Object(ObjType::Process) {}
    u64 pid = 0;
    u64 parent_pid = 0;
    u64 host_pid = 0;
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
    std::map<u64, std::shared_ptr<Thread>> local_threads;  // client-side tid -> thread
    bool waitable() const override { return true; }
    bool signaled(Thread*) const override { return exit_status.load() != st::PENDING; }
    void set_signaled(bool) override {}
};

struct File : Object {
    File() : Object(ObjType::File) {}
    ~File() override;
    enum class Dev { Disk, Pipe, Null, Console, Other };
    int fd = -1;
    bool owns_fd = false;
    bool directory = false;
    Dev dev = Dev::Disk;
    std::string host_path;
    std::u16string nt_path;
    u32 access = 0, options = 0;
    bool delete_on_close = false;
    std::mutex mu;
    i64 pos_value = 0;
    i64 pos() const { return pos_value; }
    void set_pos(i64 p) { pos_value = p; }
};

struct Event : Object {
    Event(bool manual, bool initial) : Object(ObjType::Event), manual(manual), state(initial) {}
    bool manual;
    bool state;  // guarded by Kernel::wait_mutex()
    bool waitable() const override { return true; }
    bool signaled(Thread*) const override { return state; }
    void consume(Thread*) override {
        if (!manual) state = false;
    }
    void set_signaled(bool on) override { state = on; }
};

struct Mutant : Object {
    Mutant(bool initial) : Object(ObjType::Mutant), state(initial) {}
    u64 owner = 0;      // guarded by Kernel::wait_mutex()
    u32 recursion = 0;  // guarded by Kernel::wait_mutex()
    bool state = false;  // initially owned (abandoned)
    bool waitable() const override { return true; }
    bool signaled(Thread* t) const override { return !owner || (t && owner == t->tid); }
    void consume(Thread* t) override {
        owner = t ? t->tid : 0;
        ++recursion;
    }
};

struct Semaphore : Object {
    Semaphore(i32 initial, i32 max) : Object(ObjType::Semaphore), count(initial), maximum(max) {}
    i32 count;    // guarded by Kernel::wait_mutex()
    i32 maximum;
    bool waitable() const override { return true; }
    bool signaled(Thread*) const override { return count > 0; }
    void consume(Thread*) override { --count; }
};

struct SymbolicLink : Object {
    explicit SymbolicLink(std::u16string t) : Object(ObjType::SymbolicLink), target(std::move(t)) {}
    std::u16string target;
};

struct Key : Object {
    Key() : Object(ObjType::Key) {}
};

struct Port : Object {
    Port() : Object(ObjType::Port) {}
    bool csr = false;
};

struct Token : Object {
    Token() : Object(ObjType::Token) {}
    u32 user_sid_len = 0;
    u8 user_sid[40] = {};  // own SID
    u32 session_id = 1;
};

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
    std::shared_ptr<Object> lookup(const std::u16string& path);
    bool insert(const std::u16string& path, std::shared_ptr<Object> obj, std::shared_ptr<Object>& existing);
    void remove(const std::u16string& path, Object* obj);
    std::vector<std::pair<std::u16string, std::shared_ptr<Object>>> list(const std::u16string& dir);

private:
    std::mutex mu_;
    std::map<std::u16string, std::shared_ptr<Object>> permanent_;
    std::map<std::u16string, std::weak_ptr<Object>> names_;
};

}  // namespace nt
