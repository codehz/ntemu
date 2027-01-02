#include "kernel.hpp"
#include "abi/environment.hpp"
#include <map>
#include <vector>

namespace nt::driver {
namespace {
#define NTAPI __attribute__((ms_abi))
using Process = Kernel::Process;

// Imports are addresses of pointer variables, not the type identities themselves.
u64 event_type, file_type;
void* ExEventObjectType = &event_type;
void* IoFileObjectType = &file_type;
struct Handle {
    void* object;
    void* type;
    u32 granted;
};
struct HandleInformation {
    u32 attributes, granted;
};
struct Parameters {
    u8 reserved[upp::ConsoleHandle]{};
    u64 console = 0;
};
struct Peb {
    u8 reserved[peb::ProcessParameters]{};
    Parameters* parameters;
};
static_assert(offsetof(Peb, parameters) == 0x20 && offsetof(Parameters, console) == 0x10);

// Node storage keeps both addresses stable across process switches. The probe
// owns the actual objects; handles and driver references have separate lifetimes.
struct ProcessState {
    Parameters parameters;
    Peb peb{{}, &parameters};
    u32 exit_holds = 0;
    std::map<u64, Handle> handles;
};
std::map<Process*, ProcessState> processes;
std::map<void*, i64> references;
struct Attachment {
    void* state;
    Process* previous;
};
std::vector<Attachment> attachments;

Process* NTAPI PsGetCurrentProcess() { return kernel().thread.process; }
u64 NTAPI PsGetCurrentProcessId() {
    // The thread's owning process does not change during an APC attachment.
    return (attachments.empty() ? PsGetCurrentProcess() : attachments.front().previous)->pid;
}
u64 NTAPI PsGetProcessId(Process* process) { return process->pid; }
u64 NTAPI PsGetThreadId(Kernel::Thread* thread) { return thread->tid; }
u8 NTAPI PsIsSystemProcess(Process* process) { return process == &kernel().system; }
Peb* NTAPI PsGetProcessPeb(Process* process) {
    return PsIsSystemProcess(process) ? nullptr : &processes[process].peb;
}
void* NTAPI PsGetProcessWow64Process(Process*) { return nullptr; } // Native x64 only.
NTSTATUS NTAPI PsAcquireProcessExitSynchronization(Process* process) {
    // Dispatch is single-threaded; no concurrent exit is possible.
    ++processes[process].exit_holds;
    return st::SUCCESS;
}
void NTAPI PsReleaseProcessExitSynchronization(Process* process) {
    auto& holds = processes[process].exit_holds;
    require(holds, "unbalanced process exit synchronization");
    --holds;
}
void NTAPI KeStackAttachProcess(Process* process, void* state) {
    require(process && state, "invalid process attachment");
    for (auto& frame : attachments) require(frame.state != state, "APC state already attached");
    attachments.push_back({state, PsGetCurrentProcess()});
    kernel().thread.process = process;
}
void NTAPI KeUnstackDetachProcess(void* state) {
    require(!attachments.empty() && attachments.back().state == state, "unbalanced process detach");
    kernel().thread.process = attachments.back().previous;
    attachments.pop_back();
}

i64 NTAPI ObfReferenceObject(void* object) {
    require(object, "referencing null object");
    return ++references[object];
}
i64 NTAPI ObfDereferenceObject(void* object) {
    auto it = references.find(object);
    require(it != references.end(), "unbalanced object dereference");
    auto remaining = --it->second;
    if (!remaining) references.erase(it);
    return remaining;
}
i64 NTAPI ObfReferenceObjectWithTag(void* object, u32) { return ObfReferenceObject(object); }
i64 NTAPI ObfDereferenceObjectWithTag(void* object, u32) { return ObfDereferenceObject(object); }

NTSTATUS NTAPI ObReferenceObjectByHandle(u64 handle, u32 desired, void* type, u8, void** out,
                                         HandleInformation* info) {
    if (!out) return st::INVALID_PARAMETER;
    *out = nullptr;
    auto& handles = processes[PsGetCurrentProcess()].handles;
    auto it = handles.find(handle);
    if (it == handles.end()) return st::INVALID_HANDLE;
    const auto& entry = it->second;
    if (type && type != entry.type) return st::OBJECT_TYPE_MISMATCH;
    if (desired & ~entry.granted) return st::ACCESS_DENIED;
    ObfReferenceObject(entry.object);
    *out = entry.object;
    if (info) *info = {0, entry.granted};
    return st::SUCCESS;
}

u64 add_handle(void* object, void* type, u32 access) {
    require(object, "registering null object");
    static u64 next = 4;
    u64 handle = next;
    next += 4;
    processes[PsGetCurrentProcess()].handles.emplace(handle, Handle{object, type, access});
    return handle;
}
} // namespace

u64 add_file(FileObject& file, u32 access) { return add_handle(&file, IoFileObjectType, access); }
u64 add_event(void* event, u32 access) { return add_handle(event, ExEventObjectType, access); }
void remove_handle(u64 handle) {
    require(processes[PsGetCurrentProcess()].handles.erase(handle), "closing unknown local handle");
}
void set_console_handle(u64 handle) {
    processes[PsGetCurrentProcess()].parameters.console = handle;
}
void forget_process(Kernel::Process& process) {
    if (kernel().thread.process == &process) kernel().thread = {&kernel().system, 4};
    if (auto state = processes.extract(&process)) {
        require(state.mapped().handles.empty() && !state.mapped().exit_holds, "process still in use");
    }
}
void check_objects() {
    require(attachments.empty(), "driver leaked process attachment");
    require(references.empty(), "driver leaked object references");
    for (const auto& [process, state] : processes) {
        require(state.handles.empty(), "local handles still open at unload");
        require(!state.exit_holds, "driver leaked process exit synchronization");
    }
}

u64 resolve_objects(std::string_view name) {
#define EXPORT(symbol) if (name == #symbol) return reinterpret_cast<u64>(&symbol)
    EXPORT(ObReferenceObjectByHandle);
    EXPORT(ObfReferenceObject);
    EXPORT(ObfDereferenceObject);
    EXPORT(ObfReferenceObjectWithTag);
    EXPORT(ObfDereferenceObjectWithTag);
    EXPORT(ExEventObjectType);
    EXPORT(IoFileObjectType);
    EXPORT(PsGetCurrentProcessId);
    EXPORT(PsGetProcessId);
    EXPORT(PsGetThreadId);
    EXPORT(PsGetCurrentProcess);
    EXPORT(PsIsSystemProcess);
    EXPORT(PsGetProcessPeb);
    EXPORT(PsGetProcessWow64Process);
    EXPORT(PsAcquireProcessExitSynchronization);
    EXPORT(PsReleaseProcessExitSynchronization);
    EXPORT(KeStackAttachProcess);
    EXPORT(KeUnstackDetachProcess);
#undef EXPORT
    return 0;
}
} // namespace nt::driver
