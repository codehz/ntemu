#include "kernel.hpp"
#include <cstdio>
#include <utility>

namespace nt::driver {
namespace {
// All IRPs originate in this host. The ABI portion is contiguous with its
// stack, but completion belongs to the caller, not to the driver.
void __attribute__((ms_abi)) IofCompleteRequest(Irp* irp, u8 boost) {
    auto* request = reinterpret_cast<Request*>(reinterpret_cast<u8*>(irp) - offsetof(Request, irp));
    require(!request->complete && irp->status.Status != st::PENDING && !irp->cancel_routine,
            "invalid IRP completion");
    request->result = irp->status;
    request->complete = true;
}
void __attribute__((ms_abi)) IoReleaseCancelSpinLock(u8 previous) {
    require(kernel().irql == 2 && !previous, "unexpected cancel lock release");
    kernel().irql = previous;
}
u8 __attribute__((ms_abi)) IoCancelIrp(Irp* irp) {
    auto& k = kernel();
    require(!k.irql, "nested cancel spin lock");
    irp->cancel = 1;
    auto fn = std::exchange(irp->cancel_routine, nullptr);
    if (!fn) return 0;
    check_callback(reinterpret_cast<u64>(fn));
    irp->cancel_irql = k.irql;
    k.irql = 2;
    fn(irp->current->device, irp);
    require(!k.irql, "driver did not release cancel spin lock");
    return 1;
}
} // namespace

u64 resolve_io(std::string_view name) {
    if (name == "IofCompleteRequest") return reinterpret_cast<u64>(&IofCompleteRequest);
    if (name == "IoReleaseCancelSpinLock") return reinterpret_cast<u64>(&IoReleaseCancelSpinLock);
    if (name == "IoCancelIrp") return reinterpret_cast<u64>(&IoCancelIrp);
    return 0;
}

Request::Request(FileObject& file, Major major) {
    static_assert(offsetof(Request, stack) == offsetof(Request, irp) + sizeof(Irp));
    auto* d = file.device;
    require(d->stack_size && d->stack_size <= std::size(stack), "unsupported device stack depth");
    irp.type = 6;
    irp.size = sizeof(Irp) + d->stack_size * sizeof(StackLocation);
    irp.stack_count = irp.location = d->stack_size;
    irp.current = &stack[irp.location - 1];
    irp.current->major = major;
    irp.current->device = d;
    irp.current->file = irp.original_file = &file;
    irp.mode = kernel().mode;
    irp.thread = &kernel().thread;
    irp.user_status = &result;
}
Request::~Request() { require(complete, "releasing outstanding IRP"); }

NTSTATUS Request::dispatch() {
    auto* d = irp.current->device;
    auto fn = d->driver->major[irp.current->major];
    if (!fn) {
        irp.status.Status = st::INVALID_DEVICE_REQUEST;
        IofCompleteRequest(&irp, 0);
        return st::INVALID_DEVICE_REQUEST;
    }
    check_callback(reinterpret_cast<u64>(fn));
    auto status = fn(d, &irp);
    kernel().check_idle();
    if (status == st::PENDING) require(complete || (irp.current->control & 1), "IRP not marked pending");
    else require(complete && status == result.Status, "inconsistent synchronous IRP completion");
    return status;
}
bool Request::cancel() {
    bool cancelled = !complete && IoCancelIrp(&irp);
    kernel().check_idle();
    return cancelled;
}

NTSTATUS Request::control(u32 code, std::span<u8> input, std::span<u8> output) {
    auto* loc = irp.current;
    auto* table = loc->device->driver->fast;
    require(input.size() <= UINT32_MAX && output.size() <= UINT32_MAX, "oversized IOCTL");
    if (table && table->size >= sizeof(FastIo) && table->control) {
        check_callback(reinterpret_cast<u64>(table->control));
        fast = table->control(loc->file, 1, input.data(), input.size(), output.data(), output.size(),
                              code, &result, loc->device);
        kernel().check_idle();
        if (fast) {
            require(result.Status != st::PENDING, "pending Fast I/O");
            complete = true;
            return result.Status;
        }
    }
    auto& p = loc->parameters.ioctl;
    p.code = code;
    p.input_size = input.size();
    p.output_size = output.size();
    irp.user_buffer = output.data();
    if ((code & 3) == 3) {
        p.type3_input = input.data();
    } else {
        require((code & 3) != 0, "buffered IOCTL not supported");
        // Direct I/O: local storage is retained by the caller through completion.
        irp.system_buffer = input.data();
        if (!output.empty()) {
            auto va = reinterpret_cast<u64>(output.data());
            mdl.size = sizeof(Mdl);
            mdl.flags = 3; // MDL_MAPPED_TO_SYSTEM_VA | MDL_PAGES_LOCKED
            mdl.process = kernel().thread.process;
            mdl.mapped = output.data();
            mdl.offset = va & 4095;
            mdl.start = reinterpret_cast<void*>(va - mdl.offset);
            mdl.bytes = output.size();
            irp.mdl = &mdl;
        }
    }
    return dispatch();
}

NTSTATUS open_file(Device& d, FileObject& file, std::u16string_view name,
                   FileObject* related, u32 disposition, u32 access, u16 share) {
    file = {};
    file.type = 5;
    file.size = sizeof(file);
    file.name = unicode(name);
    file.device = &d;
    file.related = related;
    file.read = access & 1;
    file.write = !!(access & 6);
    file.remove = !!(access & 0x10000);
    file.shared_read = share & 1;
    file.shared_write = !!(share & 2);
    file.shared_delete = !!(share & 4);
    AccessState state{};
    state.original = state.remaining = access;
    SecurityContext security{nullptr, &state, access, 0};
    Request create(file, Create);
    auto& p = create.irp.current->parameters.create;
    p.security = &security;
    p.options = disposition << 24;
    p.share = share;
    auto s = create.dispatch();
    require(create.complete, "asynchronous CREATE requires a persistent access state");
    file.related = nullptr;
    if (ok(create.result.Status)) ++d.references;
    std::printf("CREATE %s status=%08x\n", narrow(std::u16string(name)).c_str(), s);
    return create.result.Status;
}
void close_file(FileObject& file) {
    auto* d = file.device;
    require(d && d->references, "closing unopened file");
    Request cleanup(file, Cleanup);
    require(cleanup.dispatch() == st::SUCCESS, "CLEANUP failed");
    file.flags |= 0x4000; // FO_CLEANUP_COMPLETE
    Request close(file, Close);
    require(close.dispatch() == st::SUCCESS, "CLOSE failed");
    --d->references;
    file.device = nullptr;
    std::printf("CLEANUP + CLOSE %s\n", narrow(read_ustr(reinterpret_cast<u64>(&file.name))).c_str());
}
} // namespace nt::driver
