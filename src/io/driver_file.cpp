#include "driver_file.hpp"
#include "file_completion.hpp"
#include "file_handle.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#include <cerrno>
#include <poll.h>

namespace nt {
namespace {
using DOp = driver_io::Op;

proto::BufOut header(DOp op, u64 device, u64 file) {
    proto::BufOut q;
    q.w32(static_cast<u32>(op));
    q.w64(device);
    q.w64(file);
    return q;
}
} // namespace

NTSTATUS DriverRequest::start(const File& file) {
    auto& f = static_cast<const DriverFile&>(file);
    auto q = header(op, f.device, f.id);
    q.w32(code);
    q.w32(input_size);
    q.w32(output_size);
    driver_io::Fd data;
    if (!driver_io::capture(q.b, data, {gp<const u8>(input), input_size}, {gp<const u8>(output), output_size}))
        return st::INSUFFICIENT_RESOURCES;
    return client().driver_request(q, data.value, &notify.value, &id);
}

NTSTATUS DriverRequest::finish(u64& info) {
    driver_io::Completion reply;
    auto& r = reply.result;
    if (driver_io::receive_result(notify.value, reply) != driver_io::Progress::Done ||
        r.id != id || r.output_size != output_size) return st::PIPE_DISCONNECTED;
    // The caller may have modified the untouched tail while the IRP was
    // pending. Only publish the actual completed prefix, never the snapshot.
    if ((r.status >> 30) != 3 && r.information && op != DOp::Create) {
        if (op == DOp::Write) {
            if (r.information > input_size) return st::UNSUCCESSFUL;
        } else if (output_size) {
            if (r.information > output_size) return st::UNSUCCESSFUL;
            if (!AddressSpace::get().writable(output, r.information)) return st::ACCESS_VIOLATION;
            auto dst = gp<void>(output);
            if (reply.output.fd.value < 0) std::memcpy(dst, reply.output.bytes.data(), r.information);
            else if (::pread(reply.output.fd.value, dst, r.information, 0) != ssize_t(r.information))
                return st::UNSUCCESSFUL;
        }
    }
    info = r.information;
    return r.status;
}

void DriverRequest::cancel() {
    if (id) client().driver_request(header(DOp::Cancel, 0, id));
}

NTSTATUS DriverRequest::wait(u64& info) {
    pollfd p{notify.value, POLLIN, 0};
    int n;
    do n = ::poll(&p, 1, -1); while (n < 0 && errno == EINTR && !thread_terminating());
    if (n > 0) return finish(info);
    cancel();
    return st::THREAD_IS_TERMINATING;
}

NTSTATUS open_driver_file(u64 attrs, const std::u16string& device, u32& access, u32 options, u32 disposition,
                          u32 share, u64 ea, u32 ea_size, std::shared_ptr<File>& file, u64& info) {
    auto& oa = *gp<const ObjectAttributes>(attrs);
    auto f = std::make_shared<DriverFile>();
    std::u16string name;
    if (oa.RootDirectory) {
        NTSTATUS s;
        auto root = file_of(oa.RootDirectory, s);
        if (!root) return s;
        if (root->dev != File::Dev::Driver) return st::OBJECT_TYPE_MISMATCH;
        auto& parent = static_cast<const DriverFile&>(*root);
        f->device = parent.device;
        f->id = parent.id;
        name = read_ustr(oa.ObjectName);
    } else {
        // DOS GLOBALROOT and direct NT names resolve to the same device.
        // Preserve the original case of everything below the matched prefix.
        u32 prefix;
        auto s = client().driver_resolve(device, f->device, prefix);
        if (!ok(s)) return s;
        name = device.substr(prefix);
    }
    if (share > 7 || disposition > 5 || options >> 24 || name.size() > 0x7fff ||
        ea_size > driver_io::MaxTransfer - sizeof(driver_io::Open) - name.size() * 2) return st::INVALID_PARAMETER;
    if (ea_size && !AddressSpace::get().readable(ea, ea_size)) return st::ACCESS_VIOLATION;
    if (!duplicate_access(ObjType::File, 0x1f01ff, access)) return st::ACCESS_DENIED;
    driver_io::Open open{access, disposition, u16(share), u16(name.size() * 2)};
    proto::BufOut input;
    input.b.reserve(sizeof(open) + open.name_bytes + ea_size);
    input.raw(&open, sizeof(open));
    input.raw(name.data(), open.name_bytes);
    if (ea_size) input.raw(gp<const void>(ea), ea_size);
    DriverRequest request{DOp::Create, options, reinterpret_cast<u64>(input.b.data()), 0, u32(input.b.size()), 0, 0, {}};
    auto s = request.start(*f);
    if (!ok(s)) return s;
    s = request.wait(info);
    if (!ok(s)) return s;
    f->id = request.id;
    f->access = access;
    file = std::move(f);
    return s;
}

void close_driver_file(const File& file) {
    auto& f = static_cast<const DriverFile&>(file);
    client().driver_request(header(DOp::Close, f.device, f.id));
}

NTSTATUS driver_io_call(Call& c, const std::shared_ptr<File>& f, u32 granted, DOp op) {
    DriverRequest request{op, 0, 0, 0, 0, 0, 0, {}};
    if (op == DOp::Control) {
        request.code = c.arg32(5);
        request.input = c.arg(6);
        request.input_size = c.arg32(7);
        request.output = c.arg(8);
        request.output_size = c.arg32(9);
    } else if (op == DOp::Write) {
        request.input = c.arg(5);
        request.input_size = c.arg32(6);
    } else {
        request.output = c.arg(5);
        request.output_size = c.arg32(6);
    }
    u32 required = op == DOp::Read ? 1 : op == DOp::Write ? 2 : (request.code >> 14) & 3;
    if (required & ~granted) return st::ACCESS_DENIED;
    if (request.input_size > driver_io::MaxTransfer || request.output_size > driver_io::MaxTransfer)
        return st::INVALID_PARAMETER;
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(4), sizeof(IoStatusBlock)) ||
        (request.input_size && !vm.readable(request.input, request.input_size)) ||
        (request.output_size && !vm.writable(request.output, request.output_size))) return st::ACCESS_VIOLATION;
    if (!file_is_sync(*f)) return submit_driver(c, f, std::move(request));
    std::lock_guard lock(static_cast<DriverFile&>(*f).sync);
    auto s = request.start(*f);
    if (!ok(s)) return s;
    u64 info = 0;
    s = request.wait(info);
    complete_io(f, c.arg(1), c.arg(2), c.arg(3), c.arg(4), s, info, false);
    return s;
}
} // namespace nt
