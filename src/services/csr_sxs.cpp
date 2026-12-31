#include "csr.hpp"
#include "image.hpp"
#include "kernel_client.hpp"
#include "object.hpp"
#include "vm.hpp"
#include <sys/mman.h>
#include <unistd.h>
#include <cstring>

namespace nt {
using namespace csr_layout;

// On success the caller holds one object reference until Request captures it.
NTSTATUS csr_sxs_input(Ipc& io) {
    if (io.data.size() < msg::Data + sizeof(SxsRequest)) return st::SUCCESS;
    SxsRequest request;
    std::memcpy(&request, io.data.data() + msg::Data, sizeof(request));
    auto& vm = AddressSpace::get();
    if (!vm.writable(request.output, sizeof(u64))) return st::ACCESS_VIOLATION;
    auto& input = request.manifest;
    if (!input.size || input.size > 0x800000) return st::SUCCESS;
    if (input.kind == 3 && input.format == 0x101) {
        NTSTATUS s;
        auto sec = ref_as<SectionImage>(input.section, ObjType::Section, s);
        if (!sec) return s;
        if (sec->image || sec->fd < 0 || input.address || input.size > sec->size) return st::INVALID_PARAMETER;
        s = client().acquire_object(sec->server_obj);
        if (!ok(s)) return s;
        io.view = sec->server_obj;
    } else if ((input.kind == 1 && input.format == 0x101) || (input.kind == 2 && input.format == 0x301)) {
        if (!vm.readable(input.address, input.size)) return st::ACCESS_VIOLATION;
        auto section = csr_blob({gp<const u8>(input.address), input.size});
        if (!section) return st::INSUFFICIENT_RESOURCES;
        io.view = section;
    }
    if (io.view) io.size = input.size;
    return st::SUCCESS;
}

NTSTATUS csr_sxs_output(Ipc& io) {
    if (!io.view || io.data.size() < msg::Data + sizeof(SxsRequest)) return st::INVALID_PARAMETER;
    SxsRequest request;
    std::memcpy(&request, io.data.data() + msg::Data, sizeof(request));
    auto& vm = AddressSpace::get();
    if (!vm.writable(request.output, sizeof(u64))) return st::ACCESS_VIOLATION;
    NTSTATUS s;
    auto sec = ref_as<SectionImage>(io.view, ObjType::Section, s);
    if (!sec) return s;
    if (sec->image || sec->fd < 0 || !io.size || io.size > sec->size) return st::INVALID_PARAMETER;
    u64 base = 0;
    s = vm.map_view(base, io.size, MEM_MAPPED, PAGE_READONLY, sec->fd, 0, true, sec);
    if (ok(s)) std::memcpy(gp<void>(request.output), &base, sizeof(base));
    return s;
}
} // namespace nt
