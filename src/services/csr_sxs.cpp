#include "csr.hpp"
#include "image.hpp"
#include "manifest.hpp"
#include "object.hpp"
#include "vm.hpp"
#include <unistd.h>
#include <cerrno>
#include <cstring>

namespace nt {
using namespace csr_layout;

namespace {
// Win11 x64 kernel32!CreateActCtxWWorker: RVA 22e84 captures five strings
// and sends 0x1f8 bytes. The result is indirect, not in the reply payload.
struct SxsInput {
    u16 format;
    u8 kind;
    u8 reserved[5];
    UnicodeString path;
    u64 file, section, address, size;
};
static_assert(sizeof(SxsInput) == 0x38);

struct SxsRequest {
    u32 flags;
    u16 architecture, reserved;
    UnicodeString languages;
    SxsInput manifest, config;
    UnicodeString directory, application;
    u64 reserved2, resource, output;
};
static_assert(offsetof(SxsRequest, manifest) == 0x18);
static_assert(offsetof(SxsRequest, directory) == 0x88);
static_assert(offsetof(SxsRequest, output) == 0xb8);

NTSTATUS sxs_path(const UnicodeString& s, std::u16string_view& path) {
    if ((s.Length & 1) || s.Length > s.MaximumLength) return st::INVALID_PARAMETER;
    if (!s.Length) return st::SUCCESS;
    if ((s.Buffer & 1) || !AddressSpace::get().readable(s.Buffer, s.Length)) return st::ACCESS_VIOLATION;
    path = {gp<const char16_t>(s.Buffer), s.Length / sizeof(char16_t)};
    return path.find(u'\0') == path.npos ? st::SUCCESS : st::INVALID_PARAMETER;
}

}  // namespace

NTSTATUS sxs_create(u64 data, u16 total, u64 delta) {
    if (total < msg::Data + sizeof(SxsRequest)) return st::INFO_LENGTH_MISMATCH;
    SxsRequest request;
    std::memcpy(&request, gp<void>(data), sizeof(request));
    request.manifest.path.Buffer += delta;
    request.directory.Buffer += delta;
    auto& vm = AddressSpace::get();
    if (!vm.writable(request.output, sizeof(u64))) return st::ACCESS_VIOLATION;

    const auto& input = request.manifest;
    if (!input.kind) return 0xc000008b;  // STATUS_RESOURCE_NAME_NOT_FOUND
    if (input.size > 0x800000) return 0xc0150022;  // kernel32's 8 MiB limit
    std::u16string_view source, directory;
    NTSTATUS s = sxs_path(input.path, source);
    if (!ok(s)) return s;
    s = sxs_path(request.directory, directory);
    if (!ok(s)) return s;

    std::string bytes;
    std::string_view xml;
    if ((input.kind == 1 && input.format == 0x101) || (input.kind == 2 && input.format == 0x301)) {
        // LdrResSearchResource and supplied in-memory manifests use a VA, not an RVA.
        if (!vm.readable(input.address, input.size)) return st::ACCESS_VIOLATION;
        xml = {gp<const char>(input.address), input.size};
    } else if (input.kind == 3 && input.format == 0x101) {
        // External manifest: the client retains both handles. Read the data
        // section without reopening the path or changing the file position.
        auto section = ref_as<SectionImage>(input.section, ObjType::Section, s);
        if (!section) return s;
        if (section->image || section->fd < 0 || input.address || input.size > section->size)
            return st::INVALID_PARAMETER;
        bytes.resize(input.size);
        for (size_t pos = 0; pos < bytes.size();) {
            ssize_t n = ::pread(section->fd, bytes.data() + pos, bytes.size() - pos, pos);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return st::UNSUCCESSFUL;
            pos += n;
        }
        xml = bytes;
    } else {
        return st::INVALID_PARAMETER;
    }

    // kernel32's RtlCreateActivationContext callback unmaps this view on
    // release. Never substitute the process activation context here.
    u64 context = build_activation_context(xml, source, directory);
    if (!context) return 0xc0150002;  // STATUS_SXS_CANT_GEN_ACTCTX
    std::memcpy(gp<void>(request.output), &context, sizeof(context));
    return st::SUCCESS;
}

}  // namespace nt
