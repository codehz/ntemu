#include "image.hpp"
#include "manifest.hpp"
#include "dpi.hpp"
#include "fs.hpp"
#include "log.hpp"
#include "sxs.hpp"
#include "vm.hpp"

#include <cstring>

namespace nt {
namespace {

// RT_MANIFEST, CREATEPROCESS_MANIFEST_RESOURCE_ID, first language.
std::string_view process_manifest(u64 base, const ImageInfo& img) {
    const u32 size = img.resource_size;
    if (!size || u64(img.resource_rva) + size > img.size_of_image ||
        !AddressSpace::get().readable(base + img.resource_rva, size)) return {};
    auto root = gp<u8>(base + img.resource_rva);
    auto get = [&](u32 offset) {
        u32 value;
        std::memcpy(&value, root + offset, sizeof(value));
        return value;
    };
    u32 offset = 0;
    for (u32 id : {24u, 1u, 0u}) {
        if (u64(offset) + 16 > size) return {};
        auto counts = get(offset + 12);
        u32 count = (counts >> 16) + (counts & 0xffff);
        offset += 16;
        if (count > (size - offset) / 8) return {};
        while (count && id && get(offset) != id) {
            --count;
            offset += 8;
        }
        if (!count) return {};
        u32 entry = get(offset + 4);
        if (bool(entry >> 31) != bool(id)) return {};
        offset = entry & 0x7fffffff;
    }
    if (u64(offset) + 16 > size) return {};
    u32 rva = get(offset), bytes = get(offset + 4);
    if (!bytes || bytes > 1024 * 1024 || u64(rva) + bytes > img.size_of_image ||
        !AddressSpace::get().readable(base + rva, bytes)) return {};
    return {gp<char>(base + rva), bytes};
}

}  // namespace

u64 process_activation_context(u64 base, const ImageInfo& img, std::u16string_view source) {
    std::vector<std::uint8_t> data;
    std::uint32_t dpi = 0;
    if (build_activation_data(process_manifest(base, img), source, {}, fs_root(), data, dpi) !=
        SxsStatus::ok)
        return 0;
    if (dpi) set_manifest_dpi(dpi);
    auto& vm = AddressSpace::get();
    u64 address = 0, size = data.size();
    if (!ok(vm.map_view(address, size, MEM_MAPPED, PAGE_READWRITE, -1, 0, false, {}))) return 0;
    std::memcpy(gp<void>(address), data.data(), data.size());
    u32 old;
    if (!ok(vm.protect(address, size, PAGE_READONLY, old))) {
        vm.unmap_view(address);
        return 0;
    }
    return address;
}

}  // namespace nt
