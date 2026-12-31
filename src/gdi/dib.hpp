#pragma once
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cstring>
#include "image.hpp"
#include "vm.hpp"

namespace nt {
// Image lists stack many icons in a single bitmap. Limit the backing
// store (64M pixels), not either axis to the size of a signed WORD.
constexpr bool valid_bitmap_size(i32 width, i64 height) {
    return width > 0 && height > 0 && width * height <= 67108864;
}

constexpr bool valid_dib_size(i32 width, i32 height) {
    return valid_bitmap_size(width, height < 0 ? -i64(height) : height);
}

struct BitmapInfoHeader {
    u32 size;
    i32 width, height;
    u16 planes, depth;
    u32 compression, bytes;
    i32 xppm, yppm;
    u32 used, important;
};
struct BitmapDescription {
    i32 type, width, height, stride;
    u16 planes, depth;
    u32 padding;
    u64 bits;
};
struct DibDescription {
    BitmapDescription bitmap;
    BitmapInfoHeader header;
    u32 masks[3], padding;
    u64 section;
    u32 offset, reserved;
};
static_assert(sizeof(BitmapInfoHeader) == 40 && sizeof(BitmapDescription) == 32 && sizeof(DibDescription) == 104);

// Session DIBs have no guest bits output. One host view covers all offsets
// in the section, including after the caller closes its section handle.
struct SessionView {
    u64 id, size;
    void* data;
    ~SessionView() { munmap(data, size); }
};

// Keep a separate host view so guest protection changes cannot invalidate
// the storage used by Cairo. The guest receives a normal NT mapped view.
struct DibStorage {
    DibDescription desc{};
    std::shared_ptr<SectionImage> backing;
    std::shared_ptr<SessionView> session;
    u64 base = 0, length = 0;
    void* mapping = MAP_FAILED;
    u32* pixels = nullptr;
    int stride = 0;

    ~DibStorage() {
        if (mapping != MAP_FAILED) munmap(mapping, length);
        if (base && AddressSpace::get().section_at(base) == backing) AddressSpace::get().unmap_view(base);
    }

    bool init(BitmapInfoHeader h, u64 section, u32 offset) {
        if (h.size < sizeof(h) || h.planes != 1 || h.depth != 32 || !valid_dib_size(h.width, h.height) ||
            (offset & 3) || (!section && offset)) return false;
        bool bottom_up = h.height > 0;
        if (!bottom_up) h.height = -h.height;
        h.bytes = h.width * h.height * 4;
        h.size = sizeof(h);
        if (section) {
            NTSTATUS status;
            backing = ref_as<SectionImage>(section, ObjType::Section, status);
            if (!backing || backing->image || backing->fd < 0 || u64(offset) + h.bytes > backing->size ||
                !(backing->prot & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE))) return false;
            struct stat info{};
            if (fstat(backing->fd, &info) || info.st_size < i64(offset) + h.bytes) return false;
        } else {
            backing = std::make_shared<SectionImage>();
            backing->owns_fd = true;
            backing->size = h.bytes;
            backing->attrs = SEC_COMMIT;
            backing->prot = PAGE_READWRITE;
            backing->fd = memfd_create("ntemu-dib", MFD_CLOEXEC | MFD_ALLOW_SEALING);
            if (backing->fd < 0 || ftruncate(backing->fd, h.bytes)) return false;
        }
        u64 aligned = align_down(offset, kPage), delta = offset - aligned;
        length = delta + h.bytes;
        mapping = mmap(nullptr, length, PROT_READ | PROT_WRITE, MAP_SHARED, backing->fd, aligned);
        if (mapping == MAP_FAILED) return false;
        if (!ok(AddressSpace::get().map_view(base, length, MEM_MAPPED, PAGE_READWRITE,
                                             backing->fd, aligned, true, backing))) return false;
        desc.bitmap = {0, h.width, h.height, h.width * 4, 1, 32, 0, base + delta};
        desc.header = h;
        desc.section = section;
        desc.offset = offset;
        pixels = reinterpret_cast<u32*>(static_cast<u8*>(mapping) + delta);
        stride = h.width;
        if (bottom_up) {
            pixels += (h.height - 1) * stride;
            stride = -stride;
        }
        return true;
    }
};
}  // namespace nt
