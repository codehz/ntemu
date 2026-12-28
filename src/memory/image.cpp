#include "image.hpp"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "log.hpp"
#include "vm.hpp"
#include "object.hpp"

namespace nt {

SectionImage::~SectionImage() {
    if (fd >= 0 && owns_fd) ::close(fd);
}

template <typename T>
static T rd(const u8* p) {
    T v;
    std::memcpy(&v, p, sizeof(T));
    return v;
}

static bool full_pread(int fd, void* dst, size_t len, off_t off) {
    auto* p = static_cast<u8*>(dst);
    while (len) {
        ssize_t n = pread(fd, p, len, off);
        if (n <= 0) return false;
        p += n;
        len -= static_cast<size_t>(n);
        off += n;
    }
    return true;
}

NTSTATUS read_image_info(int fd, ImageInfo& out) {
    u8 hdr[4096];
    ssize_t n = pread(fd, hdr, sizeof(hdr), 0);
    if (n < 0x40 || hdr[0] != 'M' || hdr[1] != 'Z') return 0xC000012F;
    u32 lfanew = rd<u32>(hdr + 0x3C);
    if (lfanew + 0x18 + 0x70 > static_cast<u64>(n) || rd<u32>(hdr + lfanew) != 0x4550) return st::INVALID_IMAGE_FORMAT;
    const u8* fh = hdr + lfanew + 4;
    const u8* oh = fh + 20;
    out.machine = rd<u16>(fh + 0);
    u16 nsec = rd<u16>(fh + 2);
    u16 opt_size = rd<u16>(fh + 16);
    out.characteristics = rd<u16>(fh + 18);
    const u16 magic = rd<u16>(oh);
    if (magic != 0x20B) return st::INVALID_IMAGE_FORMAT;  // x64 only
    out.entry_rva = rd<u32>(oh + 0x10);
    out.image_base = rd<u64>(oh + 0x18);
    out.os_major = rd<u16>(oh + 0x28);
    out.os_minor = rd<u16>(oh + 0x2A);
    out.subsystem_major = rd<u16>(oh + 0x30);
    out.subsystem_minor = rd<u16>(oh + 0x32);
    out.size_of_image = rd<u32>(oh + 0x38);
    out.size_of_headers = rd<u32>(oh + 0x3C);
    out.checksum = rd<u32>(oh + 0x40);
    out.subsystem = rd<u16>(oh + 0x44);
    out.dll_characteristics = rd<u16>(oh + 0x46);
    out.stack_reserve = rd<u64>(oh + 0x48);
    out.stack_commit = rd<u64>(oh + 0x50);
    out.loader_flags = rd<u32>(oh + 0x68);
    const u8* dirs = oh + 0x70;
    const u32 ndirs = rd<u32>(dirs - 4);
    auto dir = [&](u32 i) { return i < ndirs && dirs + 8 * i + 8 <= hdr + n ? rd<u32>(dirs + 8 * i) : 0u; };
    out.resource_rva = dir(2);
    out.resource_size = out.resource_rva ? rd<u32>(dirs + 2 * 8 + 4) : 0;
    out.reloc_rva = dir(5);
    out.reloc_size = out.reloc_rva ? rd<u32>(dirs + 5 * 8 + 4) : 0;
    const u8* sh = oh + opt_size;
    if (sh + nsec * 40 > hdr + n) return st::INVALID_IMAGE_FORMAT;
    out.sections.clear();
    out.contains_code = false;
    for (u16 i = 0; i < nsec; ++i, sh += 40) {
        ImageInfo::Sec s{};
        std::memcpy(s.name, sh, 8);
        s.vsize = rd<u32>(sh + 8);
        s.va = rd<u32>(sh + 12);
        s.raw_size = rd<u32>(sh + 16);
        s.raw_off = rd<u32>(sh + 20);
        s.chars = rd<u32>(sh + 36);
        if (s.chars & 0x20) out.contains_code = true;
        out.sections.push_back(s);
    }
    if (!out.size_of_image || out.size_of_headers > out.size_of_image) return st::INVALID_IMAGE_FORMAT;
    struct stat sb;
    out.file_size = fstat(fd, &sb) == 0 ? static_cast<u32>(sb.st_size) : 0;
    return st::SUCCESS;
}

static u32 section_protection(u32 chars) {
    bool x = chars & 0x20000000, w = chars & 0x80000000;
    if (x) return w ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ;
    if (w) return PAGE_READWRITE;
    return PAGE_READONLY;
}

template <class F>
static void relocate(u8* image, const ImageInfo& img, u64 delta, F&& before) {
    if (!img.reloc_rva || !img.reloc_size || u64{img.reloc_rva} + img.reloc_size > img.size_of_image) return;
    const u8 *p = image + img.reloc_rva, *end = p + img.reloc_size;
    while (p + 8 <= end) {
        const u32 page = rd<u32>(p), block = rd<u32>(p + 4);
        if (block < 8 || p + block > end) break;
        if (page < img.size_of_image) before(page);
        for (const u8* e = p + 8; e + 2 <= p + block; e += 2) {
            const u16 v = rd<u16>(e);
            const u32 rva = page + (v & 0xFFF);
            if (u64{rva} + 8 > img.size_of_image) continue;
            u8* at = image + rva;
            switch (v >> 12) {
                case 0: break;
                case 3: {
                    u32 x = rd<u32>(at) + static_cast<u32>(delta);
                    std::memcpy(at, &x, 4);
                    break;
                }
                case 10: {
                    u64 x = rd<u64>(at) + delta;
                    std::memcpy(at, &x, 8);
                    break;
                }
                default: LOG_WARN("[image] unsupported relocation type %u", v >> 12);
            }
        }
        p += block;
    }
}

static void write_base(u8* image, u64 base) {
    u8* oh = image + rd<u32>(image + 0x3C) + 24;
    std::memcpy(oh + 0x18, &base, 8);
}

static bool lay_out(const SectionImage& sec, u8* image, u64 base) {
    const ImageInfo& img = sec.img;
    if (!full_pread(sec.fd, image, std::min<u32>(img.size_of_headers, img.file_size), 0)) return false;
    for (auto& sc : img.sections) {
        u32 raw = std::min<u32>(sc.raw_size, sc.vsize ? static_cast<u32>(align_up(sc.vsize, 0x200)) : sc.raw_size);
        raw = std::min<u32>(raw, img.size_of_image - std::min(sc.va, img.size_of_image));
        if (raw && sc.raw_off && !full_pread(sec.fd, image + sc.va, raw, sc.raw_off)) return false;
    }
    if (base != img.image_base) {
        relocate(image, img, base - img.image_base, [](u32) {});
        write_base(image, base);
    }
    return true;
}

static void protect_section(u64 at, const ImageInfo& img, const ImageInfo::Sec& sc, u32 prot) {
    u64 sb = at + align_down(sc.va, kPage);
    u64 ss = align_up(at + sc.va + std::max(sc.vsize, sc.raw_size), kPage) - sb;
    u32 old;
    if (sb + ss > at + img.size_of_image) ss = at + img.size_of_image - sb;
    if (sb < at + img.size_of_image && ss) AddressSpace::get().protect(sb, ss, prot, old);
}

NTSTATUS map_image(const std::shared_ptr<SectionImage>& sec, u64& base) {
    const ImageInfo& img = sec->img;
    auto& as = AddressSpace::get();
    u64 at = base ? base : (sec->mapped_base ? sec->mapped_base : img.image_base);
    NTSTATUS s = as.map_view(at, img.size_of_image, MEM_IMAGE, PAGE_READWRITE, -1, 0, false, sec);
    if (!nt::ok(s)) {
        if (base) return s;
        if (!img.reloc_rva && !(img.dll_characteristics & 0x40)) return st::CONFLICTING_ADDRESSES;
        at = 0;
        s = as.map_view(at, img.size_of_image, MEM_IMAGE, PAGE_READWRITE, -1, 0, false, sec);
        if (!nt::ok(s)) return s;
    }
    if (!lay_out(*sec, gp<u8>(at), at)) {
        as.unmap_view(at);
        return st::INVALID_IMAGE_FORMAT;
    }
    u64 hb = at, hs = align_up(img.size_of_headers, kPage);
    u32 old;
    as.protect(hb, hs, PAGE_READONLY, old);
    for (auto& sc : img.sections) protect_section(at, img, sc, section_protection(sc.chars));
    sec->mapped_base = at;
    base = at;
    return st::SUCCESS;
}

SectionImageInformation image_information(const ImageInfo& img) {
    SectionImageInformation i{};
    i.TransferAddress = img.image_base + img.entry_rva;
    i.MaximumStackSize = img.stack_reserve;
    i.CommittedStackSize = img.stack_commit;
    i.SubSystemType = img.subsystem;
    i.SubSystemMinorVersion = img.subsystem_minor;
    i.SubSystemMajorVersion = img.subsystem_major;
    i.MinorOperatingSystemVersion = img.os_minor;
    i.MajorOperatingSystemVersion = img.os_major;
    i.ImageCharacteristics = img.characteristics;
    i.DllCharacteristics = img.dll_characteristics;
    i.Machine = img.machine;
    i.ImageContainsCode = img.contains_code;
    i.ImageFlags = 0;
    i.LoaderFlags = img.loader_flags;
    i.ImageFileSize = img.file_size;
    i.CheckSum = img.checksum;
    return i;
}

void pe_exports(u64 base, const std::function<void(const char*, u64)>& fn) {
    u32 lfanew = *gp<u32>(base + 0x3C);
    u64 oh = base + lfanew + 24;
    u32 rva = *gp<u32>(oh + 0x70), size = *gp<u32>(oh + 0x74);
    if (!rva || !size) return;
    u64 ed = base + rva;
    u32 nnames = *gp<u32>(ed + 0x18);
    u64 funcs = base + *gp<u32>(ed + 0x1C);
    u64 names = base + *gp<u32>(ed + 0x20);
    u64 ords = base + *gp<u32>(ed + 0x24);
    for (u32 i = 0; i < nnames; ++i) {
        const char* name = gp<const char>(base + *gp<u32>(names + 4 * i));
        u16 ord = *gp<u16>(ords + 2 * i);
        u32 frva = *gp<u32>(funcs + 4 * ord);
        if (frva >= rva && frva < rva + size) continue;
        fn(name, base + frva);
    }
}

u64 pe_export(u64 base, const char* want) {
    u64 found = 0;
    pe_exports(base, [&](const char* name, u64 va) {
        if (!found && std::strcmp(name, want) == 0) found = va;
    });
    return found;
}

std::vector<u8> pe_section_bytes(const std::string& host_path, const char* name) {
    int fd = ::open(host_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    ImageInfo img;
    std::vector<u8> out;
    if (nt::ok(read_image_info(fd, img))) {
        for (auto& s : img.sections) {
            if (std::strncmp(s.name, name, 8) == 0) {
                out.resize(std::max(s.vsize, s.raw_size));
                full_pread(fd, out.data(), std::min<u32>(s.raw_size, out.size()), s.raw_off);
                break;
            }
        }
    }
    ::close(fd);
    return out;
}

}  // namespace nt
