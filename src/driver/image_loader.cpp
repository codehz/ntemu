#include "image_loader.hpp"

#include <fcntl.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <utility>
#include <vector>

#include "image.hpp"

namespace nt::driver {
namespace {

using Resolver = u64 (*)(std::string_view);
constexpr u32 execute = 1u << 29, readable = 1u << 30, writable = 1u << 31;

struct File {
    int fd;
    ~File() { close(fd); }
};

// Slots belong to live mappings, not to the most recently loaded driver.
std::array<std::string, 512> missing_names;

[[noreturn]] void unsupported(size_t slot) {
    std::fprintf(stderr, "driver: unsupported import ntoskrnl.exe!%s\n", missing_names[slot].c_str());
    std::abort();
}

template <size_t I>
[[noreturn]] void __attribute__((ms_abi)) missing() {
    unsupported(I);
}

constexpr auto targets = []<size_t... I>(std::index_sequence<I...>) {
    return std::array<decltype(&missing<0>), sizeof...(I)>{&missing<I>...};
}(std::make_index_sequence<missing_names.size()>{});

template <typename T>
T read_field(const u8* at) {
    T value;
    std::memcpy(&value, at, sizeof(value));
    return value;
}

u32 extent(const ImageInfo::Sec& s) {
    return s.vsize ? s.vsize : s.raw_size;
}

void validate(const ImageInfo& img) {
    if (img.machine != IMAGE_FILE_MACHINE_AMD64 || img.subsystem != 1 || !(img.characteristics & 2))
        throw std::runtime_error("driver: expected a native AMD64 executable image");
    if (img.delay_import_rva) throw std::runtime_error("driver: delay imports not supported");
    if (!std::has_single_bit(img.section_alignment) || img.section_alignment < kPage ||
        img.size_of_image % img.section_alignment || img.size_of_image > 0x80000000u ||
        img.image_base > UINT64_MAX - img.size_of_image)
        throw std::runtime_error("driver: invalid image size or alignment");

    u64 end = img.size_of_headers;
    for (const auto& s : img.sections) {
        if (s.va < end || s.va % img.section_alignment || !extent(s) ||
            (s.raw_size && (s.raw_off < img.size_of_headers || u64{s.raw_off} + s.raw_size > img.file_size)))
            throw std::runtime_error("driver: invalid section layout");
        end = u64{s.va} + std::max(s.vsize, s.raw_size);
        if (end > img.size_of_image) throw std::runtime_error("driver: section exceeds image");
    }
    if (align_up(end, img.section_alignment) != img.size_of_image)
        throw std::runtime_error("driver: inconsistent SizeOfImage");
}

u64 new_cookie() {
    u64 cookie;
    do {
        ssize_t n;
        do {
            n = getrandom(&cookie, sizeof(cookie), 0);
        } while (n < 0 && errno == EINTR);
        if (n != sizeof(cookie)) throw std::runtime_error("driver: getrandom failed");
        cookie &= 0xffffffffffffULL;
    } while (!cookie || cookie == 0x2b992ddfa232ULL);
    return cookie;
}

}  // namespace

struct Image::Mapping {
    ImageInfo img;
    u8* data = nullptr;
    std::vector<size_t> slots;

    ~Mapping() {
        if (data) munmap(data, img.size_of_image);
        for (size_t i : slots) missing_names[i].clear();
    }

    u64 bind_missing(std::string_view name) {
        for (size_t i = 0; i < targets.size(); ++i) {
            if (!missing_names[i].empty()) continue;
            slots.push_back(i);
            missing_names[i] = name;
            return reinterpret_cast<u64>(targets[i]);
        }
        throw std::runtime_error("driver: no fail-fast slot for " + std::string(name));
    }

    const ImageInfo::Sec* section(u64 rva) const {
        for (const auto& s : img.sections)
            if (rva >= s.va && rva - s.va < extent(s)) return &s;
        return nullptr;
    }

    u8* range(u64 rva, u64 length, u32 flags = 0) const {
        auto* s = section(rva);
        if (!s || length > extent(*s) - (rva - s->va) || (s->chars & flags) != flags)
            throw std::runtime_error("driver: invalid PE range");
        return data + rva;
    }

    std::string_view string_at(u64 rva) const {
        auto* s = section(rva);
        if (!s) throw std::runtime_error("driver: invalid import name RVA");
        auto* name = reinterpret_cast<const char*>(data + rva);
        size_t limit = extent(*s) - (rva - s->va);
        size_t length = strnlen(name, limit);
        if (!length || length == limit) throw std::runtime_error("driver: invalid import string");
        return {name, length};
    }

    void imports(Resolver resolve) {
        if (!img.import_rva && !img.import_size) return;
        const u8* desc = range(img.import_rva, img.import_size);
        const u8* end = desc + img.import_size;
        for (; end - desc >= 20; desc += 20) {
            if (std::all_of(desc, desc + 20, [](u8 b) { return !b; })) return;
            auto dll = string_at(read_field<u32>(desc + 12));
            if (strcasecmp(dll.data(), "ntoskrnl.exe"))
                throw std::runtime_error("driver: unsupported module " + std::string(dll));
            u64 lookup = read_field<u32>(desc), iat = read_field<u32>(desc + 16);
            if (!lookup) lookup = iat;
            for (;; lookup += 8, iat += 8) {
                const u64 thunk = read_field<u64>(range(lookup, 8));
                u8* dest = range(iat, 8, readable);
                if (!thunk) break;
                std::string ordinal;
                std::string_view name;
                if (thunk >> 63) {
                    if (thunk & 0x7fffffffffff0000ULL) throw std::runtime_error("driver: invalid ordinal");
                    ordinal = "#" + std::to_string(static_cast<u16>(thunk));
                    name = ordinal;
                } else {
                    range(thunk, 3);  // IMAGE_IMPORT_BY_NAME includes a two-byte hint
                    name = string_at(thunk + 2);
                }
                u64 address = resolve(name);
                if (!address) address = bind_missing(name);
                std::memcpy(dest, &address, sizeof(address));
            }
        }
        throw std::runtime_error("driver: unterminated import directory");
    }

    void init_cookie() {
        if (!img.config_rva && !img.config_size) return;
        if (img.config_size < 4) throw std::runtime_error("driver: truncated load config");
        const u8* config = range(img.config_rva, img.config_size);
        const u32 size = read_field<u32>(config);
        if (size < 4 || size > img.config_size) throw std::runtime_error("driver: invalid load config size");
        if (size < 0x60) return;
        // IMAGE_LOAD_CONFIG_DIRECTORY64.SecurityCookie is a relocated VA.
        const u64 va = read_field<u64>(config + 0x58);
        if (!va) return;
        u8* at = range(va - reinterpret_cast<u64>(data), 8, writable);
        const u64 cookie = new_cookie();
        std::memcpy(at, &cookie, sizeof(cookie));
    }

    void protect() {
        auto apply = [&](u32 offset, u32 length, int prot) {
            if (mprotect(data + offset, length, prot)) throw std::runtime_error("driver: mprotect failed");
        };
        apply(0, img.size_of_image, PROT_NONE);
        apply(0, img.size_of_headers, PROT_READ);
        for (const auto& s : img.sections) {
            int prot = PROT_NONE;
            if (s.chars & readable) prot |= PROT_READ;
            if (s.chars & writable) prot |= PROT_WRITE;
            if (s.chars & execute) prot |= PROT_EXEC;
            apply(s.va, extent(s), prot);
        }
    }
};

Image::Image() = default;
Image::~Image() = default;

void Image::load(const char* path, Resolver resolve) {
    if (!path || !resolve) throw std::runtime_error("driver: missing path or resolver");
    File file{open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK)};
    if (file.fd < 0) throw std::runtime_error(std::string("driver: cannot open ") + path);
    struct stat sb;
    if (fstat(file.fd, &sb) || !S_ISREG(sb.st_mode)) throw std::runtime_error("driver: expected a regular file");
    auto next = std::make_unique<Mapping>();
    auto& img = next->img;
    if (!ok(read_image_info(file.fd, img))) throw std::runtime_error("driver: invalid PE32+ headers");
    validate(img);
    auto* entry_section = next->section(img.entry_rva);
    if (!entry_section || !(entry_section->chars & execute)) throw std::runtime_error("driver: invalid entry point");
    void* hint = img.reloc_rva ? nullptr : reinterpret_cast<void*>(img.image_base);
    void* mem = mmap(hint, img.size_of_image, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) throw std::runtime_error("driver: mmap failed");
    next->data = static_cast<u8*>(mem);
    if (img.reloc_rva || img.reloc_size) next->range(img.reloc_rva, img.reloc_size);
    if (!layout_image(file.fd, img, next->data, true)) throw std::runtime_error("driver: cannot lay out or relocate PE");
    next->imports(resolve);
    next->init_cookie();
    next->protect();
    mapping_ = std::move(next);
}

u64 Image::base() const { return mapping_ ? reinterpret_cast<u64>(mapping_->data) : 0; }
u32 Image::size() const { return mapping_ ? mapping_->img.size_of_image : 0; }
u64 Image::entry() const { return mapping_ ? base() + mapping_->img.entry_rva : 0; }

bool Image::executable(u64 address) const {
    auto* s = mapping_ ? mapping_->section(address - base()) : nullptr;
    return s && (s->chars & execute);
}

}  // namespace nt::driver
