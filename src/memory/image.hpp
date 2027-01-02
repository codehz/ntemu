#pragma once
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "nt.hpp"
#include "object.hpp"
namespace nt {

struct Object;

constexpr u16 IMAGE_FILE_MACHINE_AMD64 = 0x8664;
constexpr u16 IMAGE_FILE_DLL = 0x2000;
constexpr u16 IMAGE_SUBSYSTEM_WINDOWS_CUI = 3;

struct ImageInfo {
    u16 machine = 0;
    u16 characteristics = 0;
    u64 image_base = 0;
    u32 size_of_image = 0;
    u32 size_of_headers = 0;
    u32 entry_rva = 0;
    u16 subsystem = 0;
    u16 dll_characteristics = 0;
    u16 subsystem_major = 0, subsystem_minor = 0;
    u16 os_major = 0, os_minor = 0;
    u64 stack_reserve = 0, stack_commit = 0;
    u32 loader_flags = 0;
    u32 checksum = 0;
    u32 file_size = 0;
    bool contains_code = false;
    u32 base_offset = 0, section_alignment = 0;
    u32 import_rva = 0, import_size = 0;
    u32 config_rva = 0, config_size = 0;
    u32 delay_import_rva = 0;
    u32 reloc_rva = 0, reloc_size = 0;
    u32 resource_rva = 0, resource_size = 0;
    struct Sec {
        char name[9];
        u32 va, vsize, raw_off, raw_size, chars;
    };
    std::vector<Sec> sections;
};

// SECTION_IMAGE_INFORMATION
struct SectionImageInformation {
    u64 TransferAddress;
    u32 ZeroBits;
    u32 pad;
    u64 MaximumStackSize;
    u64 CommittedStackSize;
    u32 SubSystemType;
    u16 SubSystemMinorVersion;
    u16 SubSystemMajorVersion;
    u16 MinorOperatingSystemVersion;
    u16 MajorOperatingSystemVersion;
    u16 ImageCharacteristics;
    u16 DllCharacteristics;
    u16 Machine;
    u8 ImageContainsCode;
    u8 ImageFlags;
    u32 LoaderFlags;
    u32 ImageFileSize;
    u32 CheckSum;
};
static_assert(sizeof(SectionImageInformation) == 0x40);

// What kind of object a struct Section is: an image (PE file), or a data section.
struct SectionImage : Object {
    SectionImage() : Object(ObjType::Section) {}
    bool image = false;
    u64 size = 0;
    u32 prot = 0;
    u32 attrs = 0;
    int fd = -1;
    bool owns_fd = false;
    std::string host_path;
    std::u16string nt_path;
    ImageInfo img;
    u64 mapped_base = 0;  // for images: where it was last mapped (preferred base hint)
    virtual ~SectionImage();
};

NTSTATUS read_image_info(int fd, ImageInfo& out);
// Caller supplies a zeroed writable SizeOfImage mapping. Strict mode requires
// valid, supported relocations when not at the preferred address.
bool layout_image(int fd, const ImageInfo& img, u8* image, bool strict);
// Maps an image section. base is in-out (0 = preferred base, then anywhere).
NTSTATUS map_image(const std::shared_ptr<SectionImage>& sec, u64& base);
SectionImageInformation image_information(const ImageInfo& img);

u64 pe_export(u64 base, const char* name);
void pe_exports(u64 base, const std::function<void(const char* name, u64 va)>& fn);
std::vector<u8> pe_section_bytes(const std::string& host_path, const char* section);

}  // namespace nt
