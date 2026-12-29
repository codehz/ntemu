// Section objects: images and mapped files. Section metadata and backing fds live in
// the kernel server; clients map their local views from a received fd.
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <mutex>

#include "boot.hpp"
#include "console.hpp"
#include "fs.hpp"
#include "io/file_handle.hpp"
#include "image.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"
#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif

namespace nt {

static std::shared_ptr<SectionImage> section_of(u64 h, NTSTATUS& s) {
    return ref_as<SectionImage>(h, ObjType::Section, s);
}

static std::shared_ptr<SectionImage> make_image_section(const std::string& host_path, const std::u16string& nt_path,
                                                        NTSTATUS& s) {
    int fd = ::open(host_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        s = st::ACCESS_DENIED;
        return nullptr;
    }
    auto sec = std::make_shared<SectionImage>();
    sec->image = true;
    sec->fd = fd;
    sec->owns_fd = true;
    sec->host_path = host_path;
    sec->nt_path = nt_path;
    sec->attrs = SEC_IMAGE;
    sec->prot = PAGE_EXECUTE_WRITECOPY;
    s = read_image_info(fd, sec->img);
    if (!nt::ok(s)) return nullptr;
    sec->size = sec->img.size_of_image;
    return sec;
}

static std::shared_ptr<SectionImage> section_from_info(const SectionInfo& si) {
    if (si.fd < 0) return nullptr;
    auto sec = std::make_shared<SectionImage>();
    sec->server_obj = si.objid;
    sec->name = si.canonical;
    sec->image = si.image;
    sec->attrs = si.attrs;
    sec->prot = si.prot;
    sec->size = si.size;
    sec->nt_path = si.nt_path;
    sec->host_path = narrow(si.host_path);
    sec->fd = si.fd;
    sec->owns_fd = true;
    if (sec->image) {
        NTSTATUS s = read_image_info(sec->fd, sec->img);
        if (!nt::ok(s)) return nullptr;
        sec->size = sec->img.size_of_image;
    }
    return sec;
}

// \KnownDlls\name.dll: sections of the System32 DLLs, created through the server on first
// use so all clients share the same named section object and backing fd.
static std::shared_ptr<SectionImage> open_known_dll(const std::u16string& path, u32 flags, NTSTATUS& status) {
    const std::u16string prefix = u"\\KnownDlls\\";
    if (path.compare(0, prefix.size(), prefix) != 0) return nullptr;
    std::u16string name = path.substr(prefix.size());
    if (name.empty() || name.find(u'\\') != std::u16string::npos) return nullptr;
    ResolvedPath rp;
    NTSTATUS s;
    auto upper = upcase(name);
    if (upper == u"WINNSI.DLL" || upper == u"WINBRAND.DLL") {
        std::error_code error;
        auto exe = std::filesystem::read_symlink("/proc/self/exe", error);
        if (error) return nullptr;
        rp.host = (exe.parent_path() / (upper == u"WINNSI.DLL" ? "winnsi.dll" : "winbrand.dll")).string();
    } else {
        // Keep the image's edition-aware branding exports available to the guest provider.
        auto file = upper == u"NTWINBRAND.DLL" ? u"winbrand.dll" : name;
        if (!nt::ok(resolve_nt_path(u"\\??\\C:\\Windows\\System32\\" + file, rp)) || !rp.exists) return nullptr;
    }
    auto sec = make_image_section(rp.host, u"\\??\\C:\\Windows\\System32\\" + name, s);
    if (!sec) return nullptr;
    auto si = client().create_section(path, true, flags | OBJ_OPENIF, true, sec->attrs, sec->prot, sec->size, sec->nt_path,
                                      widen(sec->host_path), sec->fd);
    if (!nt::ok(si.status)) {
        status = si.status;
        return nullptr;
    }
    if (si.status == st::OBJECT_NAME_EXISTS) {
        sec = section_from_info(si);
        if (!sec) {
            client().release_object(si.objid);
            status = st::INVALID_IMAGE_FORMAT;
        }
        return sec;
    }
    sec->server_obj = si.objid;
    sec->name = si.canonical;
    return sec;
}

// ---- create/open ---------------------------------------------------------------------------

static NTSTATUS create_section(Call& c, u64 handle_out, u32 access, u64 attrs, u64 size_ptr, u32 prot,
                               u32 alloc_attrs, u64 file_handle) {
    std::shared_ptr<SectionImage> sec;
    if (alloc_attrs & SEC_IMAGE) {
        NTSTATUS s;
        auto f = file_of(file_handle, s, nullptr, 0x21);
        if (!f) return s;
        sec = std::make_shared<SectionImage>();
        sec->image = true;
        sec->fd = ::fcntl(f->fd, F_DUPFD_CLOEXEC, 0);
        if (sec->fd < 0) return st::ACCESS_DENIED;
        sec->owns_fd = true;
        sec->host_path = f->host_path;
        sec->nt_path = f->nt_path;
        sec->attrs = alloc_attrs;
        sec->prot = prot;
        s = read_image_info(sec->fd, sec->img);
        if (!nt::ok(s)) return st::INVALID_IMAGE_FORMAT;
        if (sec->img.machine != IMAGE_FILE_MACHINE_AMD64) {
            LOG_INFO("[section] %s is not AMD64 (machine 0x%x)", narrow(f->nt_path).c_str(), sec->img.machine);
            return st::INVALID_IMAGE_FORMAT;
        }
        sec->size = sec->img.size_of_image;
    } else {
        sec = std::make_shared<SectionImage>();
        sec->image = false;
        sec->attrs = alloc_attrs;
        sec->prot = prot;
        u64 size = size_ptr ? *gp<u64>(size_ptr) : 0;
        if (file_handle) {
            NTSTATUS s;
            u32 granted;
            auto f = file_of(file_handle, s, &granted, 1);
            if (!f) return s;
            struct stat sb;
            if (fstat(f->fd, &sb) != 0) return st::ACCESS_DENIED;
            if (!size) size = static_cast<u64>(sb.st_size);
            if (!size) return 0xC0000156;  // STATUS_MAPPED_FILE_SIZE_ZERO
            bool writable = prot & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE);
            if ((writable || size > static_cast<u64>(sb.st_size)) && !(granted & 2)) return st::ACCESS_DENIED;
            if ((prot & 0xf0) && !(granted & 0x20)) return st::ACCESS_DENIED;
            // Unlike mmap, a file section with a larger maximum grows the file.
            // Otherwise the first write to an empty output mapping raises SIGBUS.
            if (size > static_cast<u64>(sb.st_size) && ftruncate(f->fd, static_cast<off_t>(size)) != 0)
                return st::SECTION_NOT_EXTENDED;
            // A reduced duplicate may still hold an O_RDWR fd. Limit the section itself.
            sec->fd = ::open(("/proc/self/fd/" + std::to_string(f->fd)).c_str(),
                             (writable ? O_RDWR : O_RDONLY) | O_CLOEXEC);
            if (sec->fd < 0) return st::ACCESS_DENIED;
            sec->owns_fd = true;
            sec->host_path = f->host_path;
            sec->nt_path = f->nt_path;
        } else {
            if (!size) return st::INVALID_PARAMETER;
            sec->fd = static_cast<int>(syscall(SYS_memfd_create, "section", MFD_CLOEXEC | MFD_NOEXEC_SEAL));
            if (sec->fd < 0 || ftruncate(sec->fd, static_cast<off_t>(align_up(size, kPage))) != 0) return st::NO_MEMORY;
            sec->owns_fd = true;
        }
        sec->size = size;
        LOG_TRACE("[section] data section 0x%llx bytes attrs %x", (unsigned long long)size, alloc_attrs);
    }
    std::u16string path;
    NTSTATUS s = namespace_path(attrs, path);
    if (!nt::ok(s)) return s;
    u32 flags = handle_attributes(attrs);
    NTSTATUS result = st::SUCCESS;
    // Anonymous sections need the same backing object for inheritance and duplication.
    {
        auto si = client().create_section(path, sec->image, flags, true, sec->attrs, sec->prot, sec->size,
                                          sec->nt_path, widen(sec->host_path), sec->fd);
        if (!nt::ok(si.status)) return si.status;
        sec->server_obj = si.objid;
        sec->name = si.canonical;
        result = si.status;
        if (si.status == st::OBJECT_NAME_EXISTS && si.fd >= 0) {
            // Shared with an earlier creator: use its backing fd and metadata.
            if (sec->owns_fd && sec->fd >= 0) ::close(sec->fd);
            sec->fd = si.fd;
            sec->owns_fd = true;
            sec->image = si.image;
            sec->attrs = si.attrs;
            sec->prot = si.prot;
            sec->size = si.size;
            sec->nt_path = si.nt_path;
            sec->host_path = narrow(si.host_path);
            if (sec->image && !nt::ok(read_image_info(sec->fd, sec->img))) {
                client().release_object(si.objid);
                return st::INVALID_IMAGE_FORMAT;
            }
        }
    }
    *gp<u64>(handle_out) = handles().insert(sec, access, flags);
    return result;
}

NTSYS(NtCreateSection) {
    return create_section(c, c.arg(0), c.arg32(1), c.arg(2), c.arg(3), c.arg32(4), c.arg32(5), c.arg(6));
}

NTSYS(NtCreateSectionEx) {
    return create_section(c, c.arg(0), c.arg32(1), c.arg(2), c.arg(3), c.arg32(4), c.arg32(5), c.arg(6));
}

NTSYS(NtOpenSection) {
    std::u16string path;
    NTSTATUS s = namespace_path(c.arg(2), path);
    if (!nt::ok(s)) return s;
    LOG_TRACE("[section] open %s", narrow(path).c_str());
    u32 flags = handle_attributes(c.arg(2));
    // The process manifest takes precedence over even a previously cached
    // System32 section. Never publish the redirected image under KnownDlls.
    const auto& controls = common_controls_path();
    if (!controls.empty() && upcase(path) == u"\\KNOWNDLLS\\COMCTL32.DLL") {
        ResolvedPath rp;
        s = resolve_nt_path(controls, rp);
        if (!ok(s)) return s;
        auto image = make_image_section(rp.host, controls, s);
        if (!image) return s;
        *gp<u64>(c.arg(0)) = handles().insert(image, c.arg32(1), flags);
        return st::SUCCESS;
    }
    auto si = client().open_section(path, flags);
    std::shared_ptr<SectionImage> sec;
    if (si.status == st::OBJECT_NAME_NOT_FOUND) {
        sec = open_known_dll(si.canonical, flags, si.status);
        if (!sec) return si.status;
    } else if (!nt::ok(si.status)) {
        return si.status;
    } else {
        sec = section_from_info(si);
        if (!sec) {
            client().release_object(si.objid);
            return st::INVALID_IMAGE_FORMAT;
        }
    }
    *gp<u64>(c.arg(0)) = handles().insert(sec, c.arg32(1), flags);
    return st::SUCCESS;
}

// ---- map/unmap -----------------------------------------------------------------------------

static NTSTATUS map_view(Call& c, u64 sh, u64 ph, u64 base_ptr, u64 zero_bits, u64 offset_ptr, u64 size_ptr,
                         u32 type, u32 prot) {
    if (ph != kCurrentProcess) {
        auto o = handles().get(ph);
        if (!o || o.get() != &process()) return st::NOT_SUPPORTED;
    }
    NTSTATUS s;
    auto sec = section_of(sh, s);
    if (!sec) return s;
    u64 base = base_ptr ? *gp<u64>(base_ptr) : 0;
    if (sec->image) {
        s = map_image(sec, base);
        if (!nt::ok(s)) return s;
        if (base_ptr) *gp<u64>(base_ptr) = base;
        if (size_ptr) *gp<u64>(size_ptr) = sec->img.size_of_image;
        note_module(base, sec->img.size_of_image, sec->nt_path);
        if (upcase(sec->nt_path).ends_with(u"\\KERNELBASE.DLL")) console_bind_kernelbase(base);
        constexpr std::u16string_view win32u = u"\\WIN32U.DLL";
        if (sec->nt_path.size() >= win32u.size() &&
            upcase(sec->nt_path.substr(sec->nt_path.size() - win32u.size())) == win32u) {
            static std::once_flag bound;
            std::call_once(bound, [base] { bind_syscalls(base, "win32u.dll"); });
        }
        LOG_INFO("[image] %s at %llx", narrow(sec->nt_path).c_str(), (unsigned long long)base);
        return st::SUCCESS;
    }
    u64 offset = offset_ptr ? *gp<u64>(offset_ptr) : 0;
    u64 size = size_ptr ? *gp<u64>(size_ptr) : 0;
    bool replace = type & MEM_REPLACE_PLACEHOLDER;
    if (replace && (offset & (kPage - 1))) return st::MAPPED_ALIGNMENT;
    u64 aligned_off = replace ? offset : align_down(offset, kAllocationGranularity);
    if (!size) size = sec->size - offset;
    size += offset - aligned_off;
    bool shared = !(prot & (PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY));
    u64 there = align_up(sec->size, kPage), committed = 0;
    if (aligned_off + size > there) {
        if (!(type & MEM_RESERVE) || sec->host_path.empty() || aligned_off >= there) return st::INVALID_VIEW_SIZE;
        committed = there - aligned_off;
    }
    s = AddressSpace::get().map_view(base, size, MEM_MAPPED | (type & MEM_REPLACE_PLACEHOLDER), prot, sec->fd,
                                     aligned_off, shared, sec, zero_bits, committed);
    if (!nt::ok(s)) return s;
    if (base_ptr) *gp<u64>(base_ptr) = base;
    if (size_ptr) *gp<u64>(size_ptr) = align_up(size, kPage);
    if (offset_ptr) *gp<u64>(offset_ptr) = aligned_off;
    return st::SUCCESS;
}

NTSYS(NtMapViewOfSection) {
    return map_view(c, c.arg(0), c.arg(1), c.arg(2), c.arg(3), c.arg(5), c.arg(6), c.arg32(8), c.arg32(9));
}

NTSYS(NtMapViewOfSectionEx) {
    return map_view(c, c.arg(0), c.arg(1), c.arg(2), 0, c.arg(3), c.arg(4), c.arg32(5), c.arg32(6));
}

NTSYS(NtUnmapViewOfSection) { return AddressSpace::get().unmap_view(c.arg(1)); }

NTSYS(NtUnmapViewOfSectionEx) {
    return AddressSpace::get().unmap_view(c.arg(1), (c.arg32(2) & MEM_PRESERVE_PLACEHOLDER) != 0);
}

NTSYS(NtQuerySection) {
    NTSTATUS s;
    auto sec = section_of(c.arg(0), s);
    if (!sec) return s;
    u32 cls = c.arg32(1);
    u64 buf = c.arg(2), len = c.arg32(3);
    u64* ret = out_ptr<u64>(c.arg(4));
    if (cls == 0) {  // SectionBasicInformation {Attributes, BaseAddress, Size}
        if (len < 0x18) return st::INFO_LENGTH_MISMATCH;
        *gp<u64>(buf) = 0;
        *gp<u32>(buf + 8) = sec->attrs;
        *gp<u32>(buf + 12) = 0;
        *gp<u64>(buf + 16) = sec->size;
        if (ret) *ret = 0x18;
        return st::SUCCESS;
    }
    if (cls == 1) {  // SectionImageInformation
        if (!sec->image) return st::SECTION_NOT_IMAGE;
        if (len < sizeof(SectionImageInformation)) return st::INFO_LENGTH_MISMATCH;
        auto info = image_information(sec->img);
        if (sec->mapped_base) info.TransferAddress = sec->mapped_base + sec->img.entry_rva;
        std::memcpy(gp<void>(buf), &info, sizeof(info));
        if (ret) *ret = sizeof(info);
        return st::SUCCESS;
    }
    // SectionRelocationInformation (2) / SectionOriginalBaseInformation (5) are not needed yet.
    LOG_TRACE("[section] NtQuerySection class %u not supported", cls);
    return st::INVALID_INFO_CLASS;
}

NTSYS(NtExtendSection) {
    NTSTATUS s;
    auto sec = section_of(c.arg(0), s);
    if (!sec) return s;
    if (sec->host_path.empty() || sec->image) return st::SECTION_NOT_EXTENDED;
    u64 size = *gp<u64>(c.arg(1));
    struct stat sb;
    if (fstat(sec->fd, &sb) != 0) return st::ACCESS_DENIED;
    if (size > static_cast<u64>(sb.st_size) && ftruncate(sec->fd, static_cast<off_t>(size)) != 0)
        return st::SECTION_NOT_EXTENDED;
    sec->size = std::max(sec->size, size);
    if (sec->server_obj) {
        NTSTATUS rs = client().extend_section(sec->server_obj, sec->size);
        if (!nt::ok(rs)) return rs;
    }
    *gp<u64>(c.arg(1)) = sec->size;
    return st::SUCCESS;
}

NTSYS(NtAreMappedFilesTheSame) {
    auto a = AddressSpace::get().section_at(c.arg(0)), b = AddressSpace::get().section_at(c.arg(1));
    if (!a || !b) return st::INVALID_ADDRESS;
    struct stat sa, sb;
    if (fstat(a->fd, &sa) == 0 && fstat(b->fd, &sb) == 0 && sa.st_ino == sb.st_ino && sa.st_dev == sb.st_dev)
        return st::SUCCESS;
    return 0xC00001AC;
}

}  // namespace nt
