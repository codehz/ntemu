// NT file namespace on top of the instance's private Windows root.
#pragma once
#include <string>
#include <sys/stat.h>

#include "nt.hpp"

namespace nt {

struct ResolvedPath {
    std::string host;          // host path when exists or its parent exists
    bool exists = false;
    bool parent_exists = false;
    bool is_dir = false;
    std::u16string device;     // non-file device (\Device\...)
    std::u16string dos;        // normalized DOS path when it maps to a drive
};

void fs_init(const std::string& root);
const std::string& fs_root();
NTSTATUS errno_status(int e);

struct BasicInfo {
    u64 CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    u32 FileAttributes, pad;
};

constexpr u32 FILE_ATTRIBUTE_NORMAL = 0x80;
u32 attributes_of(const struct stat& sb);
BasicInfo basic_with_statx(const struct stat& sb, const struct statx* sx);

// Resolves a DOS or NT path the way the object manager would for files on C: (rootfs) and Z: (/).
NTSTATUS resolve_nt_path(const std::u16string& nt_path, ResolvedPath& out);

std::u16string dos_to_nt(const std::u16string& dos);
std::u16string host_to_dos(const std::string& host);
std::u16string host_filename(const std::string& name);
std::u16string device_path(const std::u16string& nt);
NTSTATUS namespace_path(u64 attrs, std::u16string& path);

// Resolves OBJECT_ATTRIBUTES' ObjectName (with RootDirectory) to a full NT path.
NTSTATUS object_path(u64 attrs, std::u16string& out);
NTSTATUS object_path_with_root(u64 attrs, const std::u16string& root_prefix, std::u16string& out);
u32 handle_attributes(u64 attrs);

}  // namespace nt
