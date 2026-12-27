#pragma once

#include <sys/stat.h>
#include "object.hpp"

namespace nt {

struct BasicInfo {
    u64 CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    u32 FileAttributes, pad;
};

constexpr u32 kFileSyncOptions = 0x10 | 0x20;  // FILE_SYNCHRONOUS_IO_ALERT | NONALERT

inline bool file_is_sync(const File& f) { return (f.options & kFileSyncOptions) != 0; }

inline std::shared_ptr<File> file_of(u64 h, NTSTATUS& s) { return ref_as<File>(h, ObjType::File, s); }

BasicInfo basic_with_statx(const struct stat& sb, const struct statx* sx);
NTSTATUS errno_status(int e);
void complete_plain(u64 event, u64 iosb, NTSTATUS s, u64 info);

}  // namespace nt
