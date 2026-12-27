#pragma once

#include "object.hpp"

namespace nt {

constexpr u32 kFileSyncOptions = 0x10 | 0x20;  // FILE_SYNCHRONOUS_IO_ALERT | NONALERT

inline bool file_is_sync(const File& f) { return (f.options & kFileSyncOptions) != 0; }

inline std::shared_ptr<File> file_of(u64 h, NTSTATUS& s, u32* access = nullptr, u32 any = 0) {
    HandleEntry entry;
    if (!handles().entry(h, entry)) {
        s = st::INVALID_HANDLE;
        return nullptr;
    }
    if (entry.obj->type != ObjType::File) {
        s = st::OBJECT_TYPE_MISMATCH;
        return nullptr;
    }
    auto f = std::static_pointer_cast<File>(entry.obj);
    if (f->dev == File::Dev::Disk && any && !(entry.access & any)) {
        s = st::ACCESS_DENIED;
        return nullptr;
    }
    if (access) *access = entry.access;
    s = st::SUCCESS;
    return f;
}

struct KsecDevice : File {
    std::vector<std::shared_ptr<Event>> notifications;
};

void complete_plain(u64 event, u64 iosb, NTSTATUS s, u64 info);

}  // namespace nt
