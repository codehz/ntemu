#include "file_handle.hpp"

#include "object.hpp"

namespace nt {

bool file_is_sync(const File& f) {
    constexpr u32 sync_options = 0x10 | 0x20;  // FILE_SYNCHRONOUS_IO_ALERT | NONALERT
    return (f.options & sync_options) != 0;
}

std::shared_ptr<File> file_of(u64 h, NTSTATUS& s, u32* access, u32 any) {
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

}  // namespace nt
