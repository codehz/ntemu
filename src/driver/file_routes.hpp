#pragma once
#include "file_io.hpp"
#include <map>

namespace nt::driver {
// One table per routing namespace. Nodes own both the FILE_OBJECT and the storage
// for its UNICODE_STRING. A pending CREATE isn't addressable by other work.
class FileRoutes {
public:
    struct Entry {
        FileObject file{};
        std::u16string name;
        u64 owner = 0;
        u32 access = 0;
        bool live = false;
        // An adapter may bind aliases only after Runtime checked inheritance.
        std::map<Kernel::Process*, u64> handles;
        u64 handle(u32 granted);
        void release();
    };

    NTSTATUS create(FileIo& io, Device& device, std::u16string name, FileObject* related,
                    u32 disposition, u32 access, u16 share, std::span<u8> ea,
                    u32 options = synchronous_nonalert);
    void created(u64 id, NTSTATUS status);
    Entry* find(Device& device, u64 id);
    NTSTATUS close(Device& device, u64 id);
    void release_process();
    void clear();
private:
    std::map<u64, Entry> files_;
};
} // namespace nt::driver
