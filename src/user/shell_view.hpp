#pragma once
#include "registry.hpp"

namespace nt::messages {
struct FolderFlags {
    u32 flags = 0;
    bool active = false;
    bool found = false;
    void observe(const std::u16string& key, const RegValue& value, u64 object);
};
extern thread_local FolderFlags initializing_folder;
void remember_grid(const std::u16string& key, u64 object, u8 flags);
} // namespace nt::messages
