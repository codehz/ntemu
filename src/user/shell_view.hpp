#pragma once
#include "registry.hpp"
#include "syscall.hpp"

namespace nt::messages {
struct FolderFlags {
    u32 flags = 0;
    bool active = false;
    bool found = false;
    std::u16string bag;
    std::vector<u8> positions;
    void observe(const std::u16string& key, const RegValue& value, u64 object);
};
extern thread_local FolderFlags initializing_folder;
void remember_grid(const std::u16string& key, u64 object, u8 flags);
void attach_icons(u64 hwnd, const FolderFlags& folder);
void forget_icons(u64 hwnd);
void save_icons(const std::u16string& bag, u64 object);
u64 restore_icons(Call& c, u64 hwnd, u64 result);
} // namespace nt::messages
