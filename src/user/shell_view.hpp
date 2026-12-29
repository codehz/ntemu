#pragma once
#include "registry.hpp"
#include "syscall.hpp"

namespace nt::messages {
struct IconFile {
    std::u16string name;
    u64 volume, id;
};
struct FolderFlags {
    u32 flags = 0;
    bool active = false;
    bool found = false;
    std::u16string bag;
    std::vector<u8> positions;
    std::vector<IconFile> files;
    void observe(const std::u16string& key, const RegValue& value, u64 object);
};
extern thread_local FolderFlags initializing_folder;
void collect_files(std::vector<IconFile>& batch, bool restart);
bool collecting_files();
void remember_grid(const std::u16string& key, u64 object, u8 flags);
void attach_icons(u64 hwnd, FolderFlags& folder);
void icons_reflowed(u64 hwnd);
void forget_icons(u64 hwnd);
void save_icons(const std::u16string& bag, u64 object);
u64 restore_icons(Call& c, u64 hwnd, u64 result);
} // namespace nt::messages
