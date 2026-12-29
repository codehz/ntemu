#pragma once
#include "registry.hpp"
#include "syscall.hpp"
#include <memory>

namespace nt { struct DirectoryWatch; }
namespace nt::messages {
struct IconFile {
    std::u16string name;
    u64 volume, id, created;
};
struct FolderFlags {
    u32 flags = 0;
    bool active = false;
    bool found = false;
    std::u16string bag;
    std::vector<u8> positions;
    std::vector<IconFile> files;
    std::shared_ptr<DirectoryWatch> watch;
    void observe(const std::u16string& key, const RegValue& value, u64 object);
};
extern thread_local FolderFlags initializing_folder;
void begin_navigation(u64 view, u64 dialog);
void finish_navigation(u64 destroyed);
void collect_files(std::vector<IconFile>& batch, bool restart, int fd);
bool folder_changed(u64 hwnd);
bool watches_folder(u64 hwnd);
constexpr u64 folder_timer = 0x4e54464c;
bool collecting_files();
void remember_grid(const std::u16string& key, u64 object, u8 flags);
void attach_icons(u64 hwnd, FolderFlags& folder);
void icons_reflowed(u64 hwnd);
void forget_icons(u64 hwnd);
void save_icons(const std::u16string& bag, u64 object);
u64 restore_icons(Call& c, u64 hwnd, u64 result);
} // namespace nt::messages
