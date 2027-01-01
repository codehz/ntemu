#pragma once

#include <filesystem>

namespace nt {

inline std::string companion(const char* name) {
    return std::filesystem::read_symlink("/proc/self/exe").parent_path() / name;
}

}  // namespace nt
