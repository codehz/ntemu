#pragma once
#include "fs.hpp"
#include <mutex>
#include <map>

namespace nt {
struct DirectoryWatch {
    int fd = -1;
    int retained = -1;
    u32 filter;
    bool tree;
    std::string root;
    std::map<int, std::string> paths;
    std::mutex mu;

    DirectoryWatch(int directory, u32 filter, bool tree, bool retain = false);
    ~DirectoryWatch();
    NTSTATUS collect(u64 buffer, u32 size, u32 cls, u32& used);
private:
    bool add(const std::string& prefix);
};
}  // namespace nt
