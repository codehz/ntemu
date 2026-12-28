#pragma once

#include <memory>

#include "nt.hpp"

namespace nt {

struct File;

bool file_is_sync(const File& f);
std::shared_ptr<File> file_of(u64 h, NTSTATUS& s, u32* access = nullptr, u32 any = 0);

}  // namespace nt
