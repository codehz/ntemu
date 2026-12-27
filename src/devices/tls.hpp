#pragma once
#include "object.hpp"

namespace nt {
std::shared_ptr<File> tls_open();
NTSTATUS tls_ioctl(File& file, u32 code, u64 in, u32 inlen, u64 out, u32 outlen, u64& bytes);
}  // namespace nt
