#pragma once

#include <memory>
#include <vector>

#include "object.hpp"

namespace nt {

struct KsecDevice : File {
    std::vector<std::shared_ptr<Event>> notifications;
};

NTSTATUS query_cng_config(u32 op, u64 input, u32 inlen, u64 output, u32 outlen, u64& written);

}  // namespace nt
