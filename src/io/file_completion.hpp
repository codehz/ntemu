#pragma once

#include <memory>

#include "nt.hpp"

namespace nt {

struct File;

bool event_signal(u64 event);
void complete_plain(u64 event, u64 iosb, NTSTATUS s, u64 info);
void complete_io(const std::shared_ptr<File>& f, u64 event_raw, u64 apc_routine, u64 apc_context,
                 u64 iosb, NTSTATUS status, u64 info, bool async_handle);

// Called with File::mu held. The caller releases the request reference after posting.
NTSTATUS pin_completion(File& file, u64& port, u64& key);

}  // namespace nt
