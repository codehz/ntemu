// Session-wide kernel state. In the wineserver-style split this lives inside the
// ntemu server process; client processes only hold handles and local mirrors.
#pragma once
#include <memory>
#include <mutex>

#include "object.hpp"

namespace nt {

class Kernel {
public:
    static Kernel& get();
    Kernel(const Kernel&) = delete;
    Kernel& operator=(const Kernel&) = delete;

    // Named object namespace (\BaseNamedObjects, \KnownDlls, ...).
    Namespace& ns() { return ns_; }

    // Client process/thread IDs (multiples of 4, allocated for this session).
    u64 alloc_process_id();
    u64 alloc_thread_id();


private:
    Kernel() = default;

    std::mutex id_mu_;
    u64 next_cid_ = 0;

    Namespace ns_;
};

Kernel& kernel();

}  // namespace nt
