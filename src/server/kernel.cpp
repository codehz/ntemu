#include "kernel.hpp"

#include <unistd.h>

namespace nt {

Kernel& Kernel::get() {
    static Kernel k;
    return k;
}

Kernel& kernel() { return Kernel::get(); }

u64 Kernel::alloc_process_id() {
    std::lock_guard lk(id_mu_);
    if (!next_cid_) next_cid_ = static_cast<u64>(getpid()) * 8;
    u64 id = next_cid_;
    next_cid_ += 4;
    return id;
}

u64 Kernel::alloc_thread_id() {
    std::lock_guard lk(id_mu_);
    if (!next_cid_) next_cid_ = static_cast<u64>(getpid()) * 8;
    u64 id = next_cid_;
    next_cid_ += 4;
    return id;
}

}  // namespace nt
