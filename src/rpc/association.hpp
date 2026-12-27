#pragma once
#include "lrpc.hpp"
#include <vector>
#include "scm_rpc.hpp"

namespace nt::lrpc {
struct Association {
    size_t endpoint;
    u64 caller;
    ScmState scm;
    bool bound = false;
    Association(size_t index, u64 pid, u64 host) : endpoint(index), caller(pid), scm(host) {}
    void dispatch(std::vector<u8>& message);
};
void fault(std::vector<u8>& message, u32 error);
}
