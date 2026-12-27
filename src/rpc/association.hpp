#pragma once
#include "lrpc.hpp"
#include "epm_rpc.hpp"
#include <vector>
#include "scm_rpc.hpp"

namespace nt::lrpc {
Registration registration(size_t index, std::u16string_view name);
struct Association {
    std::span<const Registration> listeners;
    size_t endpoint;
    u64 caller;
    ScmState scm;
    bool bound = false;
    Association(size_t index, u64 pid, u64 host, std::span<const Registration> ports)
        : listeners(ports), endpoint(index), caller(pid), scm(host) {}
    void dispatch(std::vector<u8>& message);
};
void fault(std::vector<u8>& message, u32 error);
}
