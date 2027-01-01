#pragma once
#include "lrpc.hpp"
#include "ipc.hpp"
#include <vector>
#include <memory>
#include "scm_rpc.hpp"

namespace nt::lrpc {
inline constexpr u32 inline_limit = 4096;
void finish_view(std::vector<u8>& message, bool mapped);
struct Association {
    size_t endpoint;
    u64 caller;
    ScmState scm;
    std::optional<u16> primary, dispatcher;
    Association(size_t index, u64 pid) : endpoint(index), caller(pid) { scm.caller = pid; }
    void dispatch(Ipc& io);
    bool complete_control(std::vector<u8>& message);
    bool waiting = false;
};
void fault(std::vector<u8>& message, u32 error);
}
