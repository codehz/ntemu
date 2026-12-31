#pragma once
#include "lrpc.hpp"
#include "ipc.hpp"
#include "epm_rpc.hpp"
#include <vector>
#include <memory>
#include "scm_rpc.hpp"
#include "nsi_rpc.hpp"

namespace nt::lrpc {
Registration registration(size_t index, std::u16string_view name);
inline constexpr u32 inline_limit = 4096;
void finish_view(std::vector<u8>& message, bool mapped);
struct Association {
    std::span<const Registration> listeners;
    size_t endpoint;
    u64 caller;
    ScmState scm;
    NsiState nsi;
    std::optional<u16> primary, dispatcher;
    std::optional<u16> resolver, ole_window, local_mapper;
    u64 resolver_context = 0;
    std::shared_ptr<void> exporter_scope;
    Association(size_t index, u64 pid, std::span<const Registration> ports)
        : listeners(ports), endpoint(index), caller(pid) { scm.caller = pid; }
    void dispatch(Ipc& io);
    bool complete_control(std::vector<u8>& message);
    bool complete_nsi(std::vector<u8>& message);
    bool waiting = false;
};
void fault(std::vector<u8>& message, u32 error);
}
