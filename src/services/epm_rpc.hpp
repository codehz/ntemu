#pragma once
#include "nt.hpp"
#include <span>
#include "lrpc.hpp"

namespace nt {
struct Registration { lrpc::Interface interface; std::string endpoint; };
NTSTATUS epm_update(std::span<const Registration> registrations, u64 caller, u32 method,
                    std::span<const u8> input, std::span<u8> output, u32& written);
NTSTATUS epm_rpc(std::span<const Registration> registrations, u32 method,
                 std::span<const u8> input, std::span<u8> output, u32& written, std::optional<u32> service_pid, int& demand_fd);
}
