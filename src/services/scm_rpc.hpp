#pragma once
#include "nt.hpp"
#include "service_runtime.hpp"
#include <span>
#include <string>
#include <unordered_map>

namespace nt {
struct ScmState {
    // Empty name denotes a manager. Service handles never own a running process.
    struct Handle {
        std::u16string name;
        u32 access, type;
        bool status_only = false;
        u32 control_cookie = 0;
        Handle(std::u16string name, u32 access, u32 type, bool status_only = false);
        Handle(const Handle&) = delete;
        Handle& operator=(const Handle&) = delete;
        ~Handle();
    };
    std::unordered_map<u32, Handle> contexts;
    u64 nonce;
    u32 next_id = 0;
    u64 caller = 0;
    struct Deferred {
        std::shared_ptr<ServiceRuntime::Activation> activation;
        u32 context_id = 0;
    };
    Deferred deferred;
    void complete(const Deferred& request, std::span<u8> output);
    ScmState();
    ScmState(ScmState&&) noexcept = default;
    ScmState& operator=(ScmState&&) noexcept = default;
    ScmState(const ScmState&) = delete;
    ScmState& operator=(const ScmState&) = delete;
    NTSTATUS invoke(u32 method, std::span<const u8> input, std::span<u8> output, u32& written);
};
}
