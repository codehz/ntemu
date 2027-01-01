#include "service_control.hpp"
#include "service_runtime.hpp"
#include "protocol.hpp"
#include <cstring>

namespace nt {
namespace {
struct RpcContext {
    u32 attributes, id, tag, low, high;
    bool operator==(const RpcContext&) const = default;
};
static_assert(sizeof(RpcContext) == 20);
RpcContext context(const ScmState& state, u32 id, u32 tag = 0x53434d) {
    return {0, id, tag, u32(state.nonce), u32(state.nonce >> 32)};
}

u32 word(std::span<const u8> bytes, size_t offset) {
    u32 value;
    std::memcpy(&value, bytes.data() + offset, 4);
    return value;
}

// ROpenServiceStatusHandle: manager, [string] name, aligned 64-bit control cookie.
bool status_name(std::span<const u8> input, std::u16string& name) {
    if (input.size() < 36) return false;
    u32 n = word(input, 28);
    if (n < 2 || n > 257 || word(input, 20) != n || word(input, 24) ||
        input.size() != ((32 + n * 2 + 7) & ~7u) + 8) return false;
    name.resize(n);
    std::memcpy(name.data(), input.data() + 32, n * 2);
    if (name.find(u'\0') != n - 1) return false;
    name.pop_back();
    return true;
}
} // namespace

NTSTATUS service_control(ScmState& state, u32 method, std::span<const u8> input,
                         std::span<u8> output, u32& written) {
    RpcContext key;
    if (input.size() < sizeof(key) || output.size() < 32) return st::INVALID_PARAMETER;
    std::memcpy(&key, input.data(), sizeof(key));
    auto it = state.contexts.find(key.id);
    auto* handle = key == context(state, key.id) && it != state.contexts.end() ? &it->second : nullptr;
    auto& runtime = service_runtime();
    u32 error = 6;
    written = 0;
    if (method == 54) {
        std::u16string name;
        if (!status_name(input, name)) return st::INVALID_PARAMETER;
        RpcContext result{};
        auto* process = runtime.member(state.caller, name);
        if (handle && handle->name.empty() && process && process->host->connected && !process->registered &&
            word(input, input.size() - 8) == process->cookie && !word(input, input.size() - 4) &&
            upcase(name) == upcase(process->name) && process->status[1] == 2) {
            do { ++state.next_id; } while (!state.next_id || state.contexts.contains(state.next_id));
            state.contexts.try_emplace(state.next_id, process->name, 0, process->status[0], true);
            state.contexts.at(state.next_id).control_cookie = process->cookie;
            result = context(state, state.next_id);
            process->registered = true;
            error = 0;
        }
        std::memcpy(output.data(), &result, sizeof(result));
        written = sizeof(result);
    } else if (method == 7) { // RSetServiceStatus
        if (input.size() != 48) return st::INVALID_PARAMETER;
        auto* process = handle && handle->status_only ? runtime.member(state.caller, handle->name) : nullptr;
        if (process && process->registered && handle->control_cookie == process->cookie) {
            auto& status = process->status;
            u32 previous = status[1], next = word(input, 24);
            // Even in an unsplit group, rpcss.dll reports OWN_PROCESS and
            // RpcEpMap.dll reports SHARE_PROCESS. Preserve SCM configuration.
            const auto reported = word(input, 20);
            const bool host_type = process->svchost && (reported == 0x10 || reported == 0x20);
            if ((reported != status[0] && !host_type) ||
                !next || next > 4 || previous == 1 ||
                (previous == 3 && next > 1 && next != 3) || (previous == 4 && next == 2)) error = 13;
            else {
                std::memcpy(status.data() + 1, input.data() + 24, 6 * sizeof(u32));
                process->deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
                if (next == 1) {
                    status[7] = 0;
                    runtime.stopped_member(*process);
                }
                error = 0;
            }
        }
    } else { // RControlService
        if (method != 1 || input.size() != 24) return st::NOT_SUPPORTED;
        ServiceStatus status{};
        if (handle && !handle->name.empty() && !handle->status_only) {
            status = runtime.status(handle->name, handle->type);
            auto* target = runtime.member(status[7], handle->name);
            if (word(input, 20) != 1) error = 1052;
            else if (!(handle->access & (0x20 | 0x32000000))) error = 5;
            else if (status[1] == 1) error = 1062;
            else if (!target || !(status[2] & 1)) error = 1052;
            else error = target->request_stop() ? 0 : 1061;
        }
        std::memcpy(output.data(), status.data(), 28);
        written = 28;
    }
    std::memcpy(output.data() + written, &error, 4);
    written += 4;
    return st::SUCCESS;
}

// The dispatcher makes an asynchronous receive with its previous result. Keep
// the call outstanding while idle; the host must still serve SetServiceStatus.
NTSTATUS next_control(u64 caller, std::span<u8> output, u32& written) {
    auto* process = service_runtime().pending_command(caller);
    if (!process) return service_runtime().find_process(caller) ? st::PENDING : st::INVALID_HANDLE;
    const auto command = process->command;
    const auto& name = command == 0x20 ? std::u16string{} : process->name;
    proto::BufOut out;
    out.w32(0x20000);
    out.w32(name.size() + 1);
    out.w32(0);
    out.w32(name.size() + 1);
    out.raw(name.c_str(), (name.size() + 1) * 2);
    while (out.b.size() % 8) out.w8(0);
    out.w32(command);
    out.w32(0);
    out.w64(process->cookie); // identifies one service start within the dispatcher
    out.w32(0); // flags
    out.w32(0); // service tag
    out.w32(10000);
    out.w32(0);
    u32 arm = command == 0x51 || command == 0x50 ? 1 : 2; // start arguments vs control data
    out.w32(arm);
    out.w32(arm); // non-encapsulated union discriminant
    out.w32(0); // no arguments or event data
    out.w32(0);
    if (out.b.size() > output.size()) return st::BUFFER_TOO_SMALL;
    written = out.b.size();
    std::memcpy(output.data(), out.b.data(), written);
    process->command = 0;
    return st::SUCCESS;
}

NTSTATUS dispatcher_call(ScmState& state, u32 method, std::span<const u8> input,
                         std::span<u8> output, u32& written) {
    if (!method && !service_runtime().refresh()) return st::UNSUCCESSFUL;
    auto* process = service_runtime().find_process(state.caller);
    if (output.size() < 24) return st::BUFFER_TOO_SMALL;
    auto expected = context(state, u32(state.caller), 0x445350);
    RpcContext result{};
    u32 error = 1063;
    if (!method) {
        if (input.size() != 1) return st::INVALID_PARAMETER;
        if (process && !process->connected && input[0] == process->security) {
            process->connected = true;
            // RPCRT4 can move the asynchronous receive to another connection.
            process->dispatcher_nonce = state.nonce;
            result = expected;
            error = 0;
        }
    } else {
        if (!process || !process->connected || input.size() < sizeof(expected)) return st::INVALID_HANDLE;
        expected.low = u32(process->dispatcher_nonce);
        expected.high = u32(process->dispatcher_nonce >> 32);
        if (std::memcmp(input.data(), &expected, sizeof(expected))) return st::INVALID_HANDLE;
        if (method == 1) {
            if (input.size() != 52 || word(input, 44) || word(input, 48)) return st::INVALID_PARAMETER;
            return next_control(state.caller, output, written);
        }
        if (method != 2 || input.size() != 20) return st::INVALID_PARAMETER;
        process->connected = false;
        error = 0;
    }
    std::memcpy(output.data(), &result, sizeof(result));
    std::memcpy(output.data() + 20, &error, 4);
    written = 24;
    return st::SUCCESS;
}
} // namespace nt
