#pragma once
#include "nt.hpp"
#include <memory>
#include <mutex>
#include <span>
#include <unordered_map>
#include <vector>

namespace nt {
// One booked NSI change subscription. winnsi registers the interface and
// address tables separately, then keeps one RequestChangeNotification call in
// flight per registration and re-issues it from the completion callback.
struct NsiRegistration {
    u8 guid[16]{};
    u32 table = 0;
    u32 module_id = 0;
    std::vector<u8> keys;
    u32 stride = 0;
    bool delivered = false;
};

struct NsiState {
    // Shared so the association stays movable, like ScmState.
    std::shared_ptr<std::mutex> lock = std::make_shared<std::mutex>();
    std::unordered_map<u32, NsiRegistration> registrations;
    u32 next_id = 0;
    // Id of the registration whose RequestChangeNotification is parked. The
    // host loop owns the unreplied message and answers it when keys change.
    u32 parked = 0;
};

// NSI RPC as spoken by the image's winnsi.dll, interface
// {7EA70BCF-48AF-4F6A-8968-6A440754D5FA} version 1.0. Returns PENDING with
// parked set when the request must wait for a key change.
NTSTATUS nsi_rpc(NsiState& state, u32 method, std::span<const u8> input, std::span<u8> output, u32& written,
                 u32& parked);
// Build the reply for a parked request once its table's key set changed.
// Returns false while nothing changed.
bool nsi_complete(NsiState& state, std::span<u8> output, u32& written);
}
