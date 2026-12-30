#include "nsi_rpc.hpp"
#include "nsi.hpp"
#include "log.hpp"
#include <algorithm>
#include <cstring>

namespace nt {
namespace {
// NDR64 marshaling of nsisvc.dll's NSI interface. Variable-size members are
// conformant arrays of bytes: an eight-byte referent, the byte count, the data
// and the explicit size the caller passes back.
struct Reader {
    std::span<const u8> bytes;
    bool good = true;

    bool take(void* dest, size_t size) {
        if (size > bytes.size()) return good = false;
        if (dest && size) std::memcpy(dest, bytes.data(), size);
        bytes = bytes.subspan(size);
        return good;
    }
    template<class T> T get() {
        T value{};
        take(&value, sizeof(value));
        return value;
    }
    bool skip(size_t size) { return take(nullptr, size); }
};

struct Writer {
    std::span<u8> bytes;
    size_t used = 0;
    bool good = true;

    bool put(const void* src, size_t size) {
        if (size > bytes.size() - used) return good = false;
        if (src && size) std::memcpy(bytes.data() + used, src, size);
        used += size;
        return good;
    }
    bool word(u32 value) { return put(&value, sizeof(value)); }
};

// The change-notification request as winnsi.dll actually marshals it. The
// first word is zero, then the module identity: the table, the parameter set
// and the module GUID. The trailing words are a null key blob and a scope flag.
struct Module {
    u32 table = 0;
    u32 identity = 0;
    u8 guid[16]{};
    u32 type = 0;
};

bool take_module(Reader& in, Module& module) {
    // Observed opnum 5 payload (44 bytes):
    //   0, 0x20000, table, 0x00010018, 1, <16-byte module GUID>, 0, 1
    u32 head = in.get<u32>();
    u32 marker = in.get<u32>();
    if (!in.good || head || marker != 0x20000) return false;
    module.table = in.get<u32>();
    u32 compound = in.get<u32>();   // 0x00010018: type 24 and scope 1
    module.identity = in.get<u32>();
    if (!in.good || compound != 0x00010018 || module.identity != 1 ||
        !in.take(module.guid, sizeof(module.guid))) return false;
    // Registration ends with a zero marker and a type word; deregistration
    // instead puts its context handle right after the module GUID. Report which
    // shape this is and let the caller consume the remainder.
    // Both requests keep a single flag word after the GUID. Registration stops
    // there and adds a type word; deregistration appends a sixteen-byte context
    // handle whose first word is the booked id.
    u32 flag = in.get<u32>();
    if (!in.good) return false;
    if (in.bytes.size() == 4) {
        module.type = in.get<u32>();
        return in.good && flag == 0 && module.type == 1;
    }
    return flag == 1 && in.bytes.size() == 16;
}

std::vector<u8> key_snapshot(u32 module, u32 table, u32& stride) {
    std::vector<u8> keys;
    stride = 0;
    if (!ok(nsi_key_snapshot(module, table, keys, stride))) {
        stride = 0;
        return {};
    }
    return keys;
}

bool contains(const std::vector<u8>& haystack, u32 stride, std::span<const u8> needle) {
    if (!stride || needle.size() != stride) return false;
    for (size_t offset = 0; offset + stride <= haystack.size(); offset += stride)
        if (!std::memcmp(haystack.data() + offset, needle.data(), stride)) return true;
    return false;
}

}  // namespace

NTSTATUS nsi_rpc(NsiState& state, u32 method, std::span<const u8> input, std::span<u8> output, u32& written,
                 u32& parked) {
    LOG_TRACE("[nsi] op=%u %zu bytes", method, input.size());
    written = 0;
    Reader in{input};
    Writer out{output};
    switch (method) {
    case 5: { // RpcNsiRegisterChangeNotification
        Module module;
        if (!take_module(in, module) || !in.bytes.empty()) return st::INVALID_PARAMETER;
        NsiRegistration registration{};
        std::copy_n(module.guid, sizeof(module.guid), registration.guid);
        registration.table = module.table;
        u32 table = module.table;
        // The NSI module GUID identifies NDIS/IPv4/IPv6; the fifth word carries
        // the module id the device uses.
        registration.module_id = module.identity;
        registration.keys = key_snapshot(registration.module_id, table, registration.stride);
        std::lock_guard guard(*state.lock);
        do { ++state.next_id; } while (!state.next_id || state.registrations.contains(state.next_id));
        u32 id = state.next_id;
        state.registrations.emplace(id, std::move(registration));
        // A context handle: the local id first, then sixteen bytes the runtime
        // echoes back unchanged.
        u32 context[5]{};
        context[0] = id;
        out.put(context, sizeof(context));
        out.word(0);
        written = out.used;
        return st::SUCCESS;
    }
    case 6: { // RpcNsiDeregisterChangeNotification
        Module module;
        if (!take_module(in, module)) return st::INVALID_PARAMETER;
        u32 context[4]{};
        if (!in.take(context, sizeof(context)) || !in.bytes.empty()) return st::INVALID_PARAMETER;
        {
            std::lock_guard guard(*state.lock);
            state.registrations.erase(context[0]);
            if (state.parked == context[0]) state.parked = 0;
        }
        out.put(context, sizeof(context));
        out.word(0);
        written = out.used;
        return st::SUCCESS;
    }
    case 7: { // RpcNsiRequestChangeNotification, parked until a key changes
        u32 context[5]{};
        if (!in.take(context, sizeof(context)) || !in.bytes.empty()) return st::INVALID_PARAMETER;
        std::lock_guard guard(*state.lock);
        auto it = state.registrations.find(context[0]);
        if (it == state.registrations.end()) return st::INVALID_PARAMETER;
        // The first wait after a registration reports the current key set as an
        // initial change, matching IPHLPAPI's InitialNotification contract.
        if (!it->second.delivered) {
            it->second.delivered = true;
            Writer reply{output};
            // Struct_5 key blob and Struct_6 value blob, then the change type.
            u32 pointer = 0, count = 0;
            reply.word(pointer);
            reply.word(count);
            reply.word(pointer);
            reply.word(count);
            reply.word(3);
            if (!reply.good) return st::INVALID_PARAMETER;
            written = reply.used;
            return st::SUCCESS;
        }
        state.parked = parked = context[0];
        return st::PENDING;
    }
    default:
        return st::NOT_SUPPORTED;
    }
}

bool nsi_complete(NsiState& state, std::span<u8> output, u32& written) {
    std::lock_guard guard(*state.lock);
    auto it = state.registrations.find(state.parked);
    if (it == state.registrations.end()) {
        state.parked = 0;
        return false;
    }
    auto& registration = it->second;
    u32 stride = registration.stride;
    if (!stride) {
        state.parked = 0;
        return false;
    }
    auto current = key_snapshot(registration.module_id, registration.table, stride);
    if (current == registration.keys) return false;
    // Report one change per wait, as winnsi re-issues RequestChangeNotification
    // from its completion callback: removals first, then additions.
    std::span<const u8> changed;
    u32 type = 2;
    for (size_t offset = 0; offset + stride <= registration.keys.size(); offset += stride) {
        std::span<const u8> key(registration.keys.data() + offset, stride);
        if (!contains(current, stride, key)) {
            changed = key;
            type = 2;
            break;
        }
    }
    if (changed.empty()) {
        for (size_t offset = 0; offset + stride <= current.size(); offset += stride) {
            std::span<const u8> key(current.data() + offset, stride);
            if (!contains(registration.keys, stride, key)) {
                changed = key;
                type = 1;
                break;
            }
        }
    }
    if (changed.empty()) return false;
    Writer out{output};
    // Struct_5 key blob, Struct_6 value blob, then the change type enum16.
    std::vector<u8> key(changed.begin(), changed.end());
    {
        // A key blob is [pointer, count, bytes, count]. The wire uses the same
        // embedded-array shape as the request structs.
        u32 pointer = 1, count = stride;
        out.word(pointer);
        out.word(count);
        out.put(key.data(), key.size());
        out.word(count);
    }
    out.word(0);            // value blob: absent
    out.word(0);            // its declared size
    out.word(type & 0xffff); // enum16 + padding
    if (!out.good) {
        state.parked = 0;
        return false;
    }
    written = out.used;
    registration.keys = std::move(current);
    state.parked = 0;
    return true;
}
}  // namespace nt
