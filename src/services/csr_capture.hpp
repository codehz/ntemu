#pragma once
#include "abi/csr_layout.hpp"
#include <cstring>
#include <span>
#include <vector>

namespace nt::csr {
// ntdll!CsrClientCallServer has already added the connection delta to
// captured pointers. Only the offsets refer to the inline PORT_MESSAGE.
struct Capture {
    u64 base = 0;
    std::vector<u8> bytes;
    u32 count = 0;

    template<class T> static T load(const u8* p) {
        T value;
        std::memcpy(&value, p, sizeof(value));
        return value;
    }
    bool contains(u64 address, u64 length) const {
        u64 offset = address - base;
        return offset >= 0x20 + count * sizeof(u64) && offset <= bytes.size() && length <= bytes.size() - offset;
    }
    bool slot(u64 field) const {
        for (u32 i = 0; i < count; ++i)
            if (load<u64>(bytes.data() + 0x20 + i * sizeof(u64)) == field) return true;
        return false;
    }
    NTSTATUS decode(std::span<const u8> message, std::span<const u8> view) {
        base = load<u64>(message.data() + 0x28);
        if (!base) return st::SUCCESS;
        u64 offset = base - reinterpret_cast<u64>(view.data());
        if ((offset & 7) || offset > view.size() || view.size() - offset < 0x20) return st::ACCESS_VIOLATION;
        auto p = view.data() + offset;
        u32 size = load<u32>(p);
        if (size < 0x20 || size > view.size() - offset) return st::INVALID_PARAMETER;
        bytes.assign(p, p + size);
        count = load<u32>(bytes.data() + 0x10);
        if (count > (size - 0x20) / 8 || count > message.size() / 8) return st::INVALID_PARAMETER;
        for (u32 i = 0; i < count; ++i) {
            u64 field = load<u64>(bytes.data() + 0x20 + 8 * i);
            if (!field) continue;
            if ((field & 7) || field < csr_layout::msg::Data || field > message.size() - 8)
                return st::INVALID_PARAMETER;
            if (!contains(load<u64>(message.data() + field), 0)) return st::ACCESS_VIOLATION;
        }
        return st::SUCCESS;
    }
};
} // namespace nt::csr
