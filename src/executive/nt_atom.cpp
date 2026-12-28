#include <algorithm>
#include <cstring>
#include "boot.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {

NTSTATUS lookup(Call& c, bool add, u32 flags = 0) {
    auto& vm = AddressSpace::get();
    auto bytes = c.arg32(1);
    if (flags & ~1u || !bytes || bytes > 510 || bytes % 2) return st::INVALID_PARAMETER;
    if (!vm.readable(c.arg(0), bytes) || !vm.writable(c.arg(2), sizeof(u16))) return st::ACCESS_VIOLATION;
    std::u16string_view name(gp<char16_t>(c.arg(0)), bytes / 2);
    u16 id = 0;
    auto status = add ? client().add_atom(name, id, flags != 0) : client().find_atom(name, id);
    if (ok(status)) *gp<u16>(c.arg(2)) = id;
    return status;
}

NTSYS(NtAddAtom) { return lookup(c, true); }
NTSYS(NtAddAtomEx) { return lookup(c, true, c.arg32(3)); }
NTSYS(NtFindAtom) { return lookup(c, false); }
NTSYS(NtDeleteAtom) { return client().delete_atom(c.arg32(0)); }

NTSYS(NtQueryInformationAtom) {
    auto& vm = AddressSpace::get();
    auto kind = c.arg32(1), size = c.arg32(3);
    auto buffer = c.arg(2), length = c.arg(4);
    if (kind > 1) return st::INVALID_INFO_CLASS;
    if (length && !vm.writable(length, sizeof(u32))) return st::ACCESS_VIOLATION;
    if (kind == 1) {
        std::vector<u16> ids;
        auto status = client().list_atoms(ids);
        if (!ok(status)) return status;
        u32 needed = 4 + ids.size() * 2;
        if (length) *gp<u32>(length) = needed;
        if (size < 4) return st::INFO_LENGTH_MISMATCH;
        u32 count = std::min<u32>((size - 4) / 2, ids.size());
        if (!vm.writable(buffer, 4 + count * 2)) return st::ACCESS_VIOLATION;
        *gp<u32>(buffer) = ids.size();
        if (count) std::memcpy(gp<u16>(buffer + 4), ids.data(), count * 2);
        return size < needed ? st::BUFFER_TOO_SMALL : st::SUCCESS;
    }
    std::u16string name;
    u16 refs;
    bool pinned;
    auto status = client().query_atom(c.arg32(0), name, &refs, &pinned);
    if (!ok(status)) return status;
    // ATOM_BASIC_INFORMATION: UsageCount, Flags, NameLength, Name[].
    u32 bytes = name.size() * 2;
    if (length) *gp<u32>(length) = 6 + bytes;
    if (size < 6) return st::INFO_LENGTH_MISMATCH;
    if (!vm.writable(buffer, std::min(size, 8 + bytes))) return st::ACCESS_VIOLATION;
    auto info = gp<u16>(buffer);
    info[0] = refs;
    info[1] = pinned;
    info[2] = bytes;
    if (size < 6 + bytes) return st::BUFFER_TOO_SMALL;
    std::memcpy(info + 3, name.data(), bytes);
    if (size >= 8 + bytes) info[3 + name.size()] = 0;
    return st::SUCCESS;
}

}  // namespace
}  // namespace nt
