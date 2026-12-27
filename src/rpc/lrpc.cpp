#include "lrpc.hpp"

#include <cstring>

namespace nt::lrpc {
namespace {
constexpr size_t total_offset = 2;
constexpr size_t interface_offset = 52;
constexpr size_t opnum_offset = 60;
constexpr size_t bind_size = kind_offset + 72;
constexpr size_t input_offset = kind_offset + 64;
static_assert(bind_size == 112 && input_offset == 104);
static_assert(sizeof(Interface) == 20 && interface_offset + sizeof(Interface) == syntax_mask_offset);
static_assert(syntax_mask_offset + sizeof(u32) <= bind_size && opnum_offset + sizeof(u32) <= input_offset);

template<class T>
T load(std::span<const u8> message, size_t offset) {
    T value;
    std::memcpy(&value, message.data() + offset, sizeof(value));
    return value;
}
}  // namespace

std::optional<Bind> parse_bind(std::span<const u8> message) {
    if (message.size() < bind_size || load<u16>(message, total_offset) != bind_size ||
        load<u32>(message, kind_offset) != 1) return std::nullopt;
    return Bind{load<Interface>(message, interface_offset), load<u32>(message, syntax_mask_offset)};
}

bool accepts(const Bind& bind, const Interface& require, u32 needed_mask_bit) {
    return bind.interface == require && (bind.syntax_mask & needed_mask_bit);
}

std::optional<Request> parse_request(std::span<const u8> message) {
    if (message.size() < input_offset) return std::nullopt;
    auto total = load<u16>(message, total_offset);
    if (total < input_offset || total > message.size() || load<u32>(message, kind_offset) != 0)
        return std::nullopt;
    return Request{load<u32>(message, opnum_offset), message.subspan(input_offset, total - input_offset),
                   load<u32>(message, call_id_offset)};
}
}  // namespace nt::lrpc
