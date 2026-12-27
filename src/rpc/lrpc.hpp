#pragma once
#include <optional>
#include <span>

#include "nt.hpp"

namespace nt::lrpc {
inline constexpr size_t kind_offset = 40;
inline constexpr size_t call_id_offset = 52;
inline constexpr size_t syntax_mask_offset = 72;

struct Interface {
    u32 data[4];
    u32 version;
    bool operator==(const Interface&) const = default;
};
struct Bind {
    Interface interface;
    u32 syntax_mask;
};
struct Request {
    u32 opnum;
    std::span<const u8> input;
    u32 call_id;
};

std::optional<Bind> parse_bind(std::span<const u8> message);
std::optional<Request> parse_request(std::span<const u8> message);
bool accepts(const Bind& bind, const Interface& require, u32 needed_mask_bit = 1);
}  // namespace nt::lrpc
