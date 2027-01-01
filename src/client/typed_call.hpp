#pragma once
#include "kernel_client.hpp"
#include "wire/process.hpp"

namespace nt {
template<class Request> auto KernelClient::typed_call(const Request& request) {
    proto::BufOut out;
    wire::encode(out, request);
    std::span<const u8> bytes;
    int fd = -1;
    call(Request::op, out.b, bytes, -1, &fd);
    return wire::response<Request>(bytes, fd);
}
}  // namespace nt
