#include "lrpc.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace nt;
using namespace nt::lrpc;

int main() {
    u8 message[112]{};
    auto put = [&](size_t offset, auto value) {
        std::memcpy(message + offset, &value, sizeof(value));
    };
    Interface expected{{1, 2, 3, 4}, 5};
    put(2, u16(112));
    put(40, 1u);
    put(52, expected);
    put(72, 3u);
    auto bind = parse_bind(message);
    assert(bind && accepts(*bind, expected));
    auto wrong = expected;
    wrong.data[3]++;
    assert(!accepts(*bind, wrong));
    wrong = expected;
    wrong.version++;
    assert(!accepts(*bind, wrong));
    assert(!parse_bind(std::span(message).first(111)));
    put(2, u16(111));
    assert(!parse_bind(message));
    put(2, u16(112));
    for (u32 mask : {0u, 2u}) {
        put(72, mask);
        bind = parse_bind(message);
        assert(bind && !accepts(*bind, expected));
    }

    put(2, u16(104));
    assert(!parse_request(std::span(message).first(104)) && !parse_bind(message));
    put(40, 0u);
    put(2, u16(103));
    assert(!parse_request(std::span(message).first(103)) && !parse_request(message));
    put(2, u16(104));
    auto request = parse_request(message);
    assert(request && request->input.empty());
    put(2, u16(107));
    put(52, 42u);
    put(60, 0x12345678u);
    assert(!parse_request(std::span(message).first(106)));
    request = parse_request(message);
    assert(request && request->opnum == 0x12345678 && request->call_id == 42);
    assert(request->input.data() == message + 104 && request->input.size() == 3);
    std::puts("lrpc codec OK");
}
