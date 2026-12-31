#include <cassert>
#include "server/user_input.hpp"

using namespace nt;

int main() {
    server::UserInput queue;
    auto post = [&](PostedMessage msg) { assert(queue.post(msg, 10000)); };
    auto wheel = [](int delta, u32 axis = 0x20a, u32 flags = 0, u64 hwnd = 1, u64 point = 42) {
        return PostedMessage{axis, 0, (u32(delta) << 16) | flags, point, hwnd};
    };
    auto take = [&](u32 filter = 0, bool remove = true) {
        PostedMessage msg;
        assert(queue.take(msg, [&](const auto& m) { return !filter || m.message == filter; },
                          [&] { return remove; }));
        return msg;
    };

    // A busy window must get the whole burst, then the very next key and click.
    for (u32 i = 1; i <= 200; ++i) {
        auto msg = wheel(-120, 0x20a, 8);
        msg.time = i;
        post(msg);
    }
    post({0x100, 201, 27});
    post({0x201, 202, 1});
    auto burst = take();
    assert(burst.message == 0x20a && burst.wparam == wheel(-24000, 0x20a, 8).wparam && burst.time == 200);
    assert(take().message == 0x100 && take().message == 0x201 && !queue.present());

    post(wheel(30, 0x20e));
    post(wheel(90, 0x20e));
    post(wheel(-120, 0x20e));
    post(wheel(-120));
    post(wheel(-120, 0x20a, 4));
    post(wheel(-120, 0x20a, 4, 2));
    post(wheel(-120, 0x20a, 4, 2, 43));
    assert(take().wparam == wheel(120).wparam);
    assert(take().message == 0x20e && take().message == 0x20a);
    assert(u16(take().wparam) == 4 && take().hwnd == 2 && take().lparam == 43);
    assert(!queue.present());

    for (int sign : {-1, 1}) {
        post(wheel(sign * 32760));
        post(wheel(sign * 120));
        assert(i16(take().wparam >> 16) == sign * 32760);
        assert(i16(take().wparam >> 16) == sign * 120);
    }

    post(wheel(60));
    auto peek = take(0, false);
    post({0x100});
    take(0x100);
    post(wheel(60));
    assert(take().wparam == peek.wparam && take().wparam == wheel(60).wparam);
    assert(!queue.present());
}
