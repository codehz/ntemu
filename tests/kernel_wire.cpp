#include <cassert>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include "wire/process.hpp"

using namespace nt;

int main() {
    auto packet = wire::success(wire::LookupReply{{37}, 0x101, 2});
    auto valid = wire::response<wire::LookupHandle>(packet.b, -1);
    assert(ok(valid.status) && valid.body.object.value == 37 && valid.body.access == 0x101);
    for (size_t n = 0; n < packet.b.size(); ++n) {
        std::vector<u8> partial(packet.b.begin(), packet.b.begin() + n);
        assert(!ok(wire::response<wire::LookupHandle>(partial, -1).status));
    }
    int fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    assert(fd >= 0 && !ok(wire::response<wire::LookupHandle>(packet.b, fd).status));
    assert(fcntl(fd, F_GETFD) < 0 && errno == EBADF);
    auto created = wire::success(wire::CreateReply{});
    assert(!ok(wire::response<wire::CreateProcess<>>(created.b, -1).status));

    int pair[2];
    assert(!socketpair(AF_UNIX, SOCK_SEQPACKET, 0, pair));
    // Trailing bytes outside the declared frame cannot be silently discarded.
    u32 extra[] = {0, 0, 123};
    assert(send(pair[0], extra, sizeof(extra), 0) == sizeof(extra));
    proto::Op op{};
    assert(!proto::recv_message(pair[1], op, packet.b, fd));
    close(pair[0]);
    close(pair[1]);
}
