#include <cassert>
#include <algorithm>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include "wire/process.hpp"

using namespace nt;

int main() {
    LogonToken system{};
    system.kind = 1;
    system.authentication_id = 0x3e7;
    constexpr u8 sid[] = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
    std::memcpy(system.sid, sid, sizeof(sid));
    assert(system.system_account() && !system.service_account());
    system.authentication_id = 0x3e5;
    assert(!system.system_account() && !system.service_account());
    system.sid[8] = 19;
    assert(!system.system_account() && system.service_account() == 19);
    system.authentication_id = 0x3e7;
    assert(!system.system_account() && !system.service_account());
    system.sid[8] = 18;
    system.kind = 2;
    assert(!system.system_account());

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

    // A truncated restriction list must not decode as ordinary inheritance.
    wire::CreateProcess<> request{};
    auto& filter = request.filter.emplace();
    filter.privileges = 1u << 23;
    filter.available_privileges = filter.privileges | (1u << 9);
    filter.restrictions.filtered = filter.restrictions.write_only = true;
    constexpr u8 restricted[] = {1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0};
    assert(filter.restrictions.append(restricted));
    filter.restrictions.package.package_sid = {1, 8, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 7};
    constexpr u8 cap[] = {1, 2, 0, 0, 0, 0, 0, 15, 3, 0, 0, 0, 1, 0, 0, 0};
    assert(filter.restrictions.package.capabilities.append(cap));
    proto::BufOut frame;
    wire::encode(frame, request);
    auto accepts = [&] {
        proto::BufIn in(frame.b);
        auto decoded = wire::request<wire::CreateProcess<>>(in, -1);
        return in.ok && decoded.filter && decoded.filter->restrictions == filter.restrictions &&
               decoded.filter->available_privileges == filter.available_privileges;
    };
    assert(accepts());
    constexpr u8 apps[] = {1,2,0,0,0,0,0,15,2,0,0,0,1,0,0,0};
    constexpr u8 restricted_apps[] = {1,2,0,0,0,0,0,15,2,0,0,0,2,0,0,0};
    const auto ordinary = filter.restrictions;
    auto& package = filter.restrictions.package;
    assert(package.matches_ace(apps) && package.matches_ace(restricted_apps));
    assert(!package.contains(apps) && !package.contains(restricted_apps));
    package.lpac = true;
    assert(!package.matches_ace(apps) && package.matches_ace(restricted_apps));
    assert(package.matches_ace(cap) && package.matches_ace(package.sid()));
    assert(!restrictions_wire::sender_matches(&filter.restrictions, ordinary));
    frame.b.clear();
    wire::encode(frame, request);
    assert(accepts());
    TokenRestrictions malformed{};
    malformed.filtered = malformed.package.lpac = true;
    assert(!malformed.valid());
    proto::BufOut invalid;
    restrictions_wire::put(invalid, malformed);
    invalid.b.back() = 3;
    proto::BufIn bad(invalid.b);
    assert(!restrictions_wire::get(bad, malformed));
    frame.b.pop_back();
    proto::BufIn cut(frame.b);
    wire::request<wire::CreateProcess<>>(cut, -1);
    assert(!cut.ok);
    request.primary = {0x12340004, 1u << 23, (1u << 23) | (1u << 8)};
    auto decode_primary = [&] {
        proto::BufOut encoded;
        wire::encode(encoded, request);
        proto::BufIn in(encoded.b);
        auto decoded = wire::request<wire::CreateProcess<>>(in, -1);
        return in.ok && decoded.primary.handle == request.primary.handle &&
               decoded.primary.activation == request.primary.activation &&
               decoded.primary.privileges == request.primary.privileges &&
               decoded.primary.available_privileges == request.primary.available_privileges;
    };
    assert(!decode_primary()); // A filtered child cannot also replace its primary.
    request.filter.reset();
    assert(decode_primary());
    request.primary.activation = 17;
    assert(!decode_primary()); // Activation and SCM token replacement are mutually exclusive.
    request.primary = {};
    request.primary.activation = 17;
    assert(decode_primary());
    request.console.allocation = NewConsole::Hidden;
    assert(decode_primary());
    request.console.key = "condrv:1:0";
    assert(!decode_primary()); // A new console cannot also inherit an existing binding.
    request.console.key.clear();
    proto::BufOut activation;
    wire::encode(activation, request);
    activation.b.pop_back();
    proto::BufIn partial(activation.b);
    wire::request<wire::CreateProcess<>>(partial, -1);
    assert(!partial.ok);

    int pair[2];
    assert(!socketpair(AF_UNIX, SOCK_SEQPACKET, 0, pair));
    // Trailing bytes outside the declared frame cannot be silently discarded.
    u32 extra[] = {0, 0, 123};
    assert(send(pair[0], extra, sizeof(extra), 0) == sizeof(extra));
    proto::Op op{};
    proto::RecvBuffer storage;
    std::span<const u8> body;
    assert(!proto::recv_message(pair[1], op, body, fd, storage) && errno == EPROTO);

    std::vector<u8> full(proto::kMaxPayload, 0x5a);
    full.back() = 0x7b;
    assert(proto::send_message(pair[0], proto::Op::Window, full));
    assert(proto::recv_message(pair[1], op, body, fd, storage));
    assert(op == proto::Op::Window && fd == -1 && std::ranges::equal(body, full));
    full.push_back(0);
    assert(!proto::send_message(pair[0], op, full) && errno == EMSGSIZE);
    assert(proto::send_message(pair[0], op, {}));
    assert(proto::recv_message(pair[1], op, body, fd, {}) && body.empty());

    int pipefd[2];
    assert(!pipe2(pipefd, O_CLOEXEC | O_NONBLOCK));
    assert(proto::send_message(pair[0], op, packet.b, pipefd[1]));
    assert(proto::recv_message(pair[1], op, body, fd, storage));
    assert(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC);
    assert(write(fd, "x", 1) == 1);
    close(fd);
    char byte;
    assert(read(pipefd[0], &byte, 1) == 1 && byte == 'x');

    // Reject a truncated payload and excess rights without retaining a writer.
    assert(proto::send_message(pair[0], op, packet.b, pipefd[1]));
    assert(!proto::recv_message(pair[1], op, body, fd, {}) && errno == EMSGSIZE && fd == -1 && body.empty());
    int writers[] = {pipefd[1], pipefd[1], pipefd[1]};
    for (size_t count : {2, 3}) {
        alignas(cmsghdr) char rights[CMSG_SPACE(sizeof(writers))]{};
        iovec header{extra, proto::kHeaderSize};
        msghdr msg{};
        msg.msg_iov = &header;
        msg.msg_iovlen = 1;
        msg.msg_control = rights;
        msg.msg_controllen = CMSG_SPACE(count * sizeof(int));
        auto c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(count * sizeof(int));
        std::memcpy(CMSG_DATA(c), writers, count * sizeof(int));
        assert(sendmsg(pair[0], &msg, 0) == ssize_t(proto::kHeaderSize));
        assert(!proto::recv_message(pair[1], op, body, fd, storage) && fd == -1);
        assert(errno == (count == 2 ? EPROTO : EMSGSIZE));
    }
    close(pipefd[1]);
    assert(read(pipefd[0], &byte, 1) == 0);
    close(pipefd[0]);
    assert(!fcntl(pair[1], F_SETFL, O_NONBLOCK));
    assert(!proto::recv_message(pair[1], op, body, fd, storage) && errno == EAGAIN);
    close(pair[0]);
    assert(!proto::recv_message(pair[1], op, body, fd, storage) && errno == ECONNRESET);
    close(pair[1]);
}
