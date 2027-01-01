#include "registry_wire.hpp"
#include "key_security.hpp"
#include "kernel_client.hpp"

namespace nt::cm {
NTSTATUS call(const Request& request, Reply& reply, int event_fd) {
    reply = {};
    wire::Packet packet;
    const bool capture = request.op == Command::Open || request.op == Command::Create ||
                         request.op == Command::LoadHive || request.op == Command::SetSecurity;
    const auto subject = capture ? effective_subject() : request.subject;
    if (!wire::encode(packet, request, subject) || (packet.storage >= 0 && event_fd >= 0))
        return st::INVALID_PARAMETER;
    std::span<const u8> bytes;
    int fd = -1;
    client().registry(packet.body.b, bytes, event_fd >= 0 ? event_fd : packet.storage, fd);
    return wire::decode(bytes, fd, reply);
}
}  // namespace nt::cm
