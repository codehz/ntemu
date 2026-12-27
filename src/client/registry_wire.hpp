#pragma once
#include "cm_rpc.hpp"
#include "protocol.hpp"

namespace nt::cm::wire {

// One SCM_RIGHTS slot: borrowed notification event for Watch, otherwise a
// sealed memfd for records that cannot fit in a kernel protocol datagram.
struct Packet {
    proto::BufOut body;
    int storage = -1;
    ~Packet();
    bool pack();
};

bool encode(Packet&, const Request&, Subject);
bool encode(Packet&, NTSTATUS, const Reply&);
bool decode(proto::BufIn&, int& fd, Request&);
NTSTATUS decode(const std::vector<u8>&, int fd, Reply&);

}  // namespace nt::cm::wire
