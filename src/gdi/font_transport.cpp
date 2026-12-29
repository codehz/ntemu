#include "font_wire.h"
#include "kernel_client.hpp"

#include <cerrno>
#include <chrono>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

namespace nt {
namespace {
FontMessage* mailbox;
int channel = -1;
u64 generation;

void disconnect() {
    if (mailbox) munmap(mailbox, sizeof(FontMessage));
    mailbox = nullptr;
    close(channel);
    channel = -1;
}

bool readable() {
    using namespace std::chrono;
    auto deadline = steady_clock::now() + seconds(15);
    pollfd socket{channel, POLLIN, 0};
    for (;;) {
        auto remaining = ceil<milliseconds>(deadline - steady_clock::now()).count();
        if (remaining <= 0) return false;
        int ready = poll(&socket, 1, static_cast<int>(remaining));
        if (ready < 0 && errno == EINTR) continue;
        return ready > 0 && (socket.revents & POLLIN);
    }
}
} // namespace

// Reconnect only at a logical font boundary. A failure inside an operation
// must never replay an old face ID against another DirectWrite factory.
u64 font_session() {
    if (is_font_host) return 0;
    if (channel >= 0) {
        pollfd socket{channel, 0, 0};
        if (poll(&socket, 1, 0) <= 0) return generation;
        disconnect();
    }
    channel = client().connect_font(generation);
    if (channel < 0) return 0;
    int memory = -1;
    proto::Op op;
    std::vector<u8> body;
    if (readable() && proto::recv_message(channel, op, body, memory) && op == proto::Op::ConnectFont && memory >= 0) {
        void* view = mmap(nullptr, sizeof(FontMessage), PROT_READ | PROT_WRITE, MAP_SHARED, memory, 0);
        if (view != MAP_FAILED) mailbox = static_cast<FontMessage*>(view);
    }
    if (memory >= 0) close(memory);
    if (!mailbox) {
        disconnect();
        return 0;
    }
    return generation;
}

FontMessage* font_mailbox() { return mailbox; }

bool font_request(FontOp op) {
    if (!mailbox) return false;
    mailbox->op = op;
    u8 byte = 1;
    ssize_t sent;
    do { sent = send(channel, &byte, 1, MSG_NOSIGNAL); } while (sent < 0 && errno == EINTR);
    if (sent == 1 && readable() && recv(channel, &byte, 1, 0) == 1) return byte == 1;
    disconnect();
    return false;
}
} // namespace nt
