#include "font_wire.h"
#include "protocol.hpp"
#include "vm.hpp"

#include <cerrno>
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

namespace nt {
namespace {
// Only the embedded PE's dispatch thread enters here. The kernel server
// hands off one socket; it never sees the shared buffers or render traffic.
struct Peer {
    int fd;
    u64 address = 0;
};

void drop(Peer* peer) {
    close(peer->fd); // removes the last reference from epoll
    if (peer->address) AddressSpace::get().unmap_view(peer->address);
    delete peer;
}

bool watch(int queue, int fd, Peer* peer) {
    epoll_event event{};
    event.events = EPOLLIN;
    event.data.ptr = peer;
    return !epoll_ctl(queue, EPOLL_CTL_ADD, fd, &event);
}

bool admit(int queue) {
    int fd;
    proto::Op op;
    std::vector<u8> body;
    if (!proto::recv_message(STDOUT_FILENO, op, body, fd) || op != proto::Op::ConnectFont || fd < 0)
        return false;
    auto peer = new Peer{fd};
    int mem = memfd_create("ntemu-font-mailbox", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (mem < 0 || ftruncate(mem, sizeof(FontMessage)) || fcntl(mem, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW) ||
        !ok(AddressSpace::get().map_view(peer->address, sizeof(FontMessage), MEM_MAPPED, PAGE_READWRITE,
                                        mem, 0, true, nullptr)) || !watch(queue, fd, peer) ||
        !proto::send_message(fd, op, {}, mem)) drop(peer);
    if (mem >= 0) close(mem);
    return true;
}
} // namespace

// A single synchronous IOCTL replies to the previous request and borrows
// the next mailbox until the following call. epoll rotates ready clients;
// neither an idle peer nor one that stops reading can block the others.
FontMessage* next_font_request(u8 result) {
    static int queue = -1;
    static Peer* current;
    if (queue < 0) {
        queue = epoll_create1(EPOLL_CLOEXEC);
        if (queue < 0 || !watch(queue, STDOUT_FILENO, nullptr)) return nullptr;
    }
    if (current) {
        if (send(current->fd, &result, 1, MSG_NOSIGNAL) != 1) drop(current);
        current = nullptr;
    }
    for (;;) {
        epoll_event event;
        int n = epoll_wait(queue, &event, 1, -1);
        if (n < 0 && errno == EINTR) continue;
        if (n != 1) return nullptr;
        auto peer = static_cast<Peer*>(event.data.ptr);
        if (!peer) {
            if (!admit(queue)) return nullptr;
            continue;
        }
        u8 byte;
        if ((event.events & (EPOLLHUP | EPOLLERR)) || recv(peer->fd, &byte, 1, 0) != 1) {
            drop(peer);
            continue;
        }
        current = peer;
        return reinterpret_cast<FontMessage*>(peer->address);
    }
}
} // namespace nt
