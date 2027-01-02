#include "server/condrv_queue.hpp"
#include <cassert>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>

using namespace nt;
using namespace nt::driver_io;

namespace {
Fd snapshot(std::span<const u8> bytes) {
    Fd fd;
    fd.value = ::memfd_create("captured", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    assert(fd.value >= 0 && ::write(fd.value, bytes.data(), bytes.size()) == ssize_t(bytes.size()));
    assert(!::fcntl(fd.value, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK));
    return fd;
}

void partial_write(int runtime, int driver, u32 ni, u32 no) {
    std::vector<u8> original(ni + no, 0x5a);
    original[ni - 1] = 0x41;
    server::ConDrvQueue queue;
    condrv::Descriptor d{};
    d.input_size = ni;
    d.output_size = no;
    u64 id;
    if (original.size() > InlineLimit) id = queue.push(d, {}, {}, -1, snapshot(original));
    else id = queue.push(d, {original.begin(), original.begin() + ni}, {original.begin() + ni, original.end()}, -1);
    assert(id);
    Work sent{id, 12, 34, 56, Op::Control, 0x123, ni, no};
    assert(queue.send_head(runtime, sent) == Progress::Done);
    Work work{};
    Payload payload;
    assert(receive_work(driver, work, payload));
    Buffers buffers;
    assert(buffers.bind(work, std::move(payload)));
    assert(buffers.input.back() == 0x41);
    buffers.output.front() = 1;
    buffers.output.back() = 2;
    if (payload.fd.value >= 0) {
        u8 unchanged;
        assert(::pread(payload.fd.value, &unchanged, 1, ni) == 1 && unchanged == 0x5a);
    }
    assert(buffers.finish(driver, work.id, st::SUCCESS, 2));
    Completion completion;
    assert(receive_result(runtime, completion) == Progress::Done);
    assert(queue.complete_native(std::move(completion)));
    Payload result;
    NTSTATUS status;
    u64 info;
    assert(queue.take(id, status, info, result) && status == st::SUCCESS && info == 2);
    if (result.fd.value >= 0) {
        result.bytes.resize(no);
        assert(::pread(result.fd.value, result.bytes.data(), no, 0) == no);
    }
    std::vector<u8> expected(no, 0x5a);
    expected.front() = 1;
    expected.back() = 2;
    assert(result.bytes == expected);
}
} // namespace

int main() {
    int sockets[2];
    assert(!::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets));
    partial_write(sockets[0], sockets[1], 17, InlineLimit - 17);
    partial_write(sockets[0], sockets[1], InlineLimit - 2, 3);
    partial_write(sockets[0], sockets[1], 17, InlineLimit + 1);
    ::close(sockets[0]);
    ::close(sockets[1]);

    // An unsent request must not return the client's input as a result on EOF.
    server::ConDrvQueue queue;
    condrv::Descriptor d{};
    d.input_size = InlineLimit + 1;
    auto fd = snapshot(std::vector<u8>(d.input_size));
    int borrowed = fd.value;
    auto id = queue.push(d, {}, {}, -1, std::move(fd));
    queue.disconnect();
    Payload result;
    NTSTATUS status;
    u64 info;
    assert(queue.take(id, status, info, result) && status == st::PIPE_DISCONNECTED);
    assert(result.fd.value == -1 && ::fcntl(borrowed, F_GETFD) == -1);
}
