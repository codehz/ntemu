// Native x64 AFD TLI endpoints. Layouts: System Informer phnt/include/ntafd.h.
#include "afd.hpp"
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <algorithm>
#include <fstream>
#include <ifaddrs.h>
#include <net/if.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <poll.h>
#include "ntsync.hpp"
#include <cerrno>
#include "log.hpp"
#include "vm.hpp"

namespace nt {
namespace {
struct Selection {
    std::mutex mu;
    std::shared_ptr<Event> event;
    u32 mask = 0, occurred = 0;
    NTSTATUS connect_error = st::SUCCESS;
    u64 watch = 0;
    ~Selection() { unwatch_socket(watch); }
};

struct Endpoint : File {
    u16 family = AF_INET;
    socklen_t address_size() const { return family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in); }
    std::vector<u8> context;
    std::shared_ptr<Selection> selection;
    bool nonblocking = false;
    bool randomize_port = false;
    bool stream = false;
    bool listening = false;
    bool connected = false;
    std::atomic<bool> accepting = false;
    u32 sequence = 0;
    std::map<u32, int> incoming;
    ~Endpoint() override {
        for (auto [seq, accepted] : incoming) ::close(accepted);
    }
    Endpoint() { dev = Dev::Afd; }
};

bool arm_selection(Endpoint& ep) {
    auto& selection = ep.selection;
    if (!selection) return true;
    // An unconnected TCP fd is already writable/hung up on Linux. Arm it
    // only when connect or accept installs a live connection.
    if (ep.stream && !ep.listening && !ep.connected) return true;
    std::lock_guard lock(selection->mu);
    if (selection->watch) return true;
    short interest = 0;
    auto mask = selection->mask;
    u32 readable = ep.listening ? 128 : 1;
    if (mask & readable) interest |= POLLIN;
    if (mask & 2) interest |= POLLPRI;
    if (mask & 4) interest |= POLLOUT;
    if (mask & 8) interest |= POLLRDHUP;
    if (!interest && !(mask & 16)) return true;
    selection->watch = watch_socket(ep.fd, interest, [weak = std::weak_ptr(selection), readable](int re) {
        auto state = weak.lock();
        if (!state) return;
        std::lock_guard lk(state->mu);
        state->watch = 0;
        u32 events = 0;
        if (re & POLLIN) events |= readable;
        if (re & POLLPRI) events |= 2;
        if (re & POLLOUT) events |= 4;
        if (re & (POLLHUP | POLLRDHUP)) events |= 8;
        if (re & POLLERR) events = 16;
        state->occurred |= events & state->mask;
        if (state->occurred) ntsync::event_set(state->event->sync_fd);
    });
    return selection->watch != 0;
}

void connection_result(Endpoint& ep, NTSTATUS status) {
    std::lock_guard lock(ep.mu);
    ep.connected = ok(status);
    if (!ep.selection || status == st::CANCELLED) return;
    {
        auto& state = *ep.selection;
        std::lock_guard lk(state.mu);
        if (state.mask & (ok(status) ? 64u : 256u)) {
            state.occurred |= ok(status) ? 64u : 256u;
            state.connect_error = status;
            ntsync::event_set(state.event->sync_fd);
        }
    }
    if (ep.connected) arm_selection(ep);
}
struct OpenPacket {
    u32 next;
    u8 flags, name_length;
    u16 value_length;
    char name[16];
    u32 endpoint_flags, group, family, type, protocol, transport_length;
};
struct Buffer { u32 length, pad; u64 data; };
struct DatagramInfo { u64 buffers; u32 count, flags, tdi_flags, pad; u64 address, length; };
struct SendInfo { u64 buffers; u32 count, flags; u8 tdi[72]; u32 length, pad; u64 address; };
// SEND_MESSAGE supplies lengths and flags by value, RECEIVE_MESSAGE by pointer.
struct MessageInfo { DatagramInfo datagram; u64 control, length, flags; };
struct ControlHeader { u64 length; u32 level, type; };
static_assert(sizeof(MessageInfo) == 64 && sizeof(ControlHeader) == 16);
static_assert(sizeof(OpenPacket) == 48 && sizeof(Buffer) == 16);
static_assert(sizeof(DatagramInfo) == 40 && sizeof(SendInfo) == 104);

}  // namespace

void SocketMessage::finish_message() {
    if (address_length) {
        export_address(source, destination, msg.msg_namelen);
        *address_length = msg.msg_namelen;
    }
    if (!message_flags) return;
    u32 flags = (msg.msg_flags & MSG_TRUNC ? 0x100 : 0) | (msg.msg_flags & MSG_CTRUNC ? 0x200 : 0);
    u32 used = 0;
    for (auto* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
        bool v4 = c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO;
        if (!v4 && !(c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO)) continue;
        ControlHeader header{sizeof(ControlHeader) + (v4 ? 8 : 20), v4 ? 0u : 41u, 19};
        if (header.length > control_capacity - used) {
            flags |= 0x200; // MSG_CTRUNC
            break;
        }
        auto dest = control_out + used;
        std::memcpy(dest, &header, sizeof(header));
        dest += sizeof(header);
        if (v4) {
            in_pktinfo info;
            std::memcpy(&info, CMSG_DATA(c), sizeof(info));
            std::memcpy(dest, &info.ipi_addr, 4);
            std::memcpy(dest + 4, &info.ipi_ifindex, 4);
        } else std::memcpy(dest, CMSG_DATA(c), 20);
        used += std::min<u32>(control_capacity - used, CMSG_ALIGN(header.length));
    }
    *control_length = used;
    *message_flags = flags;
}

NTSTATUS socket_error(int error = errno) {
    switch (error) {
        case EADDRINUSE: return 0xc000020a; // STATUS_ADDRESS_ALREADY_EXISTS
        case ECONNREFUSED: return 0xc0000236;
        case ECONNRESET: return 0xc000020d;
        case ENOTCONN: return 0xc000020c; // STATUS_CONNECTION_DISCONNECTED
        case ECONNABORTED: return 0xc0000241;
        case ETIMEDOUT: return 0xc00000b5;
        case EISCONN: return 0xc0000238;
        case ESHUTDOWN: case EPIPE: return 0xc000020c;
        case ENETUNREACH: return 0xc000023c;
        case EHOSTUNREACH: return 0xc000023d;
        case EAFNOSUPPORT: case EPROTONOSUPPORT: case ENOPROTOOPT: case EOPNOTSUPP: return st::NOT_SUPPORTED;
        case ENETDOWN: return 0xc00000c4; // STATUS_UNEXPECTED_NETWORK_ERROR
        case EALREADY: case EINPROGRESS: return st::DEVICE_NOT_READY;
        case EBADF: case ENOTSOCK: return st::INVALID_HANDLE;
        case EPERM: return st::ACCESS_DENIED;
        case EINVAL: return st::INVALID_PARAMETER;
        case ECANCELED: return st::CANCELLED;
        case EADDRNOTAVAIL: return st::INVALID_ADDRESS;
        case EACCES: return st::ACCESS_DENIED;
        case EAGAIN: return st::DEVICE_NOT_READY;
        case EMSGSIZE: return st::BUFFER_OVERFLOW;
        case ENOBUFS: return st::INSUFFICIENT_RESOURCES;
        default: return st::UNSUCCESSFUL;
    }
}

void export_address(void* dest, const sockaddr_storage& address, socklen_t len) {
    std::memcpy(dest, &address, len);
    if (address.ss_family == AF_INET6) std::memcpy(dest, &kWinInet6, sizeof(kWinInet6));
}

namespace {
// Snapshot the guest address before translating the Windows address family.
NTSTATUS import_address(sockaddr_storage& addr, u64 src, u32 size, u16 family) {
    auto len = family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
    if (size < len) return st::INVALID_PARAMETER;
    std::memcpy(&addr, gp<void>(src), len);
    if (addr.ss_family != (family == AF_INET6 ? kWinInet6 : AF_INET)) return st::INVALID_PARAMETER;
    addr.ss_family = family;
    return st::SUCCESS;
}

// Match the process, not an impersonated RPC caller. Service SIDs are fixed at
// process creation, including the extra SIDs of a shared service host.
bool rpc_service_process() {
    static const bool restricted = [] {
        // S-1-5-80 plus SHA-1 of the uppercase UTF-16LE name (handle_process.cpp).
        constexpr ServiceSid mapper{1, 6, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0,
            0xc6, 0xc0, 0x12, 0x1f, 0x46, 0x13, 0x01, 0x36, 0x03, 0xce,
            0x5a, 0xe6, 0x38, 0xea, 0xe7, 0x5a, 0x62, 0x80, 0xb5, 0xcd};
        constexpr ServiceSid rpcss{1, 6, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0,
            0x0a, 0xd8, 0x62, 0x3a, 0xd9, 0xc6, 0x0f, 0x18, 0x1b, 0x65,
            0xb5, 0xeb, 0xd6, 0x6d, 0x2f, 0x8b, 0x78, 0x83, 0x39, 0x5c};
        auto matches = [&](const ServiceSid& sid) { return sid == mapper || sid == rpcss; };
        auto token = current_primary_token();
        std::lock_guard lock(token->mu);
        const auto& state = token->state;
        return matches(state.service_sid) || std::any_of(state.extra_sids.begin(), state.extra_sids.end(), matches);
    }();
    return restricted;
}

bool rpc_local_address(const sockaddr_storage& address, bool allow_ephemeral) {
    if (address.ss_family == AF_INET) {
        const auto& v4 = reinterpret_cast<const sockaddr_in&>(address);
        return (ntohl(v4.sin_addr.s_addr) >> 24) == 127 ||
               (allow_ephemeral && !v4.sin_port && v4.sin_addr.s_addr == INADDR_ANY);
    }
    if (address.ss_family == AF_INET6) {
        const auto& v6 = reinterpret_cast<const sockaddr_in6&>(address);
        return IN6_IS_ADDR_LOOPBACK(&v6.sin6_addr) ||
               (allow_ephemeral && !v6.sin6_port && IN6_IS_ADDR_UNSPECIFIED(&v6.sin6_addr));
    }
    return false;
}

// GetAcceptExSockaddrs returns the beginning of each aligned address slot
// and reads its actual sockaddr length from the last two bytes.
void write_address(u64 slot, u32 capacity, const sockaddr_storage& address, u16 length) {
    export_address(gp<void>(slot), address, length);
    std::memcpy(gp<void>(slot + capacity - sizeof(length)), &length, sizeof(length));
}

struct AcceptRequest {
    u8 san, aligned, pad[6];
    u64 handle;
    u32 initial, local, remote;
};
static_assert(sizeof(AcceptRequest) == 32);

NTSTATUS accept_ex(Endpoint& listener, u64 in, u32 size, u64 out, u32 capacity,
                   std::unique_ptr<SocketMessage>& pending) {
    if (size < sizeof(AcceptRequest) || !listener.listening) return st::INVALID_PARAMETER;
    AcceptRequest request;
    std::memcpy(&request, gp<void>(in), sizeof(request));
    auto minimum = listener.address_size() + 16;
    if (request.remote < minimum || (request.local && request.local < minimum) ||
        u64(request.initial) + request.local + request.remote > capacity) return st::INVALID_PARAMETER;
    NTSTATUS s;
    auto target = ref_as<File>(request.handle, ObjType::File, s);
    if (!target || target->dev != File::Dev::Afd || target.get() == &listener) return st::INVALID_HANDLE;
    auto peer = std::static_pointer_cast<Endpoint>(target);
    std::unique_lock lock(peer->mu, std::try_to_lock);
    if (!lock || !peer->stream || peer->listening || peer->family != listener.family) return st::INVALID_PARAMETER;
    sockaddr_storage current{};
    socklen_t len = sizeof(current);
    if (::getsockname(peer->fd, reinterpret_cast<sockaddr*>(&current), &len) ||
        reinterpret_cast<sockaddr_in&>(current).sin_port ||
        peer->accepting.exchange(true)) return st::INVALID_PARAMETER;
    auto op = std::make_unique<SocketMessage>();
    auto* msg = op.get();
    // Release the reservation on every path, including submission failure and cancellation.
    auto reservation = std::shared_ptr<Endpoint>(peer.get(), [peer](Endpoint*) { peer->accepting = false; });
    op->attach = [reservation, msg, request, out]() -> NTSTATUS {
        sockaddr_storage local{};
        socklen_t len = sizeof(local);
        if (::getsockname(msg->accepted_fd, reinterpret_cast<sockaddr*>(&local), &len)) return socket_error();
        std::lock_guard lk(reservation->mu);
        if (::dup3(msg->accepted_fd, reservation->fd, O_CLOEXEC) < 0) return socket_error();
        reservation->connected = true;
        arm_selection(*reservation);
        if (request.local) write_address(out + request.initial, request.local, local, len);
        write_address(out + request.initial + request.local, request.remote, msg->destination, msg->peer_length);
        return st::SUCCESS;
    };
    op->accepted = [msg, request, out](int fd, u32&) -> NTSTATUS {
        msg->accepted_fd = fd;
        if (!request.initial) return msg->attach();
        msg->buffers.push_back({gp<void>(out), request.initial});
        msg->msg.msg_iov = msg->buffers.data();
        msg->msg.msg_iovlen = 1;
        return st::PENDING;
    };
    pending = std::move(op);
    return st::PENDING;
}

NTSTATUS message_control(SocketMessage& packet, const MessageInfo& args) {
    auto& vm = AddressSpace::get();
    auto& msg = packet.msg;
    if (!packet.sending) {
        if (!vm.writable(args.length, 4) || !vm.writable(args.flags, 4)) return st::ACCESS_VIOLATION;
        packet.control_length = gp<u32>(args.length);
        packet.message_flags = gp<u32>(args.flags);
        packet.control_capacity = *packet.control_length;
        if (packet.control_capacity && !vm.writable(args.control, packet.control_capacity)) return st::ACCESS_VIOLATION;
        packet.control_out = gp<u8>(args.control);
        msg.msg_control = packet.control;
        msg.msg_controllen = sizeof(packet.control);
        return st::SUCCESS;
    }
    if (!args.length) return st::SUCCESS;
    if (args.length > sizeof(packet.control) || args.length < sizeof(ControlHeader)) return st::INVALID_PARAMETER;
    if (!vm.readable(args.control, args.length)) return st::ACCESS_VIOLATION;
    ControlHeader header;
    std::memcpy(&header, gp<void>(args.control), sizeof(header));
    // IP_PKTINFO_EX appends a DWORD to the address and interface index.
    if ((header.type != 19 && header.type != 51) || (header.level != 0 && header.level != 41))
        return st::NOT_SUPPORTED;
    bool v4 = header.level == 0;
    size_t expected = sizeof(header) + (v4 ? 8 : 20) + (header.type == 51 ? 4 : 0);
    if (header.length != expected || args.length < header.length ||
        args.length > CMSG_ALIGN(header.length)) return st::INVALID_PARAMETER;
    size_t bytes = v4 ? sizeof(in_pktinfo) : sizeof(in6_pktinfo);
    msg.msg_control = packet.control;
    msg.msg_controllen = CMSG_SPACE(bytes);
    auto c = CMSG_FIRSTHDR(&msg);
    c->cmsg_len = CMSG_LEN(bytes);
    c->cmsg_level = v4 ? IPPROTO_IP : IPPROTO_IPV6;
    c->cmsg_type = v4 ? IP_PKTINFO : IPV6_PKTINFO;
    auto data = gp<u8>(args.control) + sizeof(header);
    if (v4) {
        in_pktinfo info{};
        std::memcpy(&info.ipi_spec_dst, data, 4);
        std::memcpy(&info.ipi_ifindex, data + 4, 4);
        std::memcpy(CMSG_DATA(c), &info, sizeof(info));
    } else std::memcpy(CMSG_DATA(c), data, bytes);
    return st::SUCCESS;
}

NTSTATUS transfer(Endpoint& ep, bool send, bool stream, u64 in, u32 size, u64& info,
                  std::unique_ptr<SocketMessage>& pending, bool message = false) {
    if (size < (message ? sizeof(MessageInfo) : stream ? 20 : send ? sizeof(SendInfo) : sizeof(DatagramInfo)))
        return st::INVALID_PARAMETER;
    auto& vm = AddressSpace::get();
    auto& args = *gp<const DatagramInfo>(in);
    if (!args.count || args.count > 1024) return st::INVALID_PARAMETER;
    if (!vm.readable(args.buffers, args.count * sizeof(Buffer))) return st::ACCESS_VIOLATION;
    auto packet = std::make_unique<SocketMessage>();
    packet->sending = send;
    if (!send && (args.tdi_flags & 0x80)) packet->flags |= MSG_PEEK;
    auto& msg = packet->msg;
    packet->buffers.reserve(args.count);
    for (u32 i = 0; i < args.count; ++i) {
        auto b = gp<const Buffer>(args.buffers)[i];
        if (b.length && !(send ? vm.readable(b.data, b.length) : vm.writable(b.data, b.length)))
            return st::ACCESS_VIOLATION;
        packet->buffers.push_back({gp<void>(b.data), b.length});
    }
    msg.msg_iov = packet->buffers.data();
    msg.msg_iovlen = args.count;
    if (message) {
        auto status = message_control(*packet, *gp<const MessageInfo>(in));
        if (!ok(status)) return status;
    }
    if (send && !stream && (!message || args.address)) {
        auto address = message ? args.address : gp<const SendInfo>(in)->address;
        auto length = message ? args.length : gp<const SendInfo>(in)->length;
        if (!vm.readable(address, ep.address_size())) return st::ACCESS_VIOLATION;
        auto s = import_address(packet->destination, address, length, ep.family);
        if (!ok(s)) return s;
        msg.msg_name = &packet->destination;
        msg.msg_namelen = ep.address_size();
    } else if (!stream && args.address) {
        if (!vm.writable(args.length, 4) || !vm.writable(args.address, ep.address_size())) return st::ACCESS_VIOLATION;
        packet->address_length = gp<u32>(args.length);
        if (*packet->address_length < ep.address_size()) return st::BUFFER_TOO_SMALL;
        packet->source = gp<void>(args.address);
        msg.msg_name = &packet->destination;
        msg.msg_namelen = ep.address_size();
    }
    auto n = send ? ::sendmsg(ep.fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT)
                  : ::recvmsg(ep.fd, &msg, MSG_DONTWAIT | packet->flags);
    if (ep.selection && (!send || (n < 0 && errno == EAGAIN))) {
        int error = errno;
        arm_selection(ep);
        errno = error;
    }
    if (n < 0) {
        if (errno == EAGAIN && (!ep.nonblocking || (args.flags & 2))) {
            pending = std::move(packet);
            return st::PENDING;
        }
        return socket_error();
    }
    packet->finish_message();
    info = n;
    // Only a synchronous nonblocking send reports a short prefix immediately.
    // Overlapped stream sends own the remaining buffers until completion.
    if (send && stream && (!ep.nonblocking || (args.flags & 2)) && packet->advance_send(n)) {
        pending = std::move(packet);
        return st::PENDING;
    }
    return msg.msg_flags & MSG_TRUNC ? st::BUFFER_OVERFLOW : st::SUCCESS;
}

// The TLI provider uses a pointer for SET and the IOCTL output buffer for GET.
// Never pass Windows level/option numbers straight through to Linux.
NTSTATUS transport_option(Endpoint& ep, u64 in, u32 size, u64 out, u32 capacity, u64& info) {
    int fd = ep.fd;
    if (size < 32) return st::INVALID_PARAMETER;
    auto* args = gp<const u32>(in);
    auto type = args[0], level = args[1], option = args[2];
    LOG_TRACE("[afd] transport type %u level %x option %x", type, level, option);
    if (level == 0xffff && option == 0x3005) { // SO_RANDOMIZE_PORT
        // Linux already randomizes ephemeral port selection. Preserve the
        // caller's preference separately from the kernel's allocation policy.
        if (type == 2) {
            if (capacity < 4) return st::BUFFER_TOO_SMALL;
            *gp<u32>(out) = ep.randomize_port;
            info = 4;
            return st::SUCCESS;
        }
        if (type != 1) return st::NOT_SUPPORTED;
        auto ptr = *gp<u64>(in + 16);
        if (*gp<u64>(in + 24) < 4) return st::INVALID_PARAMETER;
        if (!AddressSpace::get().readable(ptr, 4)) return st::ACCESS_VIOLATION;
        int reuse = 0;
        socklen_t len = sizeof(reuse);
        if (::getsockopt(fd, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, &reuse, &len)) return socket_error();
        if (reuse && *gp<u32>(ptr)) return st::INVALID_PARAMETER;
        ep.randomize_port = *gp<u32>(ptr) != 0;
        return st::SUCCESS;
    }
    if (type == 3 && !level && option == 0x98000011) { // SIO_TCP_INITIAL_RTO
        auto ptr = *gp<u64>(in + 16), len = *gp<u64>(in + 24);
        if (len < 3) return st::INVALID_PARAMETER;
        if (!AddressSpace::get().readable(ptr, 3)) return st::ACCESS_VIOLATION;
        // Linux computes the initial RTT itself. TCP_SYNCNT permits at least
        // one SYN retry; zero restores the system default, 255 leaves it alone.
        int retries = *gp<u8>(ptr + 2);
        if (retries == 255) return st::SUCCESS;
        if (!retries && !(std::ifstream("/proc/sys/net/ipv4/tcp_syn_retries") >> retries))
            return st::UNSUCCESSFUL;
        if (retries == 254) retries = 1;
        return ::setsockopt(fd, IPPROTO_TCP, TCP_SYNCNT, &retries, sizeof(retries)) ? socket_error() : st::SUCCESS;
    }
    if (type == 3 && !level && option == 0xc8000019) { // SIO_ADDRESS_LIST_SORT
        auto ptr = *gp<u64>(in + 16), len = *gp<u64>(in + 24);
        // WSPIoctl passes a SOCKET_ADDRESS_LIST. Only the descriptors move;
        // their sockaddr buffers can be inside the list allocation or external.
        struct Entry { u64 ptr; u32 size, pad; };
        static_assert(sizeof(Entry) == 16);
        auto& vm = AddressSpace::get();
        if (len < 8) return st::INVALID_PARAMETER;
        if (!vm.readable(ptr, len)) return st::ACCESS_VIOLATION;
        auto count = *gp<u32>(ptr);
        if (!count || count > (len - 8) / sizeof(Entry)) return st::INVALID_PARAMETER;
        auto bytes = 8 + count * sizeof(Entry);
        if (bytes > capacity) return st::BUFFER_TOO_SMALL;
        auto precedence = [](const sockaddr_in6& addr) {
            auto& ip = addr.sin6_addr;
            if (IN6_IS_ADDR_LOOPBACK(&ip)) return 50;
            if (IN6_IS_ADDR_V4MAPPED(&ip)) return 35;
            if ((ip.s6_addr[0] & 0xfe) == 0xfc) return 3;
            if (ip.s6_addr[0] == 0x20 && ip.s6_addr[1] == 2) return 30;
            return 40;
        };
        struct Ranked { Entry entry; int priority; };
        std::vector<Ranked> list;
        for (u32 i = 0; i < count; ++i) {
            Entry entry;
            std::memcpy(&entry, gp<void>(ptr + 8 + i * sizeof(entry)), sizeof(entry));
            sockaddr_in6 addr;
            if (entry.size != sizeof(addr)) return st::INVALID_PARAMETER;
            if (!vm.readable(entry.ptr, sizeof(addr))) return st::ACCESS_VIOLATION;
            std::memcpy(&addr, gp<void>(entry.ptr), sizeof(addr));
            if (addr.sin6_family != kWinInet6) return st::INVALID_PARAMETER;
            list.push_back({entry, precedence(addr)});
        }
        std::stable_sort(list.begin(), list.end(), [](auto& a, auto& b) { return a.priority > b.priority; });
        std::memmove(gp<void>(out), gp<void>(ptr), 8);
        for (u32 i = 0; i < count; ++i)
            std::memcpy(gp<void>(out + 8 + i * sizeof(Entry)), &list[i].entry, sizeof(Entry));
        info = bytes;
        return st::SUCCESS;
    }
    struct Option { u32 level, name; int host_level, host_name; bool boolean; };
    static constexpr Option options[] = {
        {0xffff, 4, SOL_SOCKET, SO_REUSEADDR, true},
        {0xffff, 8, SOL_SOCKET, SO_KEEPALIVE, true},
        {0xffff, 0x20, SOL_SOCKET, SO_BROADCAST, true},
        {0xffff, 0x80, SOL_SOCKET, SO_LINGER, false},
        {0xffff, 0x100, SOL_SOCKET, SO_OOBINLINE, true},
        {0xffff, 0x3007, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, true},
        {0, 3, IPPROTO_IP, IP_TOS, false},
        {0, 4, IPPROTO_IP, IP_TTL, false},
        {0, 19, IPPROTO_IP, IP_PKTINFO, true},
        {6, 1, IPPROTO_TCP, TCP_NODELAY, true},
        {6, 3, IPPROTO_TCP, TCP_KEEPIDLE, false},
        {6, 16, IPPROTO_TCP, TCP_KEEPCNT, false},
        {6, 17, IPPROTO_TCP, TCP_KEEPINTVL, false},
        {41, 4, IPPROTO_IPV6, IPV6_UNICAST_HOPS, false},
        {41, 19, IPPROTO_IPV6, IPV6_RECVPKTINFO, true},
        {41, 27, IPPROTO_IPV6, IPV6_V6ONLY, true},
    };
    for (auto& opt : options) {
        if (level != opt.level || option != opt.name) continue;
        bool is_linger = level == 0xffff && option == 0x80;
        linger delay{};
        int value = 0;
        void* data = is_linger ? static_cast<void*>(&delay) : &value;
        socklen_t length = is_linger ? sizeof(delay) : sizeof(value);
        if (type == 1) {
            auto ptr = *gp<u64>(in + 16), len = *gp<u64>(in + 24);
            auto need = opt.boolean && len < 4 ? 1u : 4u;
            if (len < need || !AddressSpace::get().readable(ptr, need)) return st::INVALID_PARAMETER;
            if (is_linger) delay = {*gp<u16>(ptr), *gp<u16>(ptr + 2)};
            else value = need == 1 ? *gp<u8>(ptr) : *gp<int>(ptr);
            if (level == 0xffff && option == 0x3007 && value && ep.randomize_port) return st::INVALID_PARAMETER;
            return ::setsockopt(fd, opt.host_level, opt.host_name, data, length) ? socket_error() : st::SUCCESS;
        }
        if (type != 2) return st::NOT_SUPPORTED;
        if (capacity < 4) return st::BUFFER_TOO_SMALL;
        if (::getsockopt(fd, opt.host_level, opt.host_name, data, &length)) return socket_error();
        if (is_linger) {
            *gp<u16>(out) = delay.l_onoff;
            *gp<u16>(out + 2) = delay.l_linger;
        } else *gp<int>(out) = value;
        info = 4;
        return st::SUCCESS;
    }
    return st::NOT_SUPPORTED;
}

// SIO_ADDRESS_LIST_QUERY: mswsock converts this packed TRANSPORT_ADDRESS
// to SOCKET_ADDRESS_LIST and uses the total count to size a retry.
NTSTATUS address_list(u16 family, u64 out, u32 capacity, u64& info) {
    if (family != AF_INET && family != kWinInet6) return st::INVALID_PARAMETER;
    if (capacity < 4) return st::BUFFER_TOO_SMALL;
    ifaddrs* links;
    if (getifaddrs(&links)) return socket_error();
    int host = family == AF_INET ? AF_INET : AF_INET6;
    u16 length = host == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
    u32 count = 0;
    info = 4;
    bool overflow = false;
    for (auto link = links; link; link = link->ifa_next) {
        if (!(link->ifa_flags & IFF_UP) || !link->ifa_addr || link->ifa_addr->sa_family != host) continue;
        ++count;
        if (capacity - info < 2u + length) {
            overflow = true;
            continue;
        }
        auto dest = gp<u8>(out + info);
        u16 payload = length - 2;
        std::memcpy(dest, &payload, 2);
        std::memcpy(dest + 2, &family, 2);
        std::memcpy(dest + 4, reinterpret_cast<const u8*>(link->ifa_addr) + 2, payload);
        info += 2 + length;
    }
    freeifaddrs(links);
    std::memcpy(gp<void>(out), &count, 4);
    return overflow ? st::BUFFER_OVERFLOW : st::SUCCESS;
}
}  // namespace

NTSTATUS afd_open(std::shared_ptr<File>& file, u64 ea, u32 size) {
    auto ep = std::make_shared<Endpoint>();
    if (size) {
        if (size < sizeof(OpenPacket) || !AddressSpace::get().readable(ea, size)) return st::INVALID_PARAMETER;
        OpenPacket p;
        std::memcpy(&p, gp<void>(ea), sizeof(p));
        if (p.name_length != 15 || std::memcmp(p.name, "AfdOpenPacketXX", 16) || p.value_length < 24 ||
            p.value_length > size - 24) return st::INVALID_PARAMETER;
        LOG_TRACE("[afd] family %u type %u protocol %u transport %u", p.family, p.type, p.protocol, p.transport_length);
        ep->stream = p.type == SOCK_STREAM;
        u32 protocol = ep->stream ? IPPROTO_TCP : IPPROTO_UDP;
        if ((p.family != AF_INET && p.family != kWinInet6) || (!ep->stream && p.type != SOCK_DGRAM) ||
            (p.protocol && p.protocol != protocol) || p.transport_length) return st::NOT_SUPPORTED;
        ep->family = p.family == kWinInet6 ? AF_INET6 : AF_INET;
        ep->fd = ::socket(ep->family, p.type | SOCK_CLOEXEC, protocol);
        if (ep->fd < 0) return socket_error();
        ep->owns_fd = true;
        if (ep->family == AF_INET6) {
            int only = 1;
            if (::setsockopt(ep->fd, IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof(only))) return socket_error();
        }
    }
    file = std::move(ep);
    return st::SUCCESS;
}

NTSTATUS afd_ioctl(File& file, u32 code, u64 in, u32 size, u64 out, u32 capacity,
                   u64& info, std::unique_ptr<SocketMessage>& pending) {
    auto& ep = static_cast<Endpoint&>(file);
    LOG_TRACE("[afd] ioctl %x input %u output %u", code, size, capacity);
    auto& vm = AddressSpace::get();
    // SUPER_CONNECT uses the method-neither output slot as its send buffer.
    if ((size && !vm.readable(in, size)) || (capacity &&
        !(code == 0x120c7 ? vm.readable(out, capacity) : vm.writable(out, capacity)))) return st::ACCESS_VIOLATION;
    if (code == 0x12024) return afd_poll(in, size, out, capacity, info, pending);
    if (code == 0x120b3) {
        if (size < 2) return st::INVALID_PARAMETER;
        return address_list(*gp<u16>(in), out, capacity, info);
    }
    std::unique_lock lk(ep.mu);
    switch (code) {
        case 0x12037: // QUERY_HANDLES: TLI endpoints have no separate TDI file objects.
            if (size < 4 || capacity < 16) return st::INVALID_PARAMETER;
            std::memset(gp<void>(out), 0, 16);
            info = 16;
            return st::SUCCESS;
        case 0x12087: { // EVENT_SELECT
            if (size < 12) return st::INVALID_PARAMETER;
            auto mask = *gp<u32>(in + 8);
            if (!mask) {
                ep.selection.reset();
                return st::SUCCESS;
            }
            NTSTATUS s;
            auto event = ref_as<Event>(*gp<u64>(in), ObjType::Event, s);
            if (!event) return s;
            ep.selection = std::make_shared<Selection>();
            ep.selection->event = std::move(event);
            ep.selection->mask = mask;
            return arm_selection(ep) ? st::SUCCESS : st::INSUFFICIENT_RESOURCES;
        }
        case 0x1208b: { // ENUM_NETWORK_EVENTS
            if (capacity < 56) return st::BUFFER_TOO_SMALL;
            std::memset(gp<void>(out), 0, 56);
            if (ep.selection) {
                std::lock_guard lock(ep.selection->mu);
                *gp<u32>(out) = ep.selection->occurred;
                // AFD_EVENT_SELECT_INFO has one NTSTATUS per event bit.
                if (ep.selection->occurred & 256) gp<NTSTATUS>(out + 4)[8] = ep.selection->connect_error;
                if (ep.selection->occurred & 16) gp<NTSTATUS>(out + 4)[4] = socket_error(ECONNRESET);
                ep.selection->occurred = 0;
                if (size >= 8 && *gp<u64>(in)) ntsync::event_reset(ep.selection->event->sync_fd);
            }
            info = 56;
            return st::SUCCESS;
        }
        case 0x120bf: return transport_option(ep, in, size, out, capacity, info);
        case 0x12047: // SET_CONTEXT
            if (!size || size > 65536) return st::INVALID_PARAMETER;
            ep.context.assign(gp<u8>(in), gp<u8>(in) + size);
            return st::SUCCESS;
        case 0x12043: // GET_CONTEXT
            if (ep.context.empty()) return st::INVALID_PARAMETER;
            if (capacity < ep.context.size()) return st::BUFFER_TOO_SMALL;
            info = ep.context.size();
            std::memcpy(gp<void>(out), ep.context.data(), info);
            return st::SUCCESS;
        case 0x120c7: // SUPER_CONNECT_INFO_TL
        case 0x12007: { // CONNECT_JOIN_INFO_TL
            u32 offset = code == 0x120c7 ? 2 : 24;
            // Hybrid providers use a TRANSPORT_ADDRESS at +4: count,
            // address length, then the address type and payload.
            if (code == 0x120c7 && size >= 26 && *gp<u32>(in + 4) == 1 && *gp<u16>(in + 8) == size - 12)
                offset = 10;
            if (size < offset + sizeof(sockaddr_in)) return st::INVALID_PARAMETER;
            if (code == 0x12007 && size >= 46 && *gp<u32>(in + 24) == 1)
                offset = 30;
            if (code == 0x120c7 && !ep.stream) return st::INVALID_PARAMETER;
            std::shared_ptr<File> target;
            auto* endpoint = &ep;
            if (ep.fd < 0 && code == 0x12007) {
                NTSTATUS s;
                target = ref_as<File>(*gp<u64>(in + 16), ObjType::File, s);
                if (!target || target->dev != File::Dev::Afd || target->fd < 0) return st::INVALID_HANDLE;
                endpoint = static_cast<Endpoint*>(target.get());
            }
            sockaddr_storage addr{};
            auto s = import_address(addr, in + offset, size - offset, endpoint->family);
            if (!ok(s)) return s;
            if (endpoint->stream) {
                pending = std::make_unique<SocketMessage>();
                pending->connect_target = std::move(target);
                pending->peer_length = endpoint->address_size();
                pending->connecting = true;
                pending->connected = [endpoint](NTSTATUS status) { connection_result(*endpoint, status); };
                pending->destination = addr;
                if (code == 0x120c7 && capacity) {
                    pending->buffers.push_back({gp<void>(out), capacity});
                    pending->msg.msg_iov = pending->buffers.data();
                    pending->msg.msg_iovlen = 1;
                }
                return st::PENDING;
            }
            return ::connect(endpoint->fd, reinterpret_cast<sockaddr*>(&addr), endpoint->address_size()) ? socket_error() : st::SUCCESS;
        }
        case 0x1200b: { // START_LISTEN
            if (size < 8 || !ep.stream) return st::INVALID_PARAMETER;
            if (rpc_service_process()) {
                // listen can implicitly bind an unbound socket or promote a client bind.
                sockaddr_storage local{};
                socklen_t len = sizeof(local);
                if (::getsockname(ep.fd, reinterpret_cast<sockaddr*>(&local), &len)) return socket_error();
                if (!rpc_local_address(local, false)) return st::ACCESS_DENIED;
            }
            auto backlog = std::min(*gp<u32>(in + 4), static_cast<u32>(SOMAXCONN));
            if (::listen(ep.fd, backlog)) return socket_error();
            ep.listening = true;
            arm_selection(ep);
            return st::SUCCESS;
        }
        case 0x12083:
            return accept_ex(ep, in, size, out, capacity, pending);
        case 0x1200c: // WAIT_FOR_LISTEN
        case 0x12090: { // WAIT_FOR_LISTEN_LIFO
            if (!ep.stream || capacity < 4 + ep.address_size()) return st::INVALID_PARAMETER;
            pending = std::make_unique<SocketMessage>();
            pending->accepted = [&ep, out, msg = pending.get()](int fd, u32& bytes) {
                std::lock_guard lock(ep.mu);
                ep.incoming.emplace(++ep.sequence, fd);
                *gp<u32>(out) = ep.sequence;
                export_address(gp<void>(out + 4), msg->destination, msg->peer_length);
                bytes = 4 + msg->peer_length;
                return st::SUCCESS;
            };
            return st::PENDING;
        }
        case 0x12010: { // ACCEPT: attach the selected connection to a fresh endpoint
            if (size < 16) return st::INVALID_PARAMETER;
            auto it = ep.incoming.find(*gp<u32>(in + 4));
            if (it == ep.incoming.end()) return st::INVALID_PARAMETER;
            NTSTATUS s;
            auto target = ref_as<File>(*gp<u64>(in + 8), ObjType::File, s);
            if (!target || target->dev != File::Dev::Afd || target.get() == &ep) return st::INVALID_HANDLE;
            auto& peer = static_cast<Endpoint&>(*target);
            std::unique_lock peer_lock(peer.mu, std::try_to_lock);
            if (!peer_lock || !peer.stream) return st::INVALID_PARAMETER;
            if (::dup3(it->second, peer.fd, O_CLOEXEC) < 0) return socket_error();
            ::close(it->second);
            ep.incoming.erase(it);
            peer.connected = true;
            arm_selection(peer);
            arm_selection(ep);
            return st::SUCCESS;
        }
        case 0x1202b: { // PARTIAL_DISCONNECT
            if (size < 4) return st::INVALID_PARAMETER;
            auto mode = *gp<u32>(in);
            if (mode & 4) { // AFD_ABORTIVE_DISCONNECT: shutdown would send a FIN.
                linger option{1, 0};
                return ::setsockopt(ep.fd, SOL_SOCKET, SO_LINGER, &option, sizeof(option)) ? socket_error() : st::SUCCESS;
            }
            int how = (mode & 7) == 1 ? SHUT_WR : (mode & 7) == 2 ? SHUT_RD : SHUT_RDWR;
            return ::shutdown(ep.fd, how) ? socket_error() : st::SUCCESS;
        }
        case 0x12033: { // QUERY_RECEIVE_INFO
            if (capacity < 8) return st::BUFFER_TOO_SMALL;
            int bytes = 0;
            if (::ioctl(ep.fd, FIONREAD, &bytes)) return socket_error();
            *gp<u64>(out) = bytes;
            info = 8;
            return st::SUCCESS;
        }
        case 0x12003: { // BIND
            if (size < 4 || capacity < ep.address_size()) return st::INVALID_PARAMETER;
            sockaddr_storage addr{};
            auto s = import_address(addr, in + 4, size - 4, ep.family);
            if (!ok(s)) return s;
            // TCP clients can reserve a wildcard ephemeral port before connect.
            // UDP has no listen step: even a port-zero bind admits datagrams.
            if (rpc_service_process() && !rpc_local_address(addr, ep.stream)) return st::ACCESS_DENIED;
            if (::bind(ep.fd, reinterpret_cast<sockaddr*>(&addr), ep.address_size())) return socket_error();
            [[fallthrough]];
        }
        case 0x1203f: // GET_REMOTE_ADDRESS
        case 0x1202f: { // GET_ADDRESS
            if (capacity < ep.address_size()) return st::BUFFER_TOO_SMALL;
            sockaddr_storage address{};
            socklen_t len = sizeof(address);
            auto* ptr = reinterpret_cast<sockaddr*>(&address);
            int rc = code == 0x1203f ? ::getpeername(ep.fd, ptr, &len) : ::getsockname(ep.fd, ptr, &len);
            if (rc) return socket_error();
            export_address(gp<void>(out), address, len);
            info = len;
            return st::SUCCESS;
        }
        case 0x1203b: // SET_INFORMATION
            if (size < 9) return st::INVALID_PARAMETER;
            if (*gp<u32>(in) == 6 || *gp<u32>(in) == 7) {
                if (size < 12) return st::INVALID_PARAMETER;
                int opt = *gp<u32>(in) == 6 ? SO_RCVBUF : SO_SNDBUF;
                return ::setsockopt(ep.fd, SOL_SOCKET, opt, gp<void>(in + 8), 4) ? socket_error() : st::SUCCESS;
            }
            if (*gp<u32>(in) != 2) return st::NOT_SUPPORTED;
            ep.nonblocking = *gp<u8>(in + 8) != 0;
            return st::SUCCESS;
        case 0x1207b: { // GET_INFORMATION
            if (size < 4 || capacity < 16) return st::INVALID_PARAMETER;
            u32 type = *gp<u32>(in), value = 0;
            if (type == 3 || type == 5) value = 65507;
            else if (type == 6 || type == 7) {
                socklen_t len = sizeof(value);
                if (::getsockopt(ep.fd, SOL_SOCKET, type == 6 ? SO_RCVBUF : SO_SNDBUF, &value, &len)) return socket_error();
            } else if (type != 10) return st::NOT_SUPPORTED;
            *gp<u64>(out) = type;
            *gp<u64>(out + 8) = value;
            info = 16;
            return st::SUCCESS;
        }
        case 0x12017: case 0x1201f:
            return transfer(ep, code == 0x1201f, true, in, size, info, pending);
        case 0x1201b: case 0x12023:
            return transfer(ep, code == 0x12023, false, in, size, info, pending);
        case 0x120cf: case 0x120d3:
            return transfer(ep, code == 0x120d3, false, in, size, info, pending, true);
        default: return st::INVALID_DEVICE_REQUEST;
    }
}
}  // namespace nt
