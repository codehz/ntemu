#include <poll.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <deque>
#include <mutex>
#include <unordered_map>

#include "boot.hpp"
#include "dns_rpc.hpp"
#include "scm_rpc.hpp"
#include "epm_rpc.hpp"
#include "winhttp_rpc.hpp"
#include "log.hpp"
#include "fs.hpp"
#include "ipc.hpp"
#include "ipc_attributes.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {

constexpr u32 kLimit = 56 * 1024;
constexpr u32 kLpcLimit = 0x3b8;
constexpr NTSTATUS kMessageTooLong = 0xc000002f;
constexpr u32 kReply = 1, kSyncRequest = 0x20000;
struct Message {
    u16 length, total, type, info;
    u64 pid, tid;
    u32 id, pad;
    u64 view;
};
static_assert(sizeof(Message) == 40);

using Clock = std::chrono::steady_clock;
using Deadline = Clock::time_point;

NTSTATUS deadline_for(u64 timeout, Deadline& until) {
    until = Deadline::max();
    if (!timeout) return st::SUCCESS;
    if (!AddressSpace::get().readable(timeout, sizeof(i64))) return st::ACCESS_VIOLATION;
    i64 value = *gp<i64>(timeout);
    auto now = Clock::now();
    u64 ticks = value < 0 ? 0 - static_cast<u64>(value) :
        std::max<i64>(0, value - static_cast<i64>(system_time_100ns()));
    if (ticks < static_cast<u64>((Deadline::max() - now).count()) / 100)
        until = now + std::chrono::nanoseconds(ticks * 100);
    return st::SUCCESS;
}

// The broker owns readiness. Reading the shared eventfd would steal wakes from
// other receivers. Close only our SCM_RIGHTS copy, including on interruption.
NTSTATUS wait_ready(int fd, Deadline until) {
    if (fd < 0) return st::UNSUCCESSFUL;
    pollfd p{fd, POLLIN, 0};
    NTSTATUS status;
    for (;;) {
        if (thread_terminating()) {
            status = st::THREAD_IS_TERMINATING;
            break;
        }
        auto now = Clock::now();
        if (now >= until) {
            status = st::TIMEOUT;
            break;
        }
        auto ms = std::chrono::ceil<std::chrono::milliseconds>(until - now).count();
        // Thread termination need not signal this port.
        int n = ::poll(&p, 1, static_cast<int>(std::min<i64>(ms, 100)));
        if (!n || (n < 0 && errno == EINTR)) continue;
        status = n > 0 && (p.revents & POLLIN) ? st::SUCCESS : st::UNSUCCESSFUL;
        break;
    }
    ::close(fd);
    return status;
}

NTSTATUS simple(IpcAction action, u64 port, u32 id = 0) {
    Ipc io;
    io.action = action;
    io.port = port;
    io.id = id;
    int fd;
    return client().ipc(io, fd);
}

// For Collect the first descriptor comes from the initiating RPC. Only the
// retrieval operation may be retried; never re-send a request or reply.
NTSTATUS retrieve(Ipc& io, IpcAction action, u64 port, u32 capacity, Deadline until,
                  u32 id = 0, int fd = -1) {
    for (;;) {
        if (fd >= 0) {
            auto s = wait_ready(fd, until);
            if (s != st::SUCCESS) {
                simple(IpcAction::Cancel, port, id ? id : io.id);
                return s;
            }
        }
        io = {};
        io.action = action;
        io.port = port;
        io.capacity = capacity;
        io.id = id;
        auto s = client().ipc(io, fd);
        if (s == st::PENDING) continue;
        // There is no guest-visible Collect operation for synchronous calls.
        if (id && s == st::BUFFER_TOO_SMALL) simple(IpcAction::Cancel, port, id);
        return s;
    }
}

NTSTATUS capture_message(u64 ptr, Ipc& io, Message& header, u64 capacity = kLimit) {
    auto& vm = AddressSpace::get();
    if (capacity < sizeof(Message)) return st::BUFFER_TOO_SMALL;
    if (!vm.readable(ptr, sizeof(Message))) return st::ACCESS_VIOLATION;
    header = *gp<Message>(ptr);
    if (header.total < sizeof(Message) + header.length) return st::INVALID_PARAMETER;
    if (header.total > kLimit) return kMessageTooLong;
    if (header.total > capacity) return st::BUFFER_TOO_SMALL;
    if (!vm.readable(ptr, header.total)) return st::ACCESS_VIOLATION;
    io.data.assign(gp<u8>(ptr), gp<u8>(ptr) + header.total);
    return st::SUCCESS;
}

void publish(u64 out, const Ipc& io, u32 attrs) {
    auto port = std::make_shared<Port>();
    port->server_obj = io.port;
    port->name = io.name;
    *gp<u64>(out) = handles().insert(port, 0x1f0001, attrs & (OBJ_INHERIT | OBJ_PROTECT_CLOSE));
}

NTSTATUS create(Call& c, bool alpc) {
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(0), sizeof(u64))) return st::ACCESS_VIOLATION;
    Ipc io;
    io.action = IpcAction::Create;
    auto s = namespace_path(c.arg(1), io.name);
    if (!ok(s)) return s;
    u32 attrs = handle_attributes(c.arg(1));
    io.flags = attrs;
    if (alpc) {
        // ALPC_PORT_ATTRIBUTES.MaxMessageLength follows Flags and SecurityQos.
        if (c.arg(2) && !vm.readable(c.arg(2), 24)) return st::ACCESS_VIOLATION;
        io.size = c.arg(2) ? *gp<u64>(c.arg(2) + 16) : 0;
        if (!io.size) io.size = kLimit;
    } else {
        io.size = c.arg32(3) ? c.arg32(3) : kLpcLimit;
    }
    if (io.size > kLimit) return kMessageTooLong;
    auto name = io.name;
    int fd;
    s = client().ipc(io, fd);
    if (ok(s)) {
        io.name = std::move(name);
        publish(c.arg(0), io, attrs);
    }
    return s;
}

struct Connection {
    u64 out, name, attrs, message, length, send_attrs, receive_attrs, timeout;
    bool alpc, extended;
    u64 max_message = 0;
};

NTSTATUS connect_port(const Connection& args) {
    auto& vm = AddressSpace::get();
    if (!vm.writable(args.out, sizeof(u64)) ||
        (args.max_message && !vm.writable(args.max_message, sizeof(u32))) ||
        (args.length && !vm.writable(args.length, args.extended ? sizeof(u64) : sizeof(u32))))
        return st::ACCESS_VIOLATION;
    Deadline until;
    auto s = deadline_for(args.timeout, until);
    if (!ok(s)) return s;
    Ipc io;
    io.action = IpcAction::Connect;
    if (args.extended) {
        s = namespace_path(args.name, io.name);
        if (!ok(s)) return s;
        io.flags = handle_attributes(args.name);
    } else {
        if (!vm.readable(args.name, sizeof(UnicodeString))) return st::ACCESS_VIOLATION;
        io.name = read_ustr(args.name);
        io.flags = OBJ_CASE_INSENSITIVE;
    }
    u32 attrs = handle_attributes(args.attrs);
    u64 length = 0;
    if (args.length) length = args.extended ? *gp<u64>(args.length) : *gp<u32>(args.length);
    if (!args.alpc && length > kLimit - sizeof(Message)) return kMessageTooLong;
    if (args.alpc && args.message) {
        Message header;
        s = capture_message(args.message, io, header, args.length ? length : kLimit);
        if (!ok(s)) return s;
        if (!args.length) length = header.total;
    } else {
        if (args.alpc) length = 0;
        Message header{};
        header.length = length;
        header.total = sizeof(header) + length;
        io.data.resize(header.total);
        std::memcpy(io.data.data(), &header, sizeof(header));
        if (length) {
            if (!vm.readable(args.message, length)) return st::ACCESS_VIOLATION;
            std::memcpy(io.data.data() + sizeof(header), gp<void>(args.message), length);
        }
    }
    length = std::min<u64>(length, kLimit);
    if (length && !vm.writable(args.message, length)) return st::ACCESS_VIOLATION;
    s = ipc_capture(0, args.send_attrs, io);
    if (!ok(s)) return s;
    int fd;
    s = client().ipc(io, fd);
    if (s != st::PENDING) return s;
    u64 port = io.port;
    u32 max_message = io.size;
    u32 skip = args.alpc ? 0 : sizeof(Message);
    u32 capacity = args.message ? length + skip : kLimit;
    s = retrieve(io, IpcAction::Collect, port, capacity, until, io.id, fd);
    if (args.length && (s == st::SUCCESS || s == st::BUFFER_TOO_SMALL)) {
        u32 total = s == st::SUCCESS ? io.data.size() : io.capacity;
        u32 actual = total >= skip ? total - skip : 0;
        if (args.extended) *gp<u64>(args.length) = actual;
        else *gp<u32>(args.length) = actual;
    }
    if (s == st::SUCCESS) s = ipc_deliver(port, args.receive_attrs, io);
    if (s != st::SUCCESS) {
        client().release_object(port);
        return s;
    }
    if (args.message && io.data.size() > skip)
        std::memcpy(gp<void>(args.message), io.data.data() + skip, io.data.size() - skip);
    if (args.max_message) *gp<u32>(args.max_message) = max_message;
    io.port = port;
    publish(args.out, io, attrs);
    return st::SUCCESS;
}

// LPC omits the listener handle from Accept. The thread accepting need not be
// the listening thread. Keep only a weak association, never a port reference.
std::mutex listeners_mu;
std::unordered_map<u32, std::weak_ptr<Port>> listeners;

NTSTATUS accept_port(Call& c, bool alpc) {
    bool accept = c.flag(alpc ? 8 : 3);
    if (accept && !AddressSpace::get().writable(c.arg(0), sizeof(u64))) return st::ACCESS_VIOLATION;
    if (!alpc && (c.arg(4) || c.arg(5))) return st::NOT_SUPPORTED;
    Message header;
    Ipc io;
    auto s = capture_message(c.arg(alpc ? 6 : 2), io, header);
    if (!ok(s)) return s;
    std::shared_ptr<Port> listener;
    if (alpc) {
        listener = ref_as<Port>(c.arg(1), ObjType::Port, s);
        if (!listener) return s;
    } else {
        std::lock_guard guard(listeners_mu);
        auto it = listeners.find(header.id);
        if (it == listeners.end() || !(listener = it->second.lock())) return st::INVALID_HANDLE;
    }
    io.action = IpcAction::Accept;
    io.port = listener->server_obj;
    io.context = c.arg(alpc ? 5 : 1);
    io.flags = (accept ? 1u : 0u) | (alpc ? 2u : 0u);
    io.id = header.id;
    if (alpc) {
        s = ipc_capture(io.port, c.arg(7), io);
        if (!ok(s)) return s;
    }
    int fd;
    s = client().ipc(io, fd);
    if (!alpc) {
        std::lock_guard guard(listeners_mu);
        listeners.erase(header.id);
    }
    if (ok(s) && accept) publish(c.arg(0), io, alpc ? handle_attributes(c.arg(3)) : 0);
    return s;
}

NTSTATUS lpc_connect(Call& c, bool secure) {
    int shift = secure ? 1 : 0;
    if (c.arg(3) || c.arg(4 + shift) || (secure && c.arg(4))) return st::NOT_SUPPORTED;
    return connect_port({c.arg(0), c.arg(1), 0, c.arg(6 + shift), c.arg(7 + shift),
                         0, 0, 0, false, false, c.arg(5 + shift)});
}

struct LocalService {
    std::u16string_view name;
    u32 interface[5];
    decltype(&dns_rpc) call;
};
constexpr LocalService services[] = {
    {u"\\RPC CONTROL\\DNSRESOLVER", {0x45776b01, 0x44855956, 0x28f4809f, 0x2901d6f7, 2}, dns_rpc},
    {u"\\RPC CONTROL\\LSASSPIRPC", {0x4f32adc8, 0x4a046052, 0x3c290187, 0xf09620cf, 1}, nullptr},
    {u"\\RPC CONTROL\\NTSVCS", {0x367abb81, 0x35f19844, 0xf09832ad, 0x03100038, 2}, scm_rpc},
    {u"\\RPC CONTROL\\EPMAPPER", {0xe1af8308, 0x11c95d1f, 0x0008a491, 0xfaa0142b, 3}, epm_rpc},
    {u"\\RPC CONTROL\\NTEMU-WINHTTP", {0x3473dd4d, 0x40062e88, 0x5722ba9c, 0x10dd0909, 0x10005}, winhttp_rpc},
};

struct LocalRpcPort final : Port {
    explicit LocalRpcPort(const LocalService& service) : service(service) {}
    const LocalService& service;
    std::atomic<bool> bound = false;
    std::mutex lock;
    struct Reply { std::vector<u8> data; u64 context; };
    std::deque<Reply> replies;
    std::shared_ptr<Object> completion;
    u64 key = 0;
    u32 sequence = 0;
    std::unordered_map<u64, u32> contexts;
    u64 next_context = 0;
};

NTSTATUS alpc_connect(Call& c, bool extended) {
    std::u16string name;
    if (extended) namespace_path(c.arg(1), name);
    else if (AddressSpace::get().readable(c.arg(1), sizeof(UnicodeString))) name = read_ustr(c.arg(1));
    name = upcase(name);
    LOG_TRACE("[lrpc] connect %s", narrow(name).c_str());
    for (auto& service : services) {
        if (name != service.name) continue;
        if (!AddressSpace::get().writable(c.arg(0), 8)) return st::ACCESS_VIOLATION;
        auto port = std::make_shared<LocalRpcPort>(service);
        if (!(c.arg32(4) & kSyncRequest)) {
            // Asynchronous clients receive LPC_CONNECTION_REPLY on their first IOCP notification.
            Message accepted{};
            accepted.total = sizeof(accepted);
            accepted.type = 11;
            std::vector<u8> data(sizeof(accepted));
            std::memcpy(data.data(), &accepted, sizeof(accepted));
            port->replies.push_back({std::move(data), 0});
        }
        *gp<u64>(c.arg(0)) = handles().insert(port, 0x1f0001, 0);
        return st::SUCCESS;
    }
    if (c.arg(5)) return st::NOT_SUPPORTED;  // RequiredServerSid / security requirements
    return connect_port({c.arg(0), c.arg(1), c.arg(2), c.arg(6), c.arg(7), c.arg(8),
                         c.arg(9), c.arg(10), true, extended});
}

struct Exchange {
    u64 handle, send, receive;
    IpcAction action;
    u64 timeout = 0, context = 0, length = 0, send_attrs = 0, receive_attrs = 0;
    bool alpc = false, asynchronous = false;
};

NTSTATUS exchange(Exchange args) {
    NTSTATUS s;
    auto port = ref_as<Port>(args.handle, ObjType::Port, s);
    if (!port) return s;
    auto& vm = AddressSpace::get();
    Deadline until;
    s = deadline_for(args.timeout, until);
    if (!ok(s)) return s;
    if (args.context && !vm.writable(args.context, sizeof(u64))) return st::ACCESS_VIOLATION;
    u32 capacity = kLimit;
    if (args.alpc && args.receive) {
        if (!vm.writable(args.length, sizeof(u64))) return st::ACCESS_VIOLATION;
        capacity = std::min<u64>(*gp<u64>(args.length), kLimit);
        if (capacity && !vm.writable(args.receive, capacity)) return st::ACCESS_VIOLATION;
    } else if (args.receive && !vm.writable(args.receive, sizeof(Message))) {
        return st::ACCESS_VIOLATION;
    }
    Ipc io;
    if (auto rpc = dynamic_cast<LocalRpcPort*>(port.get())) {
        if (!args.alpc) return st::INVALID_PARAMETER;
        if (!args.send) {
            std::lock_guard guard(rpc->lock);
            if (rpc->replies.empty()) return st::TIMEOUT;
            auto& [data, context] = rpc->replies.front();
            if (capacity < data.size()) return st::BUFFER_TOO_SMALL;
            std::memcpy(&io.id, data.data() + offsetof(Message, id), sizeof(io.id));
            s = ipc_deliver(0, args.receive_attrs, io, context);
            if (!ok(s)) return s;
            std::memcpy(gp<void>(args.receive), data.data(), data.size());
            *gp<u64>(args.length) = data.size();
            rpc->replies.pop_front();
            LOG_TRACE("[lrpc] delivered reply");
            return st::SUCCESS;
        }
        Message header;
        s = capture_message(args.send, io, header);
        if (!ok(s)) return s;
        if (header.total < 48) return st::INVALID_PARAMETER;
        std::vector<u8> response;
        u64 context = 0;
        if (!args.receive) {
            if (!args.asynchronous || (rpc->service.call != winhttp_rpc && rpc->service.call != epm_rpc))
                return st::NOT_SUPPORTED;
            if (!vm.writable(args.send, sizeof(Message))) return st::ACCESS_VIOLATION;
            u64 security = 0;
            s = ipc_context(args.send_attrs, context, security);
            LOG_TRACE("[lrpc] message %u context %llx security %llx status %x", header.total, context, security, s);
            if (security) {
                std::lock_guard guard(rpc->lock);
                if (!rpc->contexts.contains(security)) return st::INVALID_HANDLE;
            }
            if (!ok(s)) return s;
            response.resize(kLimit);
            args.receive = reinterpret_cast<u64>(response.data());
        }
        auto reply = [&](u32 total) {
            header.type = 2; // LPC_REPLY
            header.total = total;
            header.length = total - sizeof(Message);
            if (!response.empty()) {
                std::lock_guard guard(rpc->lock);
                if (!rpc->completion) return st::NOT_SUPPORTED;
                LOG_TRACE("[lrpc] enqueue total %u key %llx", total, rpc->key);
                header.id = ++rpc->sequence;
                gp<Message>(args.send)->id = header.id;
                response.resize(total);
                std::memcpy(response.data(), &header, sizeof(header));
                rpc->replies.push_back({std::move(response), context});
                auto status = client().post_completion(rpc->completion->server_obj, {rpc->key, 0, {st::SUCCESS, 0}});
                if (!ok(status)) rpc->replies.pop_back();
                return status;
            }
            std::memcpy(gp<void>(args.receive), &header, sizeof(header));
            *gp<u64>(args.length) = total;
            return st::SUCCESS;
        };
        auto word = [&](size_t offset) {
            u32 value;
            std::memcpy(&value, io.data.data() + offset, sizeof(value));
            return value;
        };
        if (header.total == 112 && word(40) == 1) {
            // Bind only the matching service interface and negotiate NDR32.
            LOG_TRACE("[lrpc] bind %x %x %x %x %x mask %x", word(52), word(56), word(60), word(64), word(68), word(72));
            if (std::memcmp(io.data.data() + 52, rpc->service.interface, sizeof(rpc->service.interface)) ||
                !(word(72) & 1)) return st::NOT_SUPPORTED;
            if (capacity < header.total) return st::BUFFER_TOO_SMALL;
            std::memcpy(gp<void>(args.receive), io.data.data(), header.total);
            *gp<u32>(args.receive + 72) = 1;
            rpc->bound = true;
            return reply(header.total);
        }
        if (!rpc->bound || header.total < 104 || word(40) != 0) return st::NOT_SUPPORTED;
        constexpr u32 prefix = 64;
        if (capacity < prefix) return st::BUFFER_TOO_SMALL;
        u32 bytes = 0;
        if (rpc->service.call) {
            s = rpc->service.call(word(60), std::span(io.data).subspan(104),
                                  {gp<u8>(args.receive + prefix), capacity - prefix}, bytes);
            LOG_TRACE("[lrpc] op %u input %u output %u status %x", word(60), header.total - 104, bytes, s);
            if (!ok(s)) return s;
        } else if (word(60) == 0 && header.total == 112) {
            // SspiCli enumerates by binding index zero before scanning user
            // providers. Publish the local catalog, not an authentication SSP.
            bytes = 32;
            if (capacity < prefix + bytes) return st::BUFFER_TOO_SMALL;
            auto* result = gp<u32>(args.receive + prefix);
            std::memset(result, 0, bytes);
            result[1] = 1; // binding count
            result[3] = 1; // non-null NDR context UUID
        } else if (word(60) == 15 && header.total == 148) {
            // GetUserNameExW: context, aligned CLIENT_ID and EXTENDED_NAME_FORMAT.
            // Match the local account in boot.cpp, without claiming a domain identity.
            std::u16string_view name;
            switch (word(144) & 0xffff) {
            case 2: name = u"NTEMU\\user"; break; // NameSamCompatible
            case 3: case 13: name = u"user"; break; // NameDisplay, NameGivenName
            default: break;
            }
            u32 chars = name.size();
            u32 data = (chars * 2 + 3) & ~3u;
            bytes = chars ? 28 + data : 16;
            if (capacity < prefix + bytes) return st::BUFFER_TOO_SMALL;
            auto* result = gp<u32>(args.receive + prefix);
            std::memset(result, 0, bytes);
            if (chars) {
                result[0] = (chars * 2) * 0x10001; // UNICODE_STRING length and capacity
                result[1] = 0x20000;
                result[2] = result[4] = chars;
                std::memcpy(result + 5, name.data(), chars * 2);
            } else {
                result[2] = 1332; // ERROR_NONE_MAPPED
                result[3] = st::UNSUCCESSFUL;
            }
        } else {
            LOG_TRACE("[lsa] method %u size %u", word(60), header.total);
            if (word(60) != 3 || header.total != 348 || word(124) != 0xd8 || word(128) != 0xd8 ||
                word(172) != 4 || word(196) || word(200))
                return st::NOT_SUPPORTED;
            // LsaCall: context, input length and conformant LPC message.
            constexpr u32 length = 0xd8;
            bytes = 12 + length + 32 + 4;
            if (capacity < prefix + bytes) return st::BUFFER_TOO_SMALL;
            constexpr char16_t description[] = u"ntemu\0Local SSPI catalog";
            u64 base = 0, size = sizeof(description);
            s = vm.allocate(base, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (!ok(s)) return s;
            // LsaFreeReturnBuffer releases this single allocation by name.
            std::memcpy(gp<void>(base), description, sizeof(description));
            auto* result = gp<u32>(args.receive + prefix);
            std::memset(result, 0, bytes);
            result[0] = result[2] = length;
            result[1] = 0x20000;
            auto* packet = result + 3;
            packet[0] = 0xd800b0;
            packet[10] = 4; // GetBinding
            struct String { u16 length, capacity; u32 reserved; u64 data; };
            String strings[] = {{10, 12, 0, base}, {sizeof(description) - 14, sizeof(description) - 12, 0, base + 12}};
            std::memcpy(packet + 18, strings, sizeof(strings));
            packet[32] = 1; // built-in SSPI dispatch
            packet[33] = 0x0001ffff; // version 1, no RPC authentication service
        }
        std::memset(gp<void>(args.receive + 40), 0, prefix - 40);
        *gp<u32>(args.receive + 40) = 3; // LRPC_RESPONSE
        *gp<u32>(args.receive + 52) = word(52);
        return reply(prefix + bytes);
    }
    int fd = -1;
    u32 id = 0;
    IpcAction receive = args.action == IpcAction::Listen ? IpcAction::Listen : IpcAction::Receive;
    if (args.send) {
        Message header;
        s = capture_message(args.send, io, header);
        if (!ok(s)) return s;
        io.action = args.action;
        io.port = port->server_obj;
        if (args.asynchronous && (header.type & 0xff) == 3) io.action = IpcAction::Send;
        if (io.action == IpcAction::Reply) io.id = header.id;
        if (io.action == IpcAction::Request && args.asynchronous) io.flags = 1;
        s = ipc_capture(io.port, args.send_attrs, io);
        if (!ok(s)) return s;
        s = client().ipc(io, fd);
        if (s == st::PENDING) {
            receive = IpcAction::Collect;
            id = io.id;
        } else if (s != st::SUCCESS) {
            return s;
        }
        if (args.alpc && args.action == IpcAction::Request && vm.writable(args.send, sizeof(Message)))
            gp<Message>(args.send)->id = io.id;
        if (!args.receive) return s;
    }
    s = retrieve(io, receive, port->server_obj, capacity, until, id, fd);
    if (s == st::BUFFER_TOO_SMALL && args.length) *gp<u64>(args.length) = io.capacity;
    if (s != st::SUCCESS) return s;
    if (!vm.writable(args.receive, io.data.size())) {
        ipc_deliver(port->server_obj, 0, io);
        return st::ACCESS_VIOLATION;
    }
    s = ipc_deliver(port->server_obj, args.receive_attrs, io);
    if (!ok(s)) return s;
    if (!args.alpc && (receive == IpcAction::Listen || (io.data.size() >= sizeof(Message) && io.data[4] == 10))) {
        std::lock_guard guard(listeners_mu);
        std::erase_if(listeners, [](const auto& pair) { return pair.second.expired(); });
        listeners[io.id] = port;
    }
    if (args.context) *gp<u64>(args.context) = io.context;
    if (args.length) *gp<u64>(args.length) = io.data.size();
    std::memcpy(gp<void>(args.receive), io.data.data(), io.data.size());
    return st::SUCCESS;
}

NTSTATUS control(u64 handle, IpcAction action, u32 id = 0) {
    NTSTATUS s;
    auto port = ref_as<Port>(handle, ObjType::Port, s);
    return port ? simple(action, port->server_obj, id) : s;
}

}  // namespace

// Local endpoints run as the caller and do not impersonate. Retain the
// requested level on the port for the lifetime of the ALPC context.
NTSYS(NtAlpcCreateSecurityContext) {
    NTSTATUS s;
    auto port = ref_as<Port>(c.arg(0), ObjType::Port, s);
    if (!port) return s;
    auto* rpc = dynamic_cast<LocalRpcPort*>(port.get());
    if (!rpc || c.arg32(1)) return st::NOT_SUPPORTED;
    auto& vm = AddressSpace::get();
    struct Security { u32 flags, pad; u64 qos, handle; };
    if (!vm.writable(c.arg(2), sizeof(Security))) return st::ACCESS_VIOLATION;
    auto* attr = gp<Security>(c.arg(2));
    auto qos = attr->qos;
    if (!vm.readable(qos, 12)) return st::ACCESS_VIOLATION;
    auto level = *gp<u32>(qos + 4);
    if (*gp<u32>(qos) != 12 || level > 3) return st::INVALID_PARAMETER;
    std::lock_guard guard(rpc->lock);
    auto id = ++rpc->next_context;
    rpc->contexts.emplace(id, level);
    attr->handle = id;
    return st::SUCCESS;
}

NTSYS(NtAlpcDeleteSecurityContext) {
    NTSTATUS s;
    auto port = ref_as<Port>(c.arg(0), ObjType::Port, s);
    if (!port) return s;
    auto* rpc = dynamic_cast<LocalRpcPort*>(port.get());
    if (!rpc || c.arg32(1)) return st::NOT_SUPPORTED;
    std::lock_guard guard(rpc->lock);
    return rpc->contexts.erase(c.arg(2)) ? st::SUCCESS : st::INVALID_HANDLE;
}

NTSYS(NtAlpcSetInformation) {
    NTSTATUS s;
    auto port = ref_as<Port>(c.arg(0), ObjType::Port, s);
    if (!port) return s;
    auto* rpc = dynamic_cast<LocalRpcPort*>(port.get());
    if (!rpc || c.arg32(1) != 2) return st::NOT_SUPPORTED; // AlpcAssociateCompletionPortInformation
    struct Association { u64 key, port; };
    if (c.arg32(3) != sizeof(Association)) return st::INFO_LENGTH_MISMATCH;
    if (!AddressSpace::get().readable(c.arg(2), sizeof(Association))) return st::ACCESS_VIOLATION;
    auto info = *gp<Association>(c.arg(2));
    auto completion = ref_as<Object>(info.port, ObjType::IoCompletion, s);
    if (!completion) return s;
    std::lock_guard guard(rpc->lock);
    rpc->completion = std::move(completion);
    rpc->key = info.key;
    if (!rpc->replies.empty())
        return client().post_completion(rpc->completion->server_obj, {rpc->key, 0, {st::SUCCESS, 0}});
    return st::SUCCESS;
}

NTSTATUS ipc_deferred_send(u64 port, u64 message, u32 flags) {
    if (!message || (flags & (kReply | kSyncRequest))) return st::INVALID_PARAMETER;
    return exchange({port, message, 0, IpcAction::Request, 0, 0, 0, 0, 0, true, true});
}

NTSTATUS ipc_connect(Call& c) { return lpc_connect(c, false); }

NTSTATUS ipc_send_wait(Call& c) {
    auto flags = c.arg32(1);
    bool reply = flags & kReply;
    bool sync = flags & kSyncRequest;
    if (!c.arg(2) && !c.arg(4)) return st::INVALID_PARAMETER;
    if (sync && !reply && c.arg(2) && !c.arg(4)) return st::INVALID_PARAMETER;
    return exchange({c.arg(0), c.arg(2), c.arg(4), reply ? IpcAction::Reply : IpcAction::Request,
                     c.arg(7), 0, c.arg(5), c.arg(3), c.arg(6), true, !reply && !sync});
}

NTSYS(NtCreatePort) { return create(c, false); }
NTSYS(NtCreateWaitablePort) { return create(c, false); }
NTSYS(NtSecureConnectPort) { return lpc_connect(c, true); }
NTSYS(NtAcceptConnectPort) { return accept_port(c, false); }
NTSYS(NtCompleteConnectPort) { return control(c.arg(0), IpcAction::Complete); }
NTSYS(NtListenPort) {
    if (!c.arg(1)) return st::ACCESS_VIOLATION;
    return exchange({c.arg(0), 0, c.arg(1), IpcAction::Listen});
}
NTSYS(NtRequestPort) {
    if (!c.arg(1)) return st::ACCESS_VIOLATION;
    return exchange({c.arg(0), c.arg(1), 0, IpcAction::Send});
}
NTSYS(NtRequestWaitReplyPort) {
    if (!c.arg(1) || !c.arg(2)) return st::ACCESS_VIOLATION;
    return exchange({c.arg(0), c.arg(1), c.arg(2), IpcAction::Request});
}
NTSYS(NtReplyPort) {
    if (!c.arg(1)) return st::ACCESS_VIOLATION;
    return exchange({c.arg(0), c.arg(1), 0, IpcAction::Reply});
}
NTSYS(NtReplyWaitReplyPort) {
    if (!c.arg(1)) return st::ACCESS_VIOLATION;
    return exchange({c.arg(0), c.arg(1), c.arg(1), IpcAction::Reply});
}
NTSYS(NtReplyWaitReceivePort) {
    if (!c.arg(3)) return st::ACCESS_VIOLATION;
    return exchange({c.arg(0), c.arg(2), c.arg(3), IpcAction::Reply, 0, c.arg(1)});
}
NTSYS(NtReplyWaitReceivePortEx) {
    if (!c.arg(3)) return st::ACCESS_VIOLATION;
    return exchange({c.arg(0), c.arg(2), c.arg(3), IpcAction::Reply, c.arg(4), c.arg(1)});
}
NTSYS(NtAlpcCreatePort) { return create(c, true); }
NTSYS(NtAlpcConnectPort) { return alpc_connect(c, false); }
NTSYS(NtAlpcConnectPortEx) { return alpc_connect(c, true); }
NTSYS(NtAlpcAcceptConnectPort) { return accept_port(c, true); }
NTSYS(NtAlpcDisconnectPort) { return control(c.arg(0), IpcAction::Disconnect); }
NTSYS(NtAlpcCancelMessage) {
    // ALPC_CONTEXT_ATTR: PortContext, MessageContext, Sequence, MessageId, CallbackId.
    if (!AddressSpace::get().readable(c.arg(2), 24)) return st::ACCESS_VIOLATION;
    return control(c.arg(0), IpcAction::Cancel, *gp<u32>(c.arg(2) + 20));
}

}  // namespace nt
