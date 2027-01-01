#include "proxy_adapter.hpp"
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <mutex>
#include <unordered_map>

#include "boot.hpp"
#include "csr.hpp"
#include "log.hpp"
#include "fs.hpp"
#include "host.hpp"
#include "ipc.hpp"
#include "ipc_attributes.hpp"
#include "kernel_client.hpp"
#include "key_security.hpp"
#include "process_start.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {

constexpr u32 kLimit = 56 * 1024;
constexpr u32 kLpcLimit = 0x3b8;
constexpr NTSTATUS kMessageTooLong = 0xc000002f;
constexpr u32 kReply = 1, kSyncRequest = 0x20000;
using Message = PortMessage;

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
NTSTATUS wait_ready(int fd, Deadline until, bool service_reply = false) {
    if (fd < 0) return st::UNSUCCESSFUL;
    pollfd p{fd, POLLIN, 0};
    NTSTATUS status;
    KernelClient::CompletionPause pause;
    bool probe = client().completion_active();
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
        if (probe) {
            int n = ::poll(&p, 1, 0);
            if (n < 0 && errno == EINTR) continue;
            if (n) {
                status = n > 0 && (p.revents & POLLIN) ? st::SUCCESS : st::UNSUCCESSFUL;
                break;
            }
            pause.pause(client());
            probe = false;
            continue;  // Recompute the remaining timeout after the RPC.
        }
        auto ms = std::chrono::ceil<std::chrono::milliseconds>(until - now).count();
        // Thread termination need not signal this port.
        int n = ::poll(&p, 1, static_cast<int>(std::min<i64>(ms, 100)));
        if (!n || (n < 0 && errno == EINTR)) continue;
        status = n > 0 && (p.revents & POLLIN) ? st::SUCCESS : st::UNSUCCESSFUL;
        break;
    }
    // A service demand uses a private seqpacket socket, not an eventfd.
    // EOF without a running PID means the SCM could not start the service.
    if (status == st::SUCCESS && service_reply) {
        u32 pid;
        if (::recv(fd, &pid, sizeof(pid), MSG_TRUNC) != sizeof(pid) || !pid) status = st::OBJECT_NAME_NOT_FOUND;
    }
    ::close(fd);
    return status;
}

NTSTATUS simple(IpcAction action, u64 port, u32 id = 0, bool abandon = false) {
    Ipc io;
    io.action = action;
    io.flags = abandon;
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
                if (id && simple(IpcAction::Cancel, port, id, true) != st::SUCCESS) {
                    fd = -1; // Reply or disconnect won; collect that result.
                    continue;
                }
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

void publish(u64 out, const Ipc& io, u32 attrs, u32 capabilities = 0) {
    auto port = std::make_shared<Port>();
    port->server_obj = io.port;
    port->name = io.name;
    port->csr = capabilities & 1;
    port->host_proxy = capabilities & 2;
    port->mapper = capabilities & 4;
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
    u64 client_view = 0, server_view = 0;
    u64 max_message = 0;
};

NTSTATUS connect_port(const Connection& args, Ipc io = {}) {
    auto& vm = AddressSpace::get();
    if (!vm.writable(args.out, sizeof(u64)) ||
        (args.max_message && !vm.writable(args.max_message, sizeof(u32))) ||
        (args.length && !vm.writable(args.length, args.extended ? sizeof(u64) : sizeof(u32))))
        return st::ACCESS_VIOLATION;
    Deadline until;
    auto s = deadline_for(args.timeout, until);
    if (!ok(s)) return s;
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
    u64 client_base = 0, server_view_base = 0;
    std::shared_ptr<SectionImage> client_image, server_image;
    bool client_mapped = false;
    if (!args.alpc && args.server_view) {
        if (!vm.writable(args.server_view, 0x18)) return st::ACCESS_VIOLATION;
        if (*gp<u32>(args.server_view) != 0x18) return st::INVALID_PARAMETER;
        io.server_view_wanted = true;
        io.server_view_size = *reinterpret_cast<u64*>(args.server_view + 0x08);
    }
    if (!args.alpc && args.client_view) {
        if (!vm.writable(args.client_view, 0x30)) return st::ACCESS_VIOLATION;
        if (*gp<u32>(args.client_view) != 0x30 || *gp<u32>(args.client_view + 0x10)) return st::INVALID_PARAMETER;
        u64 handle = *reinterpret_cast<u64*>(args.client_view + 0x08);
        u64 size = *reinterpret_cast<u64*>(args.client_view + 0x18);
        s = ipc_capture_lpc_view(handle, io.client_view, size);
        if (!ok(s)) return s;
        io.client_view_size = size;
        *gp<u64>(args.client_view + 0x18) = size;
        s = ipc_map_lpc_view(handle, size, client_base, client_image, false);
        if (!ok(s)) return s;
        client_mapped = true;
        *reinterpret_cast<u64*>(args.client_view + 0x20) = client_base;
    }
    s = ipc_capture(0, args.send_attrs, io);
    if (!ok(s)) {
        if (client_mapped) vm.unmap_view(client_base);
        return s;
    }
    int fd;
    auto endpoint = io.name;
    s = client().ipc(io, fd);
    if (s != st::PENDING) {
        if (client_mapped) vm.unmap_view(client_base);
        return s;
    }
    u64 port = io.port;
    u32 capabilities = io.flags;
    u64 local_size = io.client_view_size;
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
        if (client_mapped) vm.unmap_view(client_base);
        client().release_object(port);
        return s;
    }
    if (!args.alpc && args.server_view) {
        u64 handle = 0, size = 0;
        if (io.server_view) {
            s = ipc_take_server_view(port, handle, size);
            if (!ok(s)) {
                if (client_mapped) vm.unmap_view(client_base);
                client().release_object(port);
                return s;
            }
            s = ipc_map_lpc_view(handle, size, server_view_base, server_image, true);
            if (!ok(s)) {
                if (client_mapped) vm.unmap_view(client_base);
                client().release_object(port);
                return s;
            }
            *reinterpret_cast<u64*>(args.server_view + 0x08) = size;
            *reinterpret_cast<u64*>(args.server_view + 0x10) = server_view_base;
            io.server_view_size = size;
        }
        if (args.client_view && io.client_view_base) *reinterpret_cast<u64*>(args.client_view + 0x28) = io.client_view_base;
    } else if (!args.alpc && args.client_view && io.client_view_base) {
        *reinterpret_cast<u64*>(args.client_view + 0x28) = io.client_view_base;
    }
    if (args.message && io.data.size() > skip)
        std::memcpy(gp<void>(args.message), io.data.data() + skip, io.data.size() - skip);
    if (args.max_message) *gp<u32>(args.max_message) = max_message;
    if (!args.alpc && (client_mapped || server_view_base)) {
        ipc_record_connection_view(port, client_base, client_image, client_mapped, server_view_base, server_image,
                                   server_view_base != 0, local_size, io.client_view_base);
    }
    io.port = port;
    io.name = std::move(endpoint);
    publish(args.out, io, attrs, capabilities);
    return st::SUCCESS;
}


// LPC omits the listener handle from Accept. The thread accepting need not be
// the listening thread. Keep only a weak association, never a port reference.
std::mutex listeners_mu;
std::unordered_map<u32, std::weak_ptr<Port>> listeners;

NTSTATUS accept_port(Call& c, bool alpc) {
    auto& vm = AddressSpace::get();
    bool accept = c.flag(alpc ? 8 : 3);
    if (accept && !vm.writable(c.arg(0), sizeof(u64))) return st::ACCESS_VIOLATION;
    if (!alpc && accept && ((c.arg(4) && !vm.writable(c.arg(4), 0x30)) ||
        (c.arg(5) && !vm.writable(c.arg(5), 0x18))))
        return st::ACCESS_VIOLATION;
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
        s = ipc_capture(listener.get(), c.arg(7), io);
        if (!ok(s)) return s;
    }
    u64 client_base = 0, server_base = 0, client_section = 0, client_size = 0, server_section = 0, server_view_size = 0;
    std::shared_ptr<SectionImage> client_image, server_image;
    bool client_mapped = false, server_mapped = false;
    if (!alpc && accept) {
        if (c.arg(4)) {
            if (*gp<u32>(c.arg(4)) != 0x30 || *gp<u32>(c.arg(4) + 0x10)) return st::INVALID_PARAMETER;
            server_section = *reinterpret_cast<u64*>(c.arg(4) + 0x08);
            server_view_size = *reinterpret_cast<u64*>(c.arg(4) + 0x18);
            if (!server_section || !server_view_size) return st::INVALID_PARAMETER;
            if ((s = ipc_capture_lpc_view(server_section, io.server_view, server_view_size)) != st::SUCCESS) return s;
            io.server_view_size = server_view_size;
        }
        if (c.arg(5)) {
            if (*gp<u32>(c.arg(5)) != 0x18) return st::INVALID_PARAMETER;
            if (ipc_take_client_view(listener->server_obj, header.id, client_section, client_size) != st::SUCCESS) return st::INVALID_HANDLE;
            if (!client_size) return st::INVALID_VIEW_SIZE;
            if ((s = ipc_map_lpc_view(client_section, client_size, client_base, client_image, true)) != st::SUCCESS) return s;
            client_mapped = true;
            *reinterpret_cast<u64*>(c.arg(5) + 0x08) = client_size;
            *reinterpret_cast<u64*>(c.arg(5) + 0x10) = client_base;
        }
    }
    if (server_section) {
        s = ipc_map_lpc_view(server_section, server_view_size, server_base, server_image, false);
        if (!ok(s)) {
            if (client_mapped) vm.unmap_view(client_base);
            return s;
        }
        server_mapped = true;
    }
    if (client_mapped) io.client_view_base = client_base;
    int fd;
    s = client().ipc(io, fd);
    if (!ok(s)) {
        if (client_mapped) vm.unmap_view(client_base);
        if (server_mapped) vm.unmap_view(server_base);
        return s;
    }
    if (!alpc) {
        std::lock_guard guard(listeners_mu);
        listeners.erase(header.id);
    }
    if (accept) {
        if (!alpc && c.arg(4)) {
            *reinterpret_cast<u64*>(c.arg(4) + 0x20) = server_base;
            ipc_record_connection_view(io.port, client_base, client_image, client_mapped, server_base, server_image, server_mapped, server_view_size);
        } else if (!alpc && client_mapped) {
            ipc_record_connection_view(io.port, client_base, client_image, true, 0, nullptr, false, client_size);
        }
    }
    if (ok(s) && accept) publish(c.arg(0), io, alpc ? handle_attributes(c.arg(3)) : 0);
    return s;
}

NTSTATUS lpc_connect(Call& c, bool secure) {
    int shift = secure ? 1 : 0;
    if (secure && c.arg(4)) return st::NOT_SUPPORTED;
    return connect_port({c.arg(0), c.arg(1), 0, c.arg(6 + shift), c.arg(7 + shift),
                         0, 0, 0, false, false, c.arg(3), secure ? c.arg(5) : c.arg(4), secure ? c.arg(6) : c.arg(5)});
}

NTSTATUS alpc_connect(Call& c, bool extended) {
    std::u16string name;
    if (extended) namespace_path(c.arg(1), name);
    else if (AddressSpace::get().readable(c.arg(1), sizeof(UnicodeString))) name = read_ustr(c.arg(1));
    name = upcase(name);
    Ipc io;
    if (c.arg(3)) {
        if (!AddressSpace::get().readable(c.arg(3), 16)) return st::ACCESS_VIOLATION;
        if (*gp<u32>(c.arg(3) + 4) == 12) io.security_level = *gp<u32>(c.arg(3) + 8);
        LOG_TRACE("[alpc] connect endpoint=%s qos level=%u", narrow(name).c_str(), io.security_level);
    }
    if (extended && c.arg(5)) {
        // Only a single unconditional READ_CONTROL | PORT_CONNECT grant can be
        // reduced to a required principal. Never discard additional ACEs.
        std::vector<u8> sd;
        auto s = cm::capture_security(c.arg(5), sd);
        if (!ok(s)) return s;
        s = cm::single_allow_sid(sd, 0x20001, io.sid);
        if (s == st::NOT_SUPPORTED) io.server_security = std::move(sd);
        else if (!ok(s)) return s;
        io.server_descriptor = true;
    } else if (c.arg(5)) {
        auto ptr = c.arg(5);
        auto& vm = AddressSpace::get();
        if (!vm.readable(ptr, 8)) return st::ACCESS_VIOLATION;
        auto p = gp<u8>(ptr);
        io.sid.assign(p, p + 8);
        if (io.sid[0] != 1 || io.sid[1] > 15) return 0xc0000078; // STATUS_INVALID_SID
        size_t length = 8 + 4 * io.sid[1];
        if (!vm.readable(ptr, length)) return st::ACCESS_VIOLATION;
        io.sid.insert(io.sid.end(), p + 8, p + length);
        LOG_TRACE("[alpc] endpoint=%s required=%s", narrow(name).c_str(), io.sid_text().c_str());
    }
    auto status = client().ensure_endpoint(name);
    if (status != st::SUCCESS) return status;
    LOG_TRACE("[lrpc] connect %s", narrow(name).c_str());
    io.async_connect = !(c.arg32(4) & kSyncRequest);
    return connect_port({c.arg(0), c.arg(1), c.arg(2), c.arg(6), c.arg(7), c.arg(8),
                         c.arg(9), c.arg(10), true, extended}, std::move(io));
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
    int fd = -1;
    u32 id = 0;
    IpcAction receive = args.action == IpcAction::Listen ? IpcAction::Listen : IpcAction::Receive;
    if (args.send) {
        Message header;
        s = capture_message(args.send, io, header);
        if (!ok(s)) return s;
        if (port->csr) {
            if (header.total < csr_layout::msg::Data || header.total > csr_layout::kMaxMessage ||
                header.length != header.total - sizeof(Message)) return st::INVALID_PARAMETER;
            if (args.receive && capacity < header.total) {
                *gp<u64>(args.length) = header.total;
                return st::BUFFER_TOO_SMALL;
            }
        }
        io.action = args.action;
        io.port = port->server_obj;
        if (args.asynchronous && (header.type & 0xff) == 3) io.action = IpcAction::Send;
        if (io.action == IpcAction::Reply) io.id = header.id;
        if (io.action == IpcAction::Request && args.asynchronous) io.flags = 1;
        bool released = false;
        s = ipc_capture(port.get(), args.send_attrs, io, args.asynchronous && !args.receive ? &released : nullptr);
        if (!ok(s) || released) return s;
        if (port->mapper && io.action == IpcAction::Request && !io.handle && !io.view) {
            auto request = lrpc::parse_request(io.data);
            if (request && (request->opnum == 3 || request->opnum == 8)) {
                // Allow trigger activation to finish before submitting the
                // original map. Only the Windows EPM returns towers or errors.
                Ipc demand;
                demand.action = IpcAction::MapDemand;
                demand.port = io.port;
                demand.data = io.data;
                int ready;
                if (client().ipc(demand, ready) == st::PENDING)
                    wait_ready(ready, Clock::now() + std::chrono::seconds(11), true);
            }
        }
        if (port->host_proxy && io.action == IpcAction::Request && args.asynchronous &&
            !io.handle && !io.view && project_host_proxy(io.data))
            io.action = IpcAction::LocalProxyCompletion;
        u64 input_section = 0;
        if (port->csr) {
            s = csr_prepare(io);
            if (!ok(s)) return s;
            input_section = io.view;
        }
        s = client().ipc(io, fd);
        if (input_section) client().release_object(input_section);
        if (s == st::PENDING) {
            receive = IpcAction::Collect;
            id = io.id;
        } else if (s != st::SUCCESS) {
            return s;
        }
        if (args.alpc && args.action == IpcAction::Request && vm.writable(args.send, sizeof(Message)))
            gp<Message>(args.send)->id = io.id;
        if (!args.receive || args.asynchronous) return s;
    }
    s = retrieve(io, receive, port->server_obj, capacity, until, id, fd);
    if (s == st::BUFFER_TOO_SMALL && args.length) *gp<u64>(args.length) = io.capacity;
    if (s != st::SUCCESS) return s;
    if (!vm.writable(args.receive, io.data.size())) {
        ipc_deliver(port->server_obj, 0, io);
        return st::ACCESS_VIOLATION;
    }
    if (port->csr) {
        s = csr_finish(port->server_obj, io);
        if (!ok(s)) {
            ipc_deliver(port->server_obj, 0, io);
            return s;
        }
    }
    s = ipc_deliver(port->server_obj, args.receive_attrs, io, io.msg_context);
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

NTSTATUS KernelClient::ensure_endpoint(const std::u16string& name) {
    for (u32 i = 0; i < std::size(service_interfaces); ++i) {
        auto port = service_interfaces[i].port;
        if (port && name == port)
            return wait_ready(service_channel(i + 1), Clock::now() + std::chrono::seconds(11), true);
    }
    u64 generation = 0;
    for (;;) {
        int fd = -1;
        auto s = bootstrap(name, generation, fd);
        if (s != st::PENDING) return s;
        s = wait_ready(fd, Clock::now() + std::chrono::seconds(11));
        if (s != st::SUCCESS) return s;
    }
}

NTSYS(NtAlpcCreateSecurityContext) {
    NTSTATUS s;
    auto port = ref_as<Port>(c.arg(0), ObjType::Port, s);
    if (!port) return s;
    if (c.arg32(1)) return st::NOT_SUPPORTED;
    struct Security { u32 flags, pad; u64 qos, handle; };
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(2), sizeof(Security))) return st::ACCESS_VIOLATION;
    auto attr = gp<Security>(c.arg(2));
    auto qos = attr->qos;
    if (!vm.readable(qos, 12)) return st::ACCESS_VIOLATION;
    auto level = *gp<u32>(qos + 4);
    LOG_TRACE("[alpc] create security level=%u", level);
    if (*gp<u32>(qos) != 12 || level > 3) return st::INVALID_PARAMETER;
    static std::atomic<u64> next{};
    std::lock_guard lock(port->security_lock);
    auto id = ++next;
    port->security_levels.emplace(id, level);
    attr->handle = id;
    return st::SUCCESS;
}

NTSYS(NtAlpcDeleteSecurityContext) {
    NTSTATUS s;
    auto port = ref_as<Port>(c.arg(0), ObjType::Port, s);
    if (!port) return s;
    if (c.arg32(1)) return st::NOT_SUPPORTED;
    std::lock_guard lock(port->security_lock);
    return port->security_levels.erase(c.arg(2)) ? st::SUCCESS : st::INVALID_HANDLE;
}

// Only install a broker-verified caller for a pending request.
// The server checks the connection QoS and returns the original session.
NTSYS(NtAlpcImpersonateClientOfPort) {
    if (c.arg32(2) > 1) return st::NOT_SUPPORTED;
    NTSTATUS s;
    auto port = ref_as<Port>(c.arg(0), ObjType::Port, s);
    if (!port) return s;
    if (!AddressSpace::get().readable(c.arg(1), sizeof(PortMessage))) return st::ACCESS_VIOLATION;
    auto header = *gp<PortMessage>(c.arg(1));
    Ipc io;
    io.action = IpcAction::IdentifySender;
    io.port = port->server_obj;
    io.id = header.id;
    io.context = header.pid;
    int fd = -1;
    s = client().ipc(io, fd);
    if (!ok(s)) return s;
    const bool self = header.pid == process().pid;
    // Kernel requests can be identified, not impersonated. The broker
    // checks the sender endpoint and its live transaction, not the PID alone.
    const bool system = io.id == 0 && io.context == 0x3e7 &&
                        std::ranges::equal(io.sid, kLocalSystemSid);
    // Match the broker's sender identity, not the account of the server.
    // A LocalService client can call a LocalSystem RPC service (e.g. LSA).
    auto builtin = [&](u8 rid, u64 authentication_id) {
        if (io.id != 0 || io.context != authentication_id) return false;
        u8 sid[sizeof(kLocalSystemSid)];
        std::memcpy(sid, kLocalSystemSid, sizeof(sid));
        sid[8] = rid;
        return std::ranges::equal(io.sid, sid);
    };
    const bool service_account = builtin(19, 0x3e5) || builtin(20, 0x3e4);
    if (!self && !system && !service_account && !std::ranges::equal(io.sid, cm::profile_sid()))
        return st::NOT_SUPPORTED;
    std::shared_ptr<Token> token;
    if (!io.data.empty()) {
        if (io.data.size() != sizeof(LogonToken)) return st::INVALID_PARAMETER;
        LogonToken sender;
        std::memcpy(&sender, io.data.data(), sizeof(sender));
        auto sid = std::span<const u8>(sender.sid, system || sender.service_account() ? 12 : sizeof(sender.sid));
        if (sender.authentication_id != io.context || !std::ranges::equal(io.sid, sid))
            return st::ACCESS_DENIED;
        sender.token_id = client().allocate_luid();
        token = make_logon_token(sender, io.id);
    } else token = std::make_shared<Token>(client().allocate_luid());
    token->kind = 2;
    token->level = io.security_level;
    token->session_id = io.id;
    token->authentication_id = io.context;
    if (self) {
        auto primary = current_primary_token();
        if (io.context != primary->authentication_id || io.sid.size() != primary->user_sid_len ||
            std::memcmp(io.sid.data(), primary->user_sid, io.sid.size())) return st::ACCESS_DENIED;
        std::lock_guard lock(primary->mu);
        token->logon_reference = primary->logon_reference;
        token->state = primary->state;
        std::memcpy(token->logon_sid, primary->logon_sid, sizeof(token->logon_sid));
    } else if (io.data.empty()) {
        token->logon_reference = std::make_shared<const u64>(token->authentication_id);
        if (!system && !service_account) return st::ACCESS_DENIED;
    }
    token->user_sid_len = io.sid.size();
    std::memcpy(token->user_sid, io.sid.data(), io.sid.size());
    thread_ref()->impersonation.store(std::move(token));
    return st::SUCCESS;
}
NTSYS(NtAlpcImpersonateClientContainerOfPort) { return st::NOT_SUPPORTED; }

NTSYS(NtAlpcQueryInformation) {
    LOG_TRACE("[alpc] query class=%u length=%u", c.arg32(1), c.arg32(3));
    if (c.arg32(1)) return st::INVALID_INFO_CLASS;
    NTSTATUS s;
    auto port = ref_as<Port>(c.arg(0), ObjType::Port, s);
    if (!port) return s;
    struct Basic { u32 flags, sequence; u64 context; };
    auto& vm = AddressSpace::get();
    if (c.arg(4)) {
        if (!vm.writable(c.arg(4), sizeof(u32))) return st::ACCESS_VIOLATION;
        *gp<u32>(c.arg(4)) = sizeof(Basic);
    }
    if (c.arg32(3) < sizeof(Basic)) return st::INFO_LENGTH_MISMATCH;
    if (!vm.writable(c.arg(2), sizeof(Basic))) return st::ACCESS_VIOLATION;
    Ipc io;
    io.action = IpcAction::Query;
    io.port = port->server_obj;
    int fd;
    s = client().ipc(io, fd);
    if (ok(s)) *gp<Basic>(c.arg(2)) = {io.flags, io.id, io.context};
    return s;
}

NTSYS(NtAlpcSetInformation) {
    if (g_verbose >= 3) {
        HandleEntry e;
        bool present = handles().entry(c.arg(0), e);
        std::string bytes;
        for (u32 i = 0; i < std::min(32u, c.arg32(3)) && AddressSpace::get().readable(c.arg(2), i + 1); ++i) {
            auto b = *gp<u8>(c.arg(2) + i);
            constexpr char hex[] = "0123456789abcdef";
            bytes += hex[b >> 4];
            bytes += hex[b & 15];
        }
        LOG_TRACE("[alpc] set endpoint=%s handle=%llx present=%d type=%d class=%u length=%u bytes=%s",
                  present ? narrow(e.obj->name).c_str() : "", (unsigned long long)c.arg(0), present,
                  present ? int(e.obj->type) : -1, c.arg32(1), c.arg32(3), bytes.c_str());
    }
    NTSTATUS s;
    auto port = ref_as<Port>(c.arg(0), ObjType::Port, s);
    if (!port) return s;
    if (c.arg32(1) != 2) return st::NOT_SUPPORTED;
    struct Association { u64 key, handle; };
    if (c.arg32(3) != sizeof(Association)) return st::INFO_LENGTH_MISMATCH;
    if (!AddressSpace::get().readable(c.arg(2), sizeof(Association))) return st::ACCESS_VIOLATION;
    auto info = *gp<Association>(c.arg(2));
    auto completion = ref_as<Object>(info.handle, ObjType::IoCompletion, s);
    if (!completion) return s;
    Ipc io;
    io.action = IpcAction::Associate;
    io.port = port->server_obj;
    io.completion = completion->server_obj;
    io.key = info.key;
    int fd;
    return client().ipc(io, fd);
}

NTSTATUS ipc_deferred_send(u64 port, u64 message, u32 flags) {
    if (!message || (flags & kSyncRequest)) return st::INVALID_PARAMETER;
    bool reply = flags & (kReply | 0x10000); // RELEASE_MESSAGE, as in NtAlpcSendWaitReceivePort
    return exchange({port, message, 0, reply ? IpcAction::Reply : IpcAction::Request,
                     0, 0, 0, 0, 0, true, !reply});
}

NTSYS(NtConnectPort) {
    // (PortHandle, PortName, SecurityQos, ClientView, ServerView, MaxMessageLength,
    //  ConnectionInformation, ConnectionInformationLength)
    auto& vm = AddressSpace::get();
    if (!vm.readable(c.arg(1), sizeof(UnicodeString))) return st::ACCESS_VIOLATION;
    auto name = *gp<UnicodeString>(c.arg(1));
    if ((name.Length & 1) || name.Length > name.MaximumLength) return st::INVALID_PARAMETER;
    if (!vm.readable(name.Buffer, name.Length)) return st::ACCESS_VIOLATION;
    std::u16string path(gp<char16_t>(name.Buffer), name.Length / 2);
    auto endpoint = upcase(path);
    if (csr_endpoint(endpoint)) {
        if (c.arg(6)) {
            if (!vm.writable(c.arg(7), sizeof(u32))) return st::ACCESS_VIOLATION;
            auto n = *gp<u32>(c.arg(7));
            if (n < 0x30 || n > csr_layout::kMaxMessage - sizeof(Message)) return st::INFO_LENGTH_MISMATCH;
        }
        auto s = client().ensure_endpoint(endpoint);
        if (s != st::SUCCESS) return s;
    }
    return lpc_connect(c, false);
}

NTSYS(NtAlpcSendWaitReceivePort) {
    NTSTATUS s;
    auto port = ref_as<Port>(c.arg(0), ObjType::Port, s);
    if (!port) return s;
    auto flags = c.arg32(1);
    // RPCRT4 sends a response on the listener with RELEASE_MESSAGE,
    // reusing the received PORT_MESSAGE and its transaction ID.
    bool reply = (flags & kReply) || ((flags & 0x10000) && c.arg(2) && !(flags & kSyncRequest));
    bool sync = (flags & kSyncRequest) || (port->csr && c.arg(2) && c.arg(4));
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
