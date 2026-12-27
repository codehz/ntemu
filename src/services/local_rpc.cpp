#include "local_rpc.hpp"

#include <atomic>
#include <cstring>
#include <deque>
#include <mutex>
#include <unordered_map>

#include "dns_rpc.hpp"
#include "lrpc.hpp"
#include "scm_rpc.hpp"
#include "epm_rpc.hpp"
#include "winhttp_rpc.hpp"
#include "log.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt::local_rpc {
namespace {
struct LocalService {
    std::u16string_view name;
    lrpc::Interface interface;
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
}  // namespace

std::optional<NTSTATUS> connect(std::u16string_view name, u64 out, bool sync) {
    for (auto& service : services) {
        if (name != service.name) continue;
        if (!AddressSpace::get().writable(out, 8)) return st::ACCESS_VIOLATION;
        auto port = std::make_shared<LocalRpcPort>(service);
        if (!sync) {
            // Asynchronous clients receive LPC_CONNECTION_REPLY on their first IOCP notification.
            Message accepted{};
            accepted.total = sizeof(accepted);
            accepted.type = 11;
            std::vector<u8> data(sizeof(accepted));
            std::memcpy(data.data(), &accepted, sizeof(accepted));
            port->replies.push_back({std::move(data), 0});
        }
        *gp<u64>(out) = handles().insert(port, 0x1f0001, 0);
        return st::SUCCESS;
    }
    return std::nullopt;
}

bool is_local(Port& port) { return dynamic_cast<LocalRpcPort*>(&port); }

NTSTATUS exchange(Port& port, Exchange args, Message header, Ipc& io, u32 capacity) {
    auto* rpc = static_cast<LocalRpcPort*>(&port);
    auto& vm = AddressSpace::get();
    NTSTATUS s;
    if (!args.send) {
        std::lock_guard guard(rpc->lock);
        if (rpc->replies.empty()) return st::TIMEOUT;
        auto& [data, context] = rpc->replies.front();
        if (capacity < data.size()) return st::BUFFER_TOO_SMALL;
        std::memcpy(&io.id, data.data() + offsetof(Message, id), sizeof(io.id));
        s = args.deliver(0, args.receive_attrs, io, context);
        if (!ok(s)) return s;
        std::memcpy(gp<void>(args.receive), data.data(), data.size());
        *gp<u64>(args.length) = data.size();
        rpc->replies.pop_front();
        LOG_TRACE("[lrpc] delivered reply");
        return st::SUCCESS;
    }
    if (header.total < 48) return st::INVALID_PARAMETER;
    std::vector<u8> response;
    u64 context = 0;
    if (!args.receive) {
        if (!args.asynchronous || (rpc->service.call != winhttp_rpc && rpc->service.call != epm_rpc))
            return st::NOT_SUPPORTED;
        if (!vm.writable(args.send, sizeof(Message))) return st::ACCESS_VIOLATION;
        u64 security = 0;
        s = args.context(args.send_attrs, context, security);
        LOG_TRACE("[lrpc] message %u context %llx security %llx status %x", header.total, context, security, s);
        if (security) {
            std::lock_guard guard(rpc->lock);
            if (!rpc->contexts.contains(security)) return st::INVALID_HANDLE;
        }
        if (!ok(s)) return s;
        response.resize(capacity);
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
    // Use the validated header snapshot even if the guest changed total during capture.
    std::memcpy(io.data.data() + offsetof(Message, total), &header.total, sizeof(header.total));
    if (auto bind = lrpc::parse_bind(io.data)) {
        // Bind only the matching service interface and negotiate NDR32.
        const auto& id = bind->interface;
        LOG_TRACE("[lrpc] bind %x %x %x %x %x mask %x", id.data[0], id.data[1], id.data[2], id.data[3],
                  id.version, bind->syntax_mask);
        if (!lrpc::accepts(*bind, rpc->service.interface)) return st::NOT_SUPPORTED;
        if (capacity < header.total) return st::BUFFER_TOO_SMALL;
        std::memcpy(gp<void>(args.receive), io.data.data(), header.total);
        *gp<u32>(args.receive + lrpc::syntax_mask_offset) = 1;
        rpc->bound = true;
        return reply(header.total);
    }
    if (!rpc->bound) return st::NOT_SUPPORTED;
    auto request = lrpc::parse_request(io.data);
    if (!request) return st::NOT_SUPPORTED;
    constexpr u32 prefix = 64;
    if (capacity < prefix) return st::BUFFER_TOO_SMALL;
    u32 bytes = 0;
    if (rpc->service.call) {
        s = rpc->service.call(request->opnum, request->input,
                              {gp<u8>(args.receive + prefix), capacity - prefix}, bytes);
        LOG_TRACE("[lrpc] op %u input %u output %u status %x", request->opnum, u32(request->input.size()), bytes, s);
        if (!ok(s)) return s;
    } else if (request->opnum == 0 && header.total == 112) {
        // SspiCli enumerates by binding index zero before scanning user
        // providers. Publish the local catalog, not an authentication SSP.
        bytes = 32;
        if (capacity < prefix + bytes) return st::BUFFER_TOO_SMALL;
        auto* result = gp<u32>(args.receive + prefix);
        std::memset(result, 0, bytes);
        result[1] = 1; // binding count
        result[3] = 1; // non-null NDR context UUID
    } else if (request->opnum == 15 && header.total == 148) {
        // GetUserNameExW: context, aligned CLIENT_ID and EXTENDED_NAME_FORMAT.
        // Match the local account in boot.cpp, without claiming a domain identity.
        std::u16string_view name;
        u32 format;
        std::memcpy(&format, io.data.data() + 144, sizeof(format));
        switch (format & 0xffff) {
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
        LOG_TRACE("[lsa] method %u size %u", request->opnum, header.total);
        auto word = [&](size_t offset) {
            u32 value;
            std::memcpy(&value, io.data.data() + offset, sizeof(value));
            return value;
        };
        if (request->opnum != 3 || header.total != 348 || word(124) != 0xd8 || word(128) != 0xd8 ||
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
    std::memset(gp<void>(args.receive + lrpc::kind_offset), 0, prefix - lrpc::kind_offset);
    *gp<u32>(args.receive + lrpc::kind_offset) = 3; // LRPC_RESPONSE
    *gp<u32>(args.receive + lrpc::call_id_offset) = request->call_id;
    return reply(prefix + bytes);
}

// Local endpoints run as the caller and do not impersonate. Retain the
// requested level on the port for the lifetime of the ALPC context.
NTSTATUS create_context(Port& port, u64 attributes) {
    auto* rpc = dynamic_cast<LocalRpcPort*>(&port);
    if (!rpc) return st::NOT_SUPPORTED;
    auto& vm = AddressSpace::get();
    struct Security { u32 flags, pad; u64 qos, handle; };
    if (!vm.writable(attributes, sizeof(Security))) return st::ACCESS_VIOLATION;
    auto* attr = gp<Security>(attributes);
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

NTSTATUS delete_context(Port& port, u64 handle) {
    auto* rpc = dynamic_cast<LocalRpcPort*>(&port);
    if (!rpc) return st::NOT_SUPPORTED;
    std::lock_guard guard(rpc->lock);
    return rpc->contexts.erase(handle) ? st::SUCCESS : st::INVALID_HANDLE;
}

NTSTATUS associate(Port& port, u64 attributes, u32 size) {
    auto* rpc = dynamic_cast<LocalRpcPort*>(&port);
    if (!rpc) return st::NOT_SUPPORTED;
    NTSTATUS s;
    struct Association { u64 key, port; };
    if (size != sizeof(Association)) return st::INFO_LENGTH_MISMATCH;
    if (!AddressSpace::get().readable(attributes, sizeof(Association))) return st::ACCESS_VIOLATION;
    auto info = *gp<Association>(attributes);
    auto completion = ref_as<Object>(info.port, ObjType::IoCompletion, s);
    if (!completion) return s;
    std::lock_guard guard(rpc->lock);
    rpc->completion = std::move(completion);
    rpc->key = info.key;
    if (!rpc->replies.empty())
        return client().post_completion(rpc->completion->server_obj, {rpc->key, 0, {st::SUCCESS, 0}});
    return st::SUCCESS;
}

}  // namespace nt::local_rpc
