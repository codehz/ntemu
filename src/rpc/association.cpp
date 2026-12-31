#include "association.hpp"
#include "host.hpp"
#include "kernel_client.hpp"
#include "dns_rpc.hpp"
#include "epm_rpc.hpp"
#include "winhttp_rpc.hpp"
#include "lsa_rpc.hpp"
#include "nsi_rpc.hpp"
#include "ole_window.hpp"
#include <map>
#include "key_security.hpp"
#include "service_control.hpp"
#include <cstring>
#include <atomic>
#include <unistd.h>

namespace nt::lrpc {
namespace {
void put(std::vector<u8>& message, size_t offset, u32 value) {
    std::memcpy(message.data() + offset, &value, sizeof(value));
}
void finish(std::vector<u8>& message, u32 kind, u32 call) {
    PortMessage header{};
    header.total = message.size();
    header.length = header.total - sizeof(header);
    std::memcpy(message.data(), &header, sizeof(header));
    put(message, kind_offset, kind);
    put(message, call_id_offset, call);
}
}
Registration registration(size_t index, std::u16string_view name) {
    name.remove_prefix(name.rfind(u'\\') + 1);
    return {endpoints[index].interface, std::string(name.begin(), name.end())};
}
void fault(std::vector<u8>& message, u32 error) {
    auto req = parse_request(message);
    message.assign(64, 0);
    finish(message, 4, req ? req->call_id : 0);
    put(message, 56, error);
}
void finish_view(std::vector<u8>& message, bool mapped) {
    u32 call, bytes = message.size() - 64;
    std::memcpy(&call, message.data() + call_id_offset, sizeof(call));
    message.assign(mapped ? 72 : 64, 0);
    finish(message, mapped ? 3 : 4, call);
    if (mapped) {
        put(message, 48, 4); // ViewPresent
        put(message, 64, bytes);
    } else put(message, 56, 14); // ERROR_OUTOFMEMORY
}
bool Association::complete_control(std::vector<u8>& message) {
    auto req = parse_request(message);
    u32 written = 0;
    std::vector<u8> response(1024);
    auto s = next_control(caller, std::span(response).subspan(64), written);
    if (s == st::PENDING) return false;
    waiting = false;
    if (!ok(s)) fault(message, 6);
    else {
        response.resize(64 + written);
        finish(response, 3, req->call_id);
        message.swap(response);
    }
    return true;
}
void Association::dispatch(Ipc& io) {
    auto& message = io.data;
    if (auto bind = parse_bind(message)) {
        constexpr Interface control{0xa2c45f7c, 0x46ad7d32, 0xafadf596, 0x74be86b4, 1};
        constexpr Interface local_resolver{0xe60c73e6, 0x11cf88f9, 0x2000f19a, 0xf4726eaf, 2};
        constexpr Interface window_properties{0x412f241e, 0x11cec12a, 0x2000ffab, 0x177a6eaf, 0x20000};
        constexpr Interface local_epm{0x0b0a6584, 0x11cf9e0f, 0x8000cfa3, 0x1bcb685f, 0x10001};
        u16 id;
        std::memcpy(&id, message.data() + 76, sizeof(id));
        if (endpoints[endpoint].service == ServiceKind::Scm && accepts(*bind, control) && primary != id)
            dispatcher = id;
        else if (endpoints[endpoint].service == ServiceKind::EndpointMapper && accepts(*bind, window_properties) &&
                 primary != id && resolver != id && local_mapper != id)
            ole_window = id;
        else if (endpoints[endpoint].service == ServiceKind::EndpointMapper && accepts(*bind, local_resolver) &&
                 primary != id && ole_window != id && local_mapper != id)
            resolver = id;
        else if (endpoints[endpoint].service == ServiceKind::EndpointMapper && accepts(*bind, local_epm) &&
                 primary != id && ole_window != id && resolver != id)
            local_mapper = id;
        else if (accepts(*bind, listeners[endpoint].interface) && dispatcher != id && resolver != id &&
                 ole_window != id && local_mapper != id)
            primary = id;
        else return fault(message, 1717);
        put(message, syntax_mask_offset, 1);
        return;
    }
    auto req = parse_request(message);
    if (!req) return fault(message, 1783);
    u16 id;
    std::memcpy(&id, message.data() + 56, sizeof(id));
    if (id != primary && id != dispatcher && id != resolver && id != ole_window && id != local_mapper)
        return fault(message, 1717);
    auto service = endpoints[endpoint].service;
    bool enumeration = service == ServiceKind::Scm && (req->opnum == 14 || req->opnum == 42);
    std::vector<u8> response(enumeration ? 64 + 256 * 1024 + 24 : 56 * 1024);
    auto payload = std::span(response).subspan(64);
    u32 written = 0;
    NTSTATUS s = st::NOT_SUPPORTED;
    switch (service) {
    case ServiceKind::Scm:
        if (id == dispatcher) {
            if (waiting) return fault(message, 1723);
            s = dispatcher_call(scm, req->opnum, req->input, payload, written);
            if (s == st::PENDING) {
                waiting = true;
                return;
            }
        } else s = scm.invoke(req->opnum, req->input, payload, written);
        break;
    case ServiceKind::EndpointMapper: {
        if (id == ole_window) {
            s = ole_window_rpc(caller, resolver_context, req->opnum, req->input, payload, written);
            break;
        }
        if (id == resolver) {
            static std::atomic<u64> next{1};
            struct Exporter {
                std::weak_ptr<void> scope;
                std::vector<u8> info;
            };
            // All local resolver connections are dispatched on the EPM host loop.
            static std::map<u64, Exporter> exporters;
            size_t pos = 64;
            auto word = [&](u32 v) { put(response, pos, v); pos += 4; };
            auto hyper = [&](u64 v) {
                pos = (pos + 7) & ~size_t(7);
                word(v);
                word(v >> 32);
            };
            if (req->opnum == 5 || req->opnum == 6 || req->opnum == 7) {
                if (req->input.size() < 32) return fault(message, 1783);
                u32 header[8];
                std::memcpy(header, req->input.data(), sizeof(header));
                if (!resolver_context || header[0] || header[1] != u32(resolver_context) ||
                    header[2] != resolver_context >> 32 || header[3] != caller || header[4] != u32(getpid()))
                    return fault(message, 6);
                if (req->opnum == 7) { // ServerAllocateOIDs: same exporter, another batch
                    const auto input = req->input;
                    if (input.size() < 44) return fault(message, 1783);
                    u32 released, extent, count;
                    std::memcpy(&released, input.data() + 32, 4);
                    std::memcpy(&extent, input.data() + 36, 4);
                    if (released != extent || released > 4096 || input.size() != 44 + released * 8)
                        return fault(message, 1783);
                    std::memcpy(&count, input.data() + 40 + released * 8, 4);
                    if (count > 4096) return fault(message, 1783);
                    auto it = exporters.find(header[6] | (u64(header[7]) << 32));
                    if (!exporter_scope || it == exporters.end() || it->second.scope.lock() != exporter_scope)
                        return fault(message, 1910);
                    // IDs are monotonic for the host lifetime; returned IDs are never reused.
                    auto first = next.fetch_add(count);
                    word(count);
                    for (u32 i = 0; i < count; ++i) hyper(first + i);
                    word(count);
                    word(0);
                    written = pos - 64;
                    s = st::SUCCESS;
                    break;
                }
                if (req->opnum == 5) { // ClientResolveOXID
                    if (req->input.size() != 36 || header[5]) return fault(message, 1783);
                    auto it = exporters.find(header[6] | (u64(header[7]) << 32));
                    if (it == exporters.end() || it->second.scope.expired()) return fault(message, 1910);
                    const auto& info = it->second.info;
                    std::memcpy(response.data() + pos, info.data(), info.size());
                    pos += info.size();
                    hyper(getpid()); word(0); word(0); word(0); word(0);
                    written = pos - 64;
                    s = st::SUCCESS;
                    break;
                }
                if (req->input.size() < 176) return fault(message, 1783);
                auto count = header[5];
                if (count > 4096 || header[7] != caller) return fault(message, 1783);
                auto oxid = next.fetch_add(1 + count);
                auto input = req->input;
                if (input.size() >= 188) {
                    u32 n, bounds;
                    std::memcpy(&n, input.data() + 176, 4);
                    std::memcpy(&bounds, input.data() + 180, 4);
                    constexpr char16_t prefix[] = u"ncalrpc:[";
                    if (n >= 15 && n <= 1024 && input.size() >= 184 + n * 2 &&
                        !std::memcmp(input.data() + 184, prefix, sizeof(prefix) - 2)) {
                        if ((bounds & 0xffff) != n || (bounds >> 16) != n - 2) return fault(message, 1783);
                        constexpr u64 null_handles[] = {0x50746457, 0x50746457, 0x50746457};
                        if (std::memcmp(input.data() + 152, null_handles, sizeof(null_handles)))
                            return fault(message, 1783);
                        std::u16string binding(n, 0);
                        std::memcpy(binding.data(), input.data() + 184, 2 * n);
                        if (binding[n-5] != u']' || binding.find_first_not_of(char16_t(0), n-4) != binding.npos ||
                            binding.find_first_of(u"[]\\,", 9) != n-5 || binding.find(char16_t(0)) != n-4)
                            return fault(message, 1783);
                        Ipc publish;
                        publish.action = IpcAction::RegisterExporter;
                        publish.name = u"\\RPC Control\\" + binding.substr(9, n-14);
                        publish.flags = OBJ_CASE_INSENSITIVE;
                        publish.context = caller;
                        int fd = -1;
                        if (!ok(client().ipc(publish, fd))) return fault(message, 5);
                        std::erase_if(exporters, [](auto& e) { return e.second.scope.expired(); });
                        if (exporters.size() >= 4096) return fault(message, 1723);
                        if (!exporter_scope) exporter_scope = std::make_shared<int>();
                        auto& entry = exporters[oxid];
                        entry.scope = exporter_scope;
                        // OXID_INFO: deferred local bindings precede the three
                        // aligned user-marshaled null handles in Resolve.
                        entry.info.assign(input.begin() + 24, input.begin() + 152);
                        put(entry.info, 56, 0x20000);
                        std::memcpy(entry.info.data() + 104, &oxid, sizeof(oxid));
                        entry.info.insert(entry.info.end(), input.begin() + 176, input.begin() + 184 + n * 2);
                        entry.info.resize((entry.info.size() + 7) & ~size_t(7));
                        entry.info.insert(entry.info.end(), input.begin() + 152, input.begin() + 176);
                    }
                }
                hyper(oxid); hyper(getpid());
                word(count); word(0); word(count);
                for (u32 i = 0; i < count; ++i) hyper(oxid + 1 + i);
                word(count); hyper(resolver_context);
                word(0x20000); word(4); word(0x20004); word(0); word(0);
                word(0);
                written = pos - 64;
                s = st::SUCCESS;
                break;
            }
            if (req->opnum != 0) return fault(message, 1745);
            // Two optional conformant UTF-16 strings, optional process data,
            // process flags, architecture and reserved OID count (NDR32).
            auto input = req->input;
            auto take = [&](u32& value) {
                if (input.size() < 4) return false;
                std::memcpy(&value, input.data(), 4);
                input = input.subspan(4);
                return true;
            };
            u32 ref, capacity, offset, count;
            for (int i = 0; i < 2; ++i) {
                if (!take(ref)) return fault(message, 1783);
                if (!ref) continue;
                if (!take(capacity) || !take(offset) || !take(count) || !count || offset || count > capacity ||
                    count > input.size() / 2 || input[count * 2 - 2] || input[count * 2 - 1]) return fault(message, 1783);
                auto bytes = (count * 2 + 3) & ~3u;
                if (bytes > input.size()) return fault(message, 1783);
                input = input.subspan(bytes);
            }
            if (!take(ref) || ref || input.size() != 12) return fault(message, 1783);
            std::memcpy(&count, input.data() + 8, 4);
            if (count > 512) return fault(message, 1783);
            // Local object resolver Connect (NDR32). Context handles and
            // reserved object IDs live in this NetworkService host.
            resolver_context = next.fetch_add(1 + count);
            word(0); word(resolver_context); word(resolver_context >> 32); word(caller); word(getpid());
            word(360); // OID timeout, seconds
            word(0x20000); word(4); word(0x20004); word(0); word(0); // four entries, security starts at 2
            hyper(getpid());
            word(count);
            for (u32 i = 0; i < count; ++i) hyper(resolver_context + 1 + i);
            word(count);
            word(0); word(0); word(0); word(0); // resolver flags and security binding
            word(2); word(2); // RPC_C_AUTHN_LEVEL_CONNECT, RPC_C_IMP_LEVEL_IDENTIFY
            word(0); word(0); // protocol sequence count and array
            word(0); word(0); word(0); word(0); // no remote security providers
            word(caller); word(getpid()); hyper(resolver_context);
            word(resolver_context); word(resolver_context >> 32); word(caller); word(getpid());
            // COMBASE copies four mandatory self-relative security descriptors
            // and an optional override. No remote launch/access is offered.
            // Local execution only for the desktop user's SID. No remote
            // execution or activation rights. SYSTEM owns the policy.
            constexpr u32 descriptor[] = {0x80040001, 64, 76, 0, 20, 0x2c0002, 1, 0x240000, 3,
                                          0, 0, 0, 0, 0, 0, 0,
                                          0x101, 0x05000000, 18, 0x101, 0x05000000, 18};
            static_assert(sizeof(cm::kUserSid) == 28);
            constexpr u32 bytes = 4 * sizeof(descriptor);
            for (unsigned i = 0; i < 4; ++i) word(sizeof(descriptor));
            word(0);
            word(bytes); word(0x20004); word(bytes);
            for (unsigned i = 0; i < 4; ++i) {
                std::memcpy(response.data() + pos, descriptor, sizeof(descriptor));
                std::memcpy(response.data() + pos + 36, cm::kUserSid, sizeof(cm::kUserSid));
                pos += sizeof(descriptor);
            }
            word(0);
            written = pos - 64;
            s = st::SUCCESS;
            break;
        }
        if (id == local_mapper)
            s = epm_update(listeners, caller, req->opnum, req->input, payload, written);
        else s = epm_rpc(listeners, req->opnum, req->input, payload, written);
        break;
    }
    case ServiceKind::LsaPolicy:
        s = lsa_policy_rpc(scm, req->opnum, req->input, payload, written);
        break;
    case ServiceKind::Lsa:
        s = lsa_rpc(req->opnum, req->input, payload, written, io.sid, io.allocation);
        for (auto& slot : io.allocation.slots) slot += 64; // stub-relative to PORT_MESSAGE-relative
        break;
    case ServiceKind::DnsResolver:
        s = dns_rpc(req->opnum, req->input, payload, written);
        break;
    case ServiceKind::WinHttp:
        s = winhttp_rpc(req->opnum, req->input, payload, written);
        break;
    case ServiceKind::Nsi:
        if (nsi.parked) return fault(message, 1723);
        s = nsi_rpc(nsi, req->opnum, req->input, payload, written, nsi.parked);
        if (s == st::PENDING) return;
        break;
    }
    if (!ok(s) || written > payload.size()) return fault(message, s == st::NOT_SUPPORTED ? 1745 : 1783);
    response.resize(64 + written);
    if (response.size() <= inline_limit) finish(response, 3, req->call_id);
    else put(response, call_id_offset, req->call_id); // The attached host thread builds the view.
    message.swap(response);
}
} // namespace nt::lrpc
