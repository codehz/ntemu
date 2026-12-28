#include "association.hpp"
#include "host.hpp"
#include "kernel_client.hpp"
#include "dns_rpc.hpp"
#include "epm_rpc.hpp"
#include "winhttp_rpc.hpp"
#include "lsa_rpc.hpp"
#include "service_control.hpp"
#include <cstring>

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
        u16 id;
        std::memcpy(&id, message.data() + 76, sizeof(id));
        if (endpoints[endpoint].service == ServiceKind::Scm && accepts(*bind, control) && primary != id)
            dispatcher = id;
        else if (accepts(*bind, listeners[endpoint].interface) && dispatcher != id) primary = id;
        else return fault(message, 1717);
        put(message, syntax_mask_offset, 1);
        return;
    }
    auto req = parse_request(message);
    if (!req) return fault(message, 1783);
    u16 id;
    std::memcpy(&id, message.data() + 56, sizeof(id));
    if (id != primary && id != dispatcher) return fault(message, 1717);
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
        std::vector<Registration> live;
        auto mask = client().live_endpoints();
        for (size_t i = 0; i < listeners.size(); ++i)
            if (mask & (1u << i)) live.push_back(listeners[i]);
        s = epm_rpc(live, req->opnum, req->input, payload, written);
        break;
    }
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
    }
    if (!ok(s) || written > payload.size()) return fault(message, s == st::NOT_SUPPORTED ? 1745 : 1783);
    response.resize(64 + written);
    if (response.size() <= inline_limit) finish(response, 3, req->call_id);
    else put(response, call_id_offset, req->call_id); // The attached host thread builds the view.
    message.swap(response);
}
} // namespace nt::lrpc
