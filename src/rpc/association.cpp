#include "association.hpp"
#include "host.hpp"
#include "kernel_client.hpp"
#include <algorithm>
#include <poll.h>
#include <unistd.h>
#include "dns_rpc.hpp"
#include "epm_rpc.hpp"
#include "winhttp_rpc.hpp"
#include "ipc.hpp"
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
void Association::dispatch(std::vector<u8>& message) {
    if (auto bind = parse_bind(message)) {
        bound = accepts(*bind, listeners[endpoint].interface);
        if (!bound) return fault(message, 1717);
        put(message, syntax_mask_offset, 1);
        return;
    }
    auto req = parse_request(message);
    if (!req || !bound) return fault(message, req ? 1717 : 1783);
    std::vector<u8> response(56 * 1024);
    auto payload = std::span(response).subspan(64);
    u32 written = 0;
    auto service = endpoints[endpoint].service;
    NTSTATUS s = st::NOT_SUPPORTED;
    switch (service) {
    case ServiceKind::Scm:
        s = scm.invoke(req->opnum, req->input, payload, written);
        break;
    case ServiceKind::EndpointMapper: {
        std::vector<Registration> live;
        auto mask = client().live_endpoints();
        for (size_t i = 0; i < listeners.size(); ++i)
            if (mask & (1u << i)) live.push_back(listeners[i]);
        s = epm_rpc(live, req->opnum, req->input, payload, written);
        break;
    }
    case ServiceKind::DnsResolver:
        s = dns_rpc(req->opnum, req->input, payload, written);
        break;
    case ServiceKind::WinHttp:
        s = winhttp_rpc(req->opnum, req->input, payload, written);
        break;
    }
    // The only service supported by SCM is WinHttpAutoProxySvc. A successful
    // open creates demand for its listener before clients ask EPM for a tower.
    if (service == ServiceKind::Scm && req->opnum == 16 && ok(s) && written == 24 &&
        std::all_of(payload.begin() + 20, payload.begin() + 24, [](u8 b) { return !b; })) {
        u64 generation = 0;
        int fd;
        auto status = client().bootstrap(winhttp_endpoint, generation, fd);
        if (status == st::PENDING) {
            pollfd ready{fd, POLLIN, 0};
            int n = ::poll(&ready, 1, 11000);
            ::close(fd);
            if (n <= 0) return fault(message, 1722);
            status = client().bootstrap(winhttp_endpoint, generation, fd);
        }
        if (status != st::SUCCESS) return fault(message, 1722);
    }
    if (!ok(s) || written > payload.size()) return fault(message, s == st::NOT_SUPPORTED ? 1745 : 1783);
    response.resize(64 + written);
    finish(response, 3, req->call_id);
    message.swap(response);
}
} // namespace nt::lrpc
