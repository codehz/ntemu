#include "association.hpp"
#include "epm_rpc.hpp"
#include "winhttp_rpc.hpp"
#include "local_rpc.hpp"
#include <cstring>

namespace nt::lrpc {
namespace {
constexpr Interface interfaces[] = {
    {0x367abb81, 0x35f19844, 0xf09832ad, 0x03100038, 2},
    {0xe1af8308, 0x11c95d1f, 0x0008a491, 0xfaa0142b, 3},
    {0x3473dd4d, 0x40062e88, 0x5722ba9c, 0x10dd0909, 0x10005},
};
void put(std::vector<u8>& message, size_t offset, u32 value) {
    std::memcpy(message.data() + offset, &value, sizeof(value));
}
void finish(std::vector<u8>& message, u32 kind, u32 call) {
    local_rpc::Message header{};
    header.total = message.size();
    header.length = header.total - sizeof(header);
    std::memcpy(message.data(), &header, sizeof(header));
    put(message, kind_offset, kind);
    put(message, call_id_offset, call);
}
}
Registration registration(size_t index, std::u16string_view name) {
    name.remove_prefix(name.rfind(u'\\') + 1);
    return {interfaces[index], std::string(name.begin(), name.end())};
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
    auto s = endpoint == 0 ? scm.invoke(req->opnum, req->input, payload, written) :
             endpoint == 1 ? epm_rpc(listeners, req->opnum, req->input, payload, written) :
                             winhttp_rpc(req->opnum, req->input, payload, written);
    if (!ok(s) || written > payload.size()) return fault(message, s == st::NOT_SUPPORTED ? 1745 : 1783);
    response.resize(64 + written);
    finish(response, 3, req->call_id);
    message.swap(response);
}
} // namespace nt::lrpc
