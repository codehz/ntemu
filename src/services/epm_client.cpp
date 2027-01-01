#include "epm_client.hpp"
#include "host.hpp"
#include "ipc.hpp"
#include "kernel_client.hpp"
#include "log.hpp"
#include <cstring>
#include <unistd.h>

namespace nt {
namespace {
constexpr auto& mapper_service = service_interfaces[4];
static_assert(std::u16string_view(mapper_service.name) == u"RPCEPTMAPPER" &&
              endpoints[0].service == ServiceKind::Scm);

// The local registration interface is not the public ept_map v3 interface.
constexpr lrpc::Interface local_epm{0x0b0a6584, 0x11cf9e0f, 0x8000cfa3, 0x1bcb685f, 0x10001};
constexpr lrpc::Interface ndr{0x8a885d04, 0x11c91ceb, 0x0008e89f, 0x6048102b, 2};

void bind_mapper(proto::BufOut& out) {
    out.b.resize(lrpc::kind_offset);
    out.w32(1);
    out.w64(0);
    out.raw(&local_epm, sizeof(local_epm));
    out.w32(3); // NDR32 and NDR64, presentation IDs 0 and 1
    out.w32(1u << 16);
    out.w64(0);
    out.w64(1);
    out.w64(1);
    out.w64(0);
}

void insert_endpoint(proto::BufOut& out, bool dns) {
    out.b.resize(lrpc::call_id_offset);
    out.w32(2); // call ID
    out.w32(1); // negotiated NDR64 presentation
    out.w32(2); // local insert
    out.b.resize(104 + 20); // remaining LRPC header, then null [in,out] context
    out.w32(1);
    out.w64(1); // conformant entry array
    out.w64(0);
    out.w64(0); // nil object UUID
    out.w64(0x20000); // deferred tower
    out.w64(0);
    out.w64(1); // varying annotation, empty NUL-terminated string
    out.w64(0);

    // Towers always describe classic NDR, even inside an NDR64 call.
    std::string_view endpoint = dns ? "DNSRESOLVER" : "NTSVCS";
    const auto& iface = dns ? service_interfaces[2].interface : endpoints[0].interface;
    const u32 length = 64 + endpoint.size() + 1;
    out.w64(length);
    out.w32(length);
    auto word = [&](u16 v) { out.raw(&v, sizeof(v)); };
    word(4);
    for (const auto& syntax : {iface, ndr}) {
        word(19);
        out.w8(0x0d);
        out.raw(syntax.data, sizeof(syntax.data));
        word(syntax.version);
        word(2);
        word(syntax.version >> 16);
    }
    word(1);
    out.w8(0x0c); // connection-oriented RPC
    word(2);
    word(0);
    word(1);
    out.w8(0x10); // ncalrpc
    word(endpoint.size() + 1);
    out.raw(endpoint.data(), endpoint.size() + 1);
    while (out.b.size() % 4) out.w8(0);
    out.w32(1); // replace
    out.b.resize(out.b.size() + 20); // null optional registration arguments
}
} // namespace

EpmClient::~EpmClient() { close_port(); }

void EpmClient::close_port() {
    if (fd_ >= 0) ::close(fd_);
    fd_ = -1;
    if (port_) client().release_object(port_);
    port_ = 0;
}

bool EpmClient::submit(Ipc& io) {
    PortMessage header{};
    header.total = io.data.size();
    header.length = header.total - sizeof(header);
    std::memcpy(io.data.data(), &header, sizeof(header));
    io.port = port_;
    io.security_level = 1; // SecurityIdentification on both connection and request
    if (client().ipc(io, fd_) != st::PENDING) return false;
    port_ = io.port;
    transaction_ = io.id;
    return fd_ >= 0;
}

bool EpmClient::connect() {
    Ipc io;
    io.action = IpcAction::Connect;
    io.flags = OBJ_CASE_INSENSITIVE;
    io.name = mapper_service.port;
    io.data.resize(sizeof(PortMessage));
    return submit(io);
}

bool EpmClient::advance() {
    ::close(fd_);
    fd_ = -1;
    Ipc io;
    io.action = IpcAction::Collect;
    io.port = port_;
    io.id = transaction_;
    io.capacity = 4096;
    auto status = client().ipc(io, fd_);
    if (status == st::PENDING) return fd_ >= 0;
    PortMessage header;
    if (status != st::SUCCESS || io.data.size() < sizeof(header)) return false;
    std::memcpy(&header, io.data.data(), sizeof(header));
    if (header.pid != mapper_ || header.total != io.data.size()) return false;
    proto::BufOut out;
    if (phase_ == Phase::Connect) {
        phase_ = Phase::Bind;
        bind_mapper(out);
    } else if (phase_ == Phase::Bind) {
        auto bind = lrpc::parse_bind(io.data);
        if (!bind || !lrpc::accepts(*bind, local_epm, 2)) return false;
        phase_ = Phase::Insert;
        insert_endpoint(out, dns_);
    } else {
        // LRPC response header, registration context (20 bytes), status.
        if (io.data.size() < 88) return false;
        proto::BufIn in(io.data);
        in.at = lrpc::kind_offset;
        if (in.r32() != 3) return false;
        in.at = lrpc::call_id_offset;
        if (in.r32() != 2) return false;
        in.at = 84;
        auto result = in.r32();
        LOG_TRACE("[scm] local EPM mapper=%u %s insert=%x", mapper_, dns_ ? "DNSRESOLVER" : "NTSVCS", result);
        if (result) return false;
        phase_ = Phase::Registered;
        return true; // keep the port open for context rundown
    }
    Ipc request;
    request.action = IpcAction::Request;
    request.data = std::move(out.b);
    return submit(request);
}

void EpmClient::monitor(u32 mapper, bool demand, std::vector<pollfd>& waits) {
    if (mapper != mapper_) {
        close_port();
        mapper_ = mapper;
        phase_ = Phase::Idle;
    }
    if (!mapper || phase_ == Phase::Registered) return;
    bool success;
    if (phase_ == Phase::Idle || phase_ == Phase::Failed) {
        if (!demand) return;
        deadline_ = Clock::now() + std::chrono::seconds(3);
        phase_ = Phase::Connect;
        success = connect();
    } else {
        pollfd wait{fd_, POLLIN, 0};
        success = Clock::now() < deadline_ && (::poll(&wait, 1, 0) <= 0 || advance());
    }
    if (!success) {
        LOG_TRACE("[scm] local EPM mapper=%u failed phase=%u", mapper, unsigned(phase_));
        close_port();
        phase_ = Phase::Failed;
    }
    if (pending()) waits.push_back({fd_, POLLIN, 0});
}
} // namespace nt
