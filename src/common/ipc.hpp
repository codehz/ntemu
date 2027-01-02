#pragma once
#include "protocol.hpp"

namespace nt {
struct PortMessage {
    u16 length, total, type, info;
    u64 pid, tid;
    u32 id, pad;
    u64 view;
};
static_assert(sizeof(PortMessage) == 40);

enum class IpcAction : u32 {
    Create, Connect, Accept, Complete, Send, Request, Reply, Receive, Listen, Collect, Cancel, Disconnect, Associate, Query,
    IdentifySender = 15, LocalProxyCompletion
};

struct Ipc {
    IpcAction action{};
    u64 port = 0, context = 0, handle = 0, view = 0, size = 0;
    u32 flags = 0, id = 0, capacity = 0, access = 0;
    std::u16string name;
    std::vector<u8> data;
    u64 completion = 0, key = 0;

    std::vector<u8> sid;
    u32 security_level = ~0u; // absent; never a credential

    bool async_connect = false;
    bool server_descriptor = false;
    std::vector<u8> server_security;
    bool server_view_wanted = false;
    u64 client_view = 0, server_view = 0;
    u64 client_view_base = 0;
    u64 client_view_size = 0, server_view_size = 0;
    u64 msg_context = 0;
    u64 impersonation = 0; // Retained sender context, not a transferable handle.

    std::string sid_text() const {
        u64 authority = 0;
        std::string text = "S-1-" + std::to_string(authority);
        for (size_t i = 8; i < sid.size(); i += 4) {
            u32 value;
            std::memcpy(&value, sid.data() + i, 4);
            text += "-" + std::to_string(value);
        }
        return text;
    }

    void encode(proto::BufOut& out) const {
        out.w32(static_cast<u32>(action));
        out.w64(port);
        out.w64(context);
        out.w64(handle);
        out.w64(view);
        out.w64(size);
        out.w32(flags);
        out.w32(id);
        out.w32(capacity);
        out.w32(access);
        out.wstr(name);
        out.w32(data.size());
        if (!data.empty()) out.raw(data.data(), data.size());
        out.w64(completion);
        out.w64(key);
        out.w32(sid.size());
        if (!sid.empty()) out.raw(sid.data(), sid.size());
        out.w32(security_level);
        out.w8(async_connect | (server_descriptor << 1) | (server_view_wanted << 2));
        if (server_descriptor) {
            out.w32(server_security.size());
            if (!server_security.empty()) out.raw(server_security.data(), server_security.size());
        }
        out.w64(client_view);
        out.w64(server_view);
        out.w64(client_view_base);
        out.w64(client_view_size);
        out.w64(server_view_size);
        out.w64(msg_context);
        out.w64(impersonation);
    }

    bool decode(proto::BufIn& in) {
        action = static_cast<IpcAction>(in.r32());
        port = in.r64();
        context = in.r64();
        handle = in.r64();
        view = in.r64();
        size = in.r64();
        flags = in.r32();
        id = in.r32();
        capacity = in.r32();
        access = in.r32();
        name = in.rstr();
        auto bytes = in.r32();
        if (!in.ok || (action > IpcAction::Query && action < IpcAction::IdentifySender) ||
            action > IpcAction::LocalProxyCompletion || bytes > 56 * 1024 || in.n - in.at < bytes + 33) return false;
        data.assign(in.p + in.at, in.p + in.at + bytes);
        in.at += bytes;
        completion = in.r64();
        key = in.r64();
        auto len = in.r32();
        if (!in.ok || len > 68 || len + 13 > in.n - in.at) return false;
        sid.assign(in.p + in.at, in.p + in.at + len);
        in.at += len;
        security_level = in.r32();
        auto connect_flags = in.r8();
        if (connect_flags > 7) return false;
        async_connect = connect_flags & 1;
        server_descriptor = connect_flags & 2;
        if (server_descriptor) {
            auto n = in.r32();
            if (!in.ok || n > 65536 || n > in.n - in.at) return false;
            server_security.assign(in.p + in.at, in.p + in.at + n);
            in.at += n;
        }
        server_view_wanted = connect_flags & 4;
        client_view = in.r64();
        server_view = in.r64();
        client_view_base = in.r64();
        client_view_size = in.r64();
        server_view_size = in.r64();
        msg_context = in.r64();
        impersonation = in.r64();
        if (!in.ok || in.at != in.n) return false;
        if (security_level != ~0u && security_level > 3) return false;
        return !len || (len >= 8 && sid[0] == 1 && len == 8u + 4u * sid[1]);
    }
};
}  // namespace nt
