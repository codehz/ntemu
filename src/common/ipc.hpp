#pragma once
#include "protocol.hpp"

namespace nt {
enum class IpcAction : u32 {
    Create, Connect, Accept, Complete, Send, Request, Reply, Receive, Listen, Collect, Cancel, Disconnect, Associate
};

struct Ipc {
    IpcAction action{};
    u64 port = 0, context = 0, handle = 0, view = 0, size = 0;
    u32 flags = 0, id = 0, capacity = 0, access = 0;
    std::u16string name;
    std::vector<u8> data;
    u64 completion = 0, key = 0;

    std::vector<u8> sid;

    std::string sid_text() const {
        u64 authority = 0;
        for (size_t i = 2; i < 8; ++i) authority = (authority << 8) | sid[i];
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
        if (!in.ok || action > IpcAction::Associate || bytes > 56 * 1024 || in.n - in.at < bytes + 20) return false;
        data.assign(in.p + in.at, in.p + in.at + bytes);
        in.at += bytes;
        completion = in.r64();
        key = in.r64();
        auto len = in.r32();
        if (!in.ok || len != in.n - in.at || len > 68) return false;
        sid.assign(in.p + in.at, in.p + in.n);
        in.at = in.n;
        return !len || (len >= 8 && sid[0] == 1 && len == 8u + 4u * sid[1]);
    }
};
}  // namespace nt
