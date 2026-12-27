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
        if (!data.empty()) out.raw(data.data(), data.size());
        out.w64(completion);
        out.w64(key);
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
        if (!in.ok || action > IpcAction::Associate || in.n - in.at < 16 || in.n - in.at - 16 > 56 * 1024) return false;
        data.assign(in.p + in.at, in.p + in.n - 16);
        in.at = in.n - 16;
        completion = in.r64();
        key = in.r64();
        return true;
    }
};
}  // namespace nt
