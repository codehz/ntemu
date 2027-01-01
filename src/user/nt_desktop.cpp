#include "abi/environment.hpp"
#include "boot.hpp"
#include "kernel_client.hpp"
#include "key_security.hpp"
#include "user/user_view.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {

constexpr auto station = ObjType::WindowStation;
constexpr auto desktop = ObjType::Desktop;

// Except for BuildNameList these services return HANDLE or BOOL directly.
u64 fail(u32 error) {
    *gp<u32>(t_self->teb + teb::LastErrorValue) = error; // LastErrorValue
    return 0;
}

u64 user_error(NTSTATUS status) {
    switch (status) {
        case st::OBJECT_NAME_NOT_FOUND:
        case st::NOT_FOUND: return fail(2);
        case st::OBJECT_PATH_NOT_FOUND: return fail(3);
        case st::ACCESS_DENIED:
        case 0xc0000235: return fail(5);
        case st::INVALID_HANDLE:
        case st::OBJECT_TYPE_MISMATCH: return fail(6);
        case st::DEVICE_BUSY: return fail(170);
        case st::INVALID_CID: return fail(1444);
        case st::OBJECT_NAME_INVALID: return fail(123);
        case st::OBJECT_NAME_COLLISION: return fail(183);
        case st::ACCESS_VIOLATION: return fail(998);
        default: return fail(87);
    }
}

u64 install(UserReply& reply, ObjType type, u32 attrs) {
    if (!ok(reply.status)) return user_error(reply.status);
    auto obj = std::make_shared<Object>(type);
    obj->server_obj = reply.id;
    obj->name = std::move(reply.name);
    return handles().insert(std::move(obj), reply.access, attrs);
}

u64 open_user(Call& c, UserOp op, u32 access) {
    auto& vm = AddressSpace::get();
    if (!vm.readable(c.arg(0), sizeof(ObjectAttributes))) return fail(998);
    auto oa = *gp<ObjectAttributes>(c.arg(0));
    if (oa.Length != sizeof(oa)) return fail(87);
    std::u16string_view name;
    if (oa.ObjectName) {
        if (!vm.readable(oa.ObjectName, sizeof(UnicodeString))) return fail(998);
        auto us = *gp<UnicodeString>(oa.ObjectName);
        if ((us.Length & 1) || us.Length > us.MaximumLength) return fail(87);
        if (us.Length) {
            if (!vm.readable(us.Buffer, us.Length)) return fail(998);
            name = {gp<char16_t>(us.Buffer), us.Length / sizeof(char16_t)};
            if (name.find(u'\0') != name.npos) return fail(123);
        }
    }
    bool winsta = op == UserOp::OpenStation || op == UserOp::CreateStation;
    u64 root = 0;
    if (oa.RootDirectory) {
        HandleEntry e;
        if (!handles().entry(oa.RootDirectory, e) || e.obj->type != (winsta ? ObjType::Directory : station))
            return fail(6);
        // USER32 opens the session WindowStations directory for relative station names.
        if (!winsta) {
            if (op == UserOp::CreateDesktop && !(e.access & 2)) return fail(5); // WINSTA_CREATEDESKTOP
            root = e.obj->server_obj;
        }
    }
    auto reply = client().user_object(op, root, access, name);
    return install(reply, winsta ? station : desktop, oa.Attributes & OBJ_INHERIT);
}

NTSYS(NtUserOpenWindowStation) { return open_user(c, UserOp::OpenStation, c.arg32(1)); }
NTSYS(NtUserCreateWindowStation) { return open_user(c, UserOp::CreateStation, c.arg32(1)); }
NTSYS(NtUserCreateWindowStationEx) { return open_user(c, UserOp::CreateStation, c.arg32(1)); }
NTSYS(NtUserOpenDesktop) { return open_user(c, UserOp::OpenDesktop, c.arg32(2)); }
NTSYS(NtUserCreateDesktopEx) { return open_user(c, UserOp::CreateDesktop, c.arg32(4)); }

NTSYS(NtUserOpenInputDesktop) {
    auto reply = client().user_object(UserOp::InputDesktop, 0, c.arg32(2));
    return install(reply, desktop, c.arg32(1) ? OBJ_INHERIT : 0);
}

// One process per emulator. Key zero is its station, other keys are desktop TIDs.
// A Set binds the exact supplied handle, not every open of that server object.
struct Binding {
    u64 handle;
    std::weak_ptr<Object> object;
    bool protected_before;
};
std::mutex binding_mu;
std::map<u64, Binding> bindings;

void unbind(u64 key) {
    auto node = bindings.extract(key);
    if (!node) return;
    auto& b = node.mapped();
    if (b.protected_before) return;
    HandleEntry e;
    if (!handles().entry(b.handle, e) || e.obj != b.object.lock()) return;
    for (auto& [tid, other] : bindings)
        if (other.handle == b.handle && other.object.lock() == e.obj) return;
    handles().set_flags(b.handle, e.attributes & OBJ_INHERIT, false);
}

u64 get_bound(u64 key) {
    std::lock_guard lock(binding_mu);
    auto it = bindings.find(key);
    if (it != bindings.end()) {
        auto obj = it->second.object.lock();
        if (obj && handles().get(it->second.handle) == obj) return it->second.handle;
        bindings.erase(it);
    }
    auto reply = client().user_object(key ? UserOp::GetDesktop : UserOp::GetStation, 0, 0, {}, key);
    if (!ok(reply.status)) return user_error(reply.status);
    // Get acquired one reference. Share an existing desktop handle across threads.
    for (auto& [tid, b] : bindings) {
        auto obj = b.object.lock();
        if (obj && obj->server_obj == reply.id && handles().get(b.handle) == obj) {
            client().release_object(reply.id);
            bindings.emplace(key, b);
            return b.handle;
        }
    }
    u64 h = install(reply, key ? desktop : station, 1); // protect from NtClose
    bindings.emplace(key, Binding{h, handles().get(h), false});
    return h;
}

u64 set_bound(u64 key, u64 h) {
    std::lock_guard lock(binding_mu);
    h &= ~3ull;
    HandleEntry e;
    if (!handles().entry(h, e) || e.obj->type != (key ? desktop : station)) return fail(6);
    bool was_protected = e.attributes & 1;
    for (auto& [tid, b] : bindings) {
        if (b.handle == h && b.object.lock() == e.obj) {
            if (tid == key) return 1;
            was_protected = b.protected_before;
        }
    }
    auto status = handles().set_flags(h, e.attributes & OBJ_INHERIT, true);
    if (!ok(status)) return user_error(status);
    auto reply = client().user_object(key ? UserOp::SetDesktop : UserOp::SetStation,
                                      e.obj->server_obj, e.access, {}, key);
    if (!ok(reply.status)) {
        if (!(e.attributes & 1)) handles().set_flags(h, e.attributes & OBJ_INHERIT, false);
        return user_error(reply.status);
    }
    if (key && *gp<u64>(t_self->teb + teb::DesktopInfo)) set_user_desktop(t_self->teb, reply.visible);
    unbind(key);
    bindings.emplace(key, Binding{h, e.obj, was_protected});
    return 1;
}

u64 close_user(u64 h, ObjType type) {
    std::lock_guard lock(binding_mu);
    h &= ~3ull;
    auto obj = handles().get(h);
    if (!obj || obj->type != type) return fail(6);
    for (auto& [tid, b] : bindings)
        if (b.handle == h && b.object.lock() == obj) return fail(170); // ERROR_BUSY
    u64 id = 0;
    auto status = handles().close(h, id);
    if (!ok(status)) return user_error(status);
    if (id) client().release_object(id);
    return 1;
}

NTSYS(NtUserGetProcessWindowStation) { return get_bound(0); }
NTSYS(NtUserSetProcessWindowStation) { return set_bound(0, c.arg(0)); }
NTSYS(NtUserGetThreadDesktop) { return get_bound(c.arg32(0) ? c.arg32(0) : t_self->tid); }
NTSYS(NtUserSetThreadDesktop) { return set_bound(t_self->tid, c.arg(0)); }
NTSYS(NtUserCloseWindowStation) { return close_user(c.arg(0), station); }
NTSYS(NtUserCloseDesktop) { return close_user(c.arg(0), desktop); }

NTSYS(NtUserGetObjectInformation) {
    HandleEntry e;
    if (!handles().entry(c.arg(0), e) || (e.obj->type != station && e.obj->type != desktop)) return fail(6);
    auto reply = client().user_object(UserOp::Query, e.obj->server_obj, e.access);
    if (!ok(reply.status)) return user_error(reply.status);
    auto copy = [&](const void* data, u32 bytes) -> u64 {
        auto& vm = AddressSpace::get();
        if (u64 needed = c.arg(4)) {
            if (!vm.writable(needed, sizeof(bytes))) return fail(998);
            std::memcpy(gp<void>(needed), &bytes, sizeof(bytes));
        }
        if (c.arg32(3) < bytes) return fail(122);
        if (!vm.writable(c.arg(2), bytes)) return fail(998);
        std::memcpy(gp<void>(c.arg(2)), data, bytes);
        return 1;
    };
    bool winsta = e.obj->type == station;
    switch (c.arg32(1)) {
        case 1: { // UOI_FLAGS
            u32 flags[] = {bool(e.attributes & OBJ_INHERIT), 0, winsta && reply.visible};
            return copy(flags, sizeof(flags));
        }
        case 2: return copy(reply.name.c_str(), (reply.name.size() + 1) * 2); // UOI_NAME
        case 3: return winsta ? copy(u"WindowStation", sizeof(u"WindowStation"))
                              : copy(u"Desktop", sizeof(u"Desktop"));
        case 4: {
            if (g_config.account) {
                u8 sid[sizeof(kLocalSystemSid)];
                std::memcpy(sid, kLocalSystemSid, sizeof(sid));
                sid[8] = static_cast<u8>(g_config.account);
                return copy(sid, sizeof(sid));
            }
            return g_config.local_system ? copy(kLocalSystemSid, sizeof(kLocalSystemSid))
                                         : copy(cm::profile_sid().data(), cm::profile_sid().size());
        }
        case 6: { // UOI_IO
            if (winsta) return fail(87);
            u32 input = reply.visible;
            return copy(&input, sizeof(input));
        }
        default: return fail(87);
    }
}

NTSYS(NtUserBuildNameList) {
    u64 id = 0;
    if (u64 h = c.arg(0)) {
        HandleEntry e;
        if (!handles().entry(h, e) || e.obj->type != station) return st::INVALID_HANDLE;
        if (!(e.access & 1)) return st::ACCESS_DENIED; // WINSTA_ENUMDESKTOPS
        id = e.obj->server_obj;
    }
    auto reply = client().user_object(id ? UserOp::EnumDesktops : UserOp::EnumStations, id);
    if (!ok(reply.status)) return reply.status;
    // USER32 retries STATUS_BUFFER_TOO_SMALL, then walks count NUL-terminated WCHAR strings.
    struct NameList { u32 bytes, count; } header{8, static_cast<u32>(reply.names.size())};
    for (auto& name : reply.names) header.bytes += (name.size() + 1) * 2;
    auto& vm = AddressSpace::get();
    if (!vm.writable(c.arg(3), 4)) return st::ACCESS_VIOLATION;
    std::memcpy(gp<void>(c.arg(3)), &header.bytes, 4);
    if (c.arg32(1) < header.bytes) return st::BUFFER_TOO_SMALL;
    if (!vm.writable(c.arg(2), header.bytes)) return st::ACCESS_VIOLATION;
    auto out = gp<u8>(c.arg(2));
    std::memcpy(out, &header, sizeof(header));
    out += sizeof(header);
    for (auto& name : reply.names) {
        size_t bytes = (name.size() + 1) * 2;
        std::memcpy(out, name.c_str(), bytes);
        out += bytes;
    }
    return st::SUCCESS;
}

}  // namespace

void release_thread_desktop(u64 tid) {
    std::lock_guard lock(binding_mu);
    unbind(tid);
}

}  // namespace nt
