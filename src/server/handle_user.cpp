#include "server_internal.hpp"

namespace nt::server {
namespace {

using Names = std::map<std::u16string, std::weak_ptr<Object>>;

// Handles and bindings own objects, names do not. A live desktop keeps its
// station alive even after the last station handle has been closed.
struct Station final : Object {
    explicit Station(u32 session) : Object(ObjType::WindowStation), session(session) {}
    u32 session;
    Names desktops;
};

struct Desktop final : Object {
    explicit Desktop(std::shared_ptr<Station> parent)
        : Object(ObjType::Desktop), station(std::move(parent)) {}
    std::shared_ptr<Station> station;
};

std::shared_ptr<Station> station_of(const std::shared_ptr<Object>& obj) {
    if (obj->type == ObjType::Desktop) return static_cast<Desktop&>(*obj).station;
    return std::static_pointer_cast<Station>(obj);
}

bool valid_leaf(const std::u16string& name) {
    return !name.empty() && name.find_first_of(u"\\\0", 0, 2) == name.npos;
}

template<class T, class Arg>
std::shared_ptr<T> named(Names& names, const std::u16string& name, bool create, const Arg& arg) {
    auto key = upcase(name);
    auto it = names.find(key);
    if (it != names.end()) {
        if (auto obj = it->second.lock()) return std::static_pointer_cast<T>(obj);
        names.erase(it);
    }
    if (!create) return {};
    // Bound stale entries even for clients that never enumerate or reuse names.
    std::erase_if(names, [](const auto& entry) { return entry.second.expired(); });
    auto obj = std::make_shared<T>(arg);
    obj->name = name;
    names.emplace(std::move(key), obj);
    return obj;
}

NTSTATUS map_access(bool station, u32& access) {
    constexpr u32 read_control = 0x20000;
    const u32 all = station ? 0xf037f : 0xf01ff;
    const u32 read = read_control | (station ? 0x303 : 0x41);
    const u32 write = read_control | (station ? 0x1c : 0xbe);
    const u32 execute = read_control | (station ? 0x60 : 0x100);
    u32 granted = access & 0x0dffffff;
    if (access & 0x80000000) granted |= read;
    if (access & 0x40000000) granted |= write;
    if (access & 0x20000000) granted |= execute;
    if (access & 0x12000000) granted |= all; // GENERIC_ALL or MAXIMUM_ALLOWED
    if (granted & 0x01000000) return st::PRIVILEGE_NOT_HELD;
    if (granted & ~all) return st::ACCESS_DENIED;
    access = granted;
    return st::SUCCESS;
}

} // namespace

void Server::init_user(NtSession& session) {
    auto station = named<Station>(session.stations, session.id ? u"WinSta0" : u"Service-0x0-3e7$",
                                  true, session.id);
    session.input_desktop = named<Desktop>(station->desktops, u"Default", true, station);
}

NTSTATUS Server::bind_user(ProcState& child, ProcState* parent, Thread* creator, Thread& initial) {
    auto& session = ss.sessions.entries.at(child.proc->session_id);
    bool inherit = parent && parent->proc->session_id == session.id && parent->window_station;
    auto station = station_of(inherit ? parent->window_station : session.input_desktop);
    const auto& path = child.desktop_name;
    auto sep = path.find(u'\\');
    if (sep != path.npos) {
        auto name = path.substr(0, sep);
        if (!valid_leaf(name)) return st::OBJECT_NAME_INVALID;
        station = named<Station>(session.stations, name, false, session.id);
        if (!station) return st::OBJECT_NAME_NOT_FOUND;
    }
    std::shared_ptr<Object> desktop;
    if (path.empty() && inherit) {
        desktop = creator && creator->desktop ? creator->desktop : parent->default_desktop;
        if (desktop && station_of(desktop) != station) desktop.reset();
    }
    if (!desktop) {
        auto name = path.empty() ? u"Default" : path.substr(sep == path.npos ? 0 : sep + 1);
        if (!valid_leaf(name)) return st::OBJECT_NAME_INVALID;
        desktop = named<Desktop>(station->desktops, name, false, station);
        if (!desktop) return st::OBJECT_NAME_NOT_FOUND;
    }
    child.window_station = station;
    initial.desktop = child.default_desktop = desktop;
    child.desktop_name = station->name + u"\\" + desktop->name;
    return st::SUCCESS;
}

void Server::handle_user(Conn& conn, BufIn& in) {
    auto op = static_cast<UserOp>(in.r32());
    u64 id = in.r64();
    u32 access = in.r32();
    auto name = in.rstr();
    u64 tid = in.r64();
    auto pit = ss.procs.find(conn.pid);
    if (!in.ok || in.at != in.n || pit == ss.procs.end()) return reply_status(conn, st::INVALID_PARAMETER);
    auto& ps = *pit->second;
    if (ps.exited) return reply_status(conn, st::PROCESS_IS_TERMINATING);
    auto& session = ss.sessions.entries.at(ps.proc->session_id);
    NTSTATUS status = st::SUCCESS;
    if (!ps.window_station) {
        if (!conn.thread) return reply_status(conn, st::INVALID_CID);
        status = bind_user(ps, nullptr, nullptr, *conn.thread);
        if (!ok(status)) return reply_status(conn, status);
    }

    auto held = [&](ObjType type) -> std::shared_ptr<Object> {
        auto obj = ss.find_object(id);
        if (!obj || !ss.holds_ref(conn.pid, id)) status = st::INVALID_HANDLE;
        else if (obj->type != ObjType::WindowStation && obj->type != ObjType::Desktop)
            status = st::OBJECT_TYPE_MISMATCH;
        else if (type != ObjType::Other && obj->type != type) status = st::OBJECT_TYPE_MISMATCH;
        else if (station_of(obj)->session != session.id) status = st::ACCESS_DENIED;
        else return obj;
        return {};
    };

    std::shared_ptr<Object> obj;
    Names* enumerate = nullptr;
    bool acquire = false;
    switch (op) {
        case UserOp::OpenStation:
        case UserOp::CreateStation:
        case UserOp::OpenDesktop:
        case UserOp::CreateDesktop: {
            bool station = op == UserOp::OpenStation || op == UserOp::CreateStation;
            bool create = op == UserOp::CreateStation || op == UserOp::CreateDesktop;
            if (!valid_leaf(name)) return reply_status(conn, st::OBJECT_NAME_INVALID);
            status = map_access(station, access);
            if (!ok(status)) return reply_status(conn, status);
            if (station) {
                obj = named<Station>(session.stations, name, create, session.id);
            } else {
                auto parent = id ? held(ObjType::WindowStation) : ps.window_station;
                if (!parent) return reply_status(conn, status);
                auto ws = station_of(parent);
                obj = named<Desktop>(ws->desktops, name, create, ws);
            }
            if (!obj) return reply_status(conn, st::OBJECT_NAME_NOT_FOUND);
            acquire = true;
            break;
        }
        case UserOp::GetStation:
            obj = ps.window_station;
            access = 0xf037f;
            acquire = true;
            break;
        case UserOp::SetStation:
            obj = held(ObjType::WindowStation);
            if (!obj) return reply_status(conn, status);
            // Existing thread desktops are independent of the process binding.
            ps.window_station = obj;
            break;
        case UserOp::GetDesktop:
        case UserOp::SetDesktop: {
            if (!tid) tid = conn.tid;
            if (op == UserOp::SetDesktop && tid != conn.tid) return reply_status(conn, st::ACCESS_DENIED);
            ProcState* owner = &ps;
            if (!ps.threads.contains(tid)) {
                for (auto& [pid, other] : ss.procs) {
                    if (!other->exited && other->threads.contains(tid)) {
                        owner = other.get();
                        break;
                    }
                }
            }
            auto it = owner->threads.find(tid);
            if (it == owner->threads.end() || it->second->exited) return reply_status(conn, st::INVALID_CID);
            if (owner->proc->session_id != session.id) return reply_status(conn, st::ACCESS_DENIED);
            auto& thread = *it->second;
            if (op == UserOp::SetDesktop) {
                obj = held(ObjType::Desktop);
                if (!obj) return reply_status(conn, status);
                if (station_of(obj) != ps.window_station) return reply_status(conn, st::ACCESS_DENIED);
                if (obj != thread.desktop && session.windows.owns_windows(tid))
                    return reply_status(conn, st::DEVICE_BUSY);
                thread.desktop = obj;
            } else {
                if (!owner->window_station) {
                    status = bind_user(*owner, nullptr, nullptr, thread);
                    if (!ok(status)) return reply_status(conn, status);
                }
                if (!thread.desktop) thread.desktop = owner->default_desktop;
                obj = thread.desktop;
                access = 0xf01ff;
                acquire = true;
            }
            break;
        }
        case UserOp::InputDesktop:
            if (!session.id || station_of(session.input_desktop) != ps.window_station)
                return reply_status(conn, st::ACCESS_DENIED);
            status = map_access(false, access);
            if (!ok(status)) return reply_status(conn, status);
            obj = session.input_desktop;
            acquire = true;
            break;
        case UserOp::Query:
            obj = held(ObjType::Other);
            if (!obj) return reply_status(conn, status);
            break;
        case UserOp::EnumStations:
            enumerate = &session.stations;
            break;
        case UserOp::EnumDesktops: {
            auto parent = id ? held(ObjType::WindowStation) : ps.window_station;
            if (!parent) return reply_status(conn, status);
            enumerate = &station_of(parent)->desktops;
            break;
        }
        default: return reply_status(conn, st::INVALID_PARAMETER);
    }

    // drop_if_unused unregisters IDs when the last handle closes. A binding
    // may still own the object; publish it again only when returning a handle.
    u64 result = obj ? ss.id_of(obj.get()) : 0;
    if (acquire) {
        if (!result) result = ss.add_object(obj);
        ss.acquire(conn.pid, result);
    }
    bool visible = session.id && (obj == session.input_desktop || obj == station_of(session.input_desktop));
    BufOut out;
    out.w32(st::SUCCESS);
    out.w64(result);
    out.w32(access);
    if (obj) out.wstr(obj->name);
    else out.wstr({});
    out.w32(visible);
    if (enumerate) {
        std::erase_if(*enumerate, [](const auto& entry) { return entry.second.expired(); });
        out.w32(enumerate->size());
        for (auto& [key, weak] : *enumerate) {
            out.wstr(weak.lock()->name);
            if (out.b.size() > proto::kMaxPayload) return reply_status(conn, st::BUFFER_TOO_SMALL);
        }
    } else out.w32(0);
    reply(conn, out);
}

} // namespace nt::server
