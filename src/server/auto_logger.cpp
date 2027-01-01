#include "server_internal.hpp"
#include "cm_manager.hpp"
#include <algorithm>
#include <cstring>

namespace nt::server {
namespace {

bool parse_guid(std::u16string_view text, etw::Guid& guid) {
    if (text.size() != 38 || text.front() != u'{' || text.back() != u'}') return false;
    auto digit = [](char16_t c) -> int {
        if (c >= u'0' && c <= u'9') return c - u'0';
        if (c >= u'a' && c <= u'f') return c - u'a' + 10;
        if (c >= u'A' && c <= u'F') return c - u'A' + 10;
        return -1;
    };
    // The first three GUID fields are little endian in ETW records.
    constexpr u8 order[] = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
    size_t pos = 1;
    for (size_t i = 0; i < guid.size(); ++i) {
        if ((i == 4 || i == 6 || i == 8 || i == 10) && text[pos++] != u'-') return false;
        int high = digit(text[pos++]);
        int low = digit(text[pos++]);
        if (high < 0 || low < 0) return false;
        guid[order[i]] = static_cast<u8>(high * 16 + low);
    }
    return guid != etw::Guid{};
}

struct LoggerKey {
    cm::Manager& manager;
    u64 id;

    bool child(u32 index, RegKeyInfo& info) const {
        cm::Request req;
        req.op = cm::Command::EnumKey;
        req.options = cm::kEnumWithoutStats;
        req.key = id;
        req.index = index;
        cm::Reply out;
        if (manager.execute(req, out) != st::SUCCESS) return false;
        info = std::move(out.key);
        return true;
    }

    NTSTATUS query(const char16_t* name, cm::Reply& out) const {
        cm::Request req;
        req.op = cm::Command::QueryValue;
        req.key = id;
        req.name = name;
        return manager.execute(req, out);
    }

    // Missing optional numbers retain their defaults; malformed values never do.
    template<class T>
    bool number(const char16_t* name, T& value) const {
        cm::Reply out;
        auto status = query(name, out);
        if (status == st::OBJECT_NAME_NOT_FOUND) return true;
        if (status != st::SUCCESS) return false;
        const auto& v = out.values.front();
        constexpr u32 type = sizeof(T) == 4 ? 4 : 11; // REG_DWORD / REG_QWORD
        if (v.type != type || v.data.size() != sizeof(T)) return false;
        std::memcpy(&value, v.data.data(), sizeof(T));
        return true;
    }

    bool text(const char16_t* name, std::u16string& value) const {
        cm::Reply out;
        if (query(name, out) != st::SUCCESS) return false;
        const auto& v = out.values.front();
        if (v.type != 1 || v.data.size() < 4 || v.data.size() > 2050 || v.data.size() % 2) return false;
        value.resize(v.data.size() / 2);
        std::memcpy(value.data(), v.data.data(), v.data.size());
        if (value.find(u'\0') != value.size() - 1) return false;
        value.pop_back();
        return true;
    }
};

bool configuration(const LoggerKey& key, TraceState::Session& session) {
    u32 start = 0;
    std::u16string text;
    if (!key.number(u"Start", start) || start != 1 || !key.text(u"OwningChannel", text) ||
        !key.number(u"LogFileMode", session.mode) || !(session.mode & 0x100) || (session.mode & 0xf) ||
        !key.text(u"Guid", text) || !parse_guid(text, session.guid)) return false;
    session.clock = 1;
    if (!key.number(u"ClockType", session.clock) || session.clock > 2 ||
        !key.number(u"BufferSize", session.buffer_kb) || session.buffer_kb > 1024 ||
        !key.number(u"MinimumBuffers", session.minimum) || !key.number(u"MaximumBuffers", session.maximum) ||
        (session.maximum && session.minimum > session.maximum) || !key.number(u"FlushTimer", session.flush))
        return false;
    if (!session.buffer_kb) session.buffer_kb = 64;
    return true;
}

void providers(const LoggerKey& logger, u16 id, TraceState::Session& session) {
    RegKeyInfo info;
    for (u32 i = 0; i < 4096 && session.enabled.size() < 1024 && logger.child(i, info); ++i) {
        etw::Enable e{};
        if (!parse_guid(info.name, e.provider)) continue;
        LoggerKey key{logger.manager, info.id};
        u32 enabled = 0, level = 0;
        if (!key.number(u"Enabled", enabled) || enabled != 1 ||
            !key.number(u"EnableLevel", level) || level > 255 ||
            !key.number(u"EnableProperty", e.property) || !key.number(u"MatchAnyKeyword", e.any) ||
            !key.number(u"MatchAllKeyword", e.all)) continue;
        e.type = 3;
        e.size = sizeof(e);
        e.source = session.guid;
        e.logger = id;
        e.control = 1;
        e.level = static_cast<u8>(level);
        session.enabled.emplace(e.provider, e);
    }
}

} // namespace

void RegistryWorker::load_auto_loggers(cm::Manager& manager, TraceState& trace) {
    cm::Request req;
    req.name = u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\WMI\\Autologger";
    cm::Reply out;
    if (manager.execute(req, out) != st::SUCCESS) return;
    LoggerKey root{manager, out.key.id};
    RegKeyInfo info;
    u16 id = 1;
    // Bound the scan even when most entries are disabled or malformed.
    for (u32 i = 0; i < 1024 && trace.sessions.size() < 32 && root.child(i, info); ++i) {
        if (info.name.empty() || info.name.size() > 1024 || info.name.find(u'\0') != info.name.npos) continue;
        LoggerKey logger{manager, info.id};
        TraceState::Session session{}; // runtime-owned, no consumer until EventLog attaches
        if (!configuration(logger, session)) continue;
        session.name = upcase(std::move(info.name));
        if (std::ranges::any_of(trace.sessions, [&](const auto& item) {
                return item.second.name == session.name || item.second.guid == session.guid;
            })) continue;
        while (trace.sessions.contains(id)) ++id;
        providers(logger, id, session);
        trace.sessions.emplace(id++, std::move(session));
    }
}

} // namespace nt::server
