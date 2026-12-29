#pragma once
#include "cm.hpp"
#include "registry.hpp"

namespace nt::cm {
// Internal Open/QueryKey probe: Reply::granted on QueryKey indicates a
// guest override. No process-specific data travels to the registry owner.
inline constexpr u32 kInternetView = 0x80000000;
inline constexpr u32 kEnumWithoutStats = 1; // EnumKey: Basic/Node information
inline const std::u16string user_internet = std::u16string(u"\\REGISTRY\\USER\\") + kCurrentUserSid +
    u"\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
inline const std::u16string user_connections = user_internet + u"\\Connections";
inline constexpr NameView machine_connections =
    u"\\REGISTRY\\MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Connections";

enum class Command : u32 {
    Open, Create, QueryKey, QueryValue, QueryMultiple, EnumKey, EnumValue,
    SetValue, DeleteValue, Delete, Rename, Flush, Watch, Unwatch,
    LoadHive, UnloadHive, SaveHive, RestoreHive, ReplaceHive, QuerySecurity, SetSecurity,
    SetInformation, Begin, OpenTransaction, Commit, Rollback, ReleaseTransaction
};
struct Request {
    Command op = Command::Open;
    u64 key = 0;
    u64 transaction = 0;
    u32 access = 0, options = 0, index = 0, type = 0;
    std::u16string name, class_name;
    std::vector<u8> data;
    std::vector<std::u16string> names;
    Subject subject{};
};
struct Reply {
    u64 object = 0;
    u32 granted = 0;
    bool created = false;
    RegKeyInfo key;
    std::vector<RegValue> values;
};
NTSTATUS call(const Request&, Reply&, int event_fd = -1);

}  // namespace nt::cm
