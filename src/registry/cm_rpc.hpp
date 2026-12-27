#pragma once
#include "cm.hpp"
#include "registry.hpp"

namespace nt::cm {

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
