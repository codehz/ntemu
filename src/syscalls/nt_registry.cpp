// Guest NT registry ABI. Only server object IDs cross the CM boundary.
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include "cm_rpc.hpp"
#include "key_security.hpp"
#include "ntsync.hpp"
#include "registry_info.hpp"
#include "registry_roots.hpp"
#include "registry_transaction.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {
using cm::Command;
constexpr u32 query_value = 1, set_value = 2, create_subkey = 4, enumerate = 8, notify = 16;
constexpr u32 delete_access = 0x10000;

NTSTATUS key_ref(u64 handle, u32 rights, cm::Request& req, std::shared_ptr<Key>* key = nullptr,
                 u32* granted = nullptr) {
    HandleEntry entry;
    if (!handles().entry(handle, entry)) return st::INVALID_HANDLE;
    if (entry.obj->type != ObjType::Key) return st::OBJECT_TYPE_MISMATCH;
    if (!entry.obj->server_obj && !key) return st::ACCESS_DENIED;
    if ((entry.access & rights) != rights) return st::ACCESS_DENIED;
    if (key) *key = std::static_pointer_cast<Key>(entry.obj);
    if (granted) *granted = entry.access;
    req.key = entry.obj->server_obj;
    return st::SUCCESS;
}

bool writable(u64 addr, u64 size) {
    return !size || (addr && AddressSpace::get().writable(addr, size));
}

NTSTATUS string_arg(u64 addr, std::u16string& out) {
    if (!addr) return st::SUCCESS;
    auto& vm = AddressSpace::get();
    if (!vm.readable(addr, sizeof(UnicodeString))) return st::ACCESS_VIOLATION;
    const auto us = *gp<const UnicodeString>(addr);
    if ((us.Length & 1) || us.Length > us.MaximumLength) return st::INVALID_PARAMETER;
    if (us.Length) {
        if (!us.Buffer || !vm.readable(us.Buffer, us.Length)) return st::ACCESS_VIOLATION;
        out.assign(gp<const char16_t>(us.Buffer), us.Length / 2);
    }
    return st::SUCCESS;
}

NTSTATUS open_key(Call& c, Command op, u32 options, int transaction_arg = 0) {
    const bool create = op == Command::Create;
    const u64 out = c.arg(0), attrs = c.arg(2), disp = create ? c.arg(transaction_arg ? 7 : 6) : 0;
    if (!writable(out, sizeof(u64)) || (disp && !writable(disp, sizeof(u32)))) return st::ACCESS_VIOLATION;
    if (!attrs) return st::OBJECT_NAME_INVALID;
    if (!AddressSpace::get().readable(attrs, sizeof(ObjectAttributes))) return st::ACCESS_VIOLATION;
    const auto oa = *gp<const ObjectAttributes>(attrs);
    if (oa.Length != sizeof(ObjectAttributes)) return st::INVALID_PARAMETER;
    cm::Request req;
    req.op = op;
    req.access = c.arg32(1);
    req.options = options;
    if ((req.access & 0x300) == 0x300) return st::INVALID_PARAMETER;
    if (options & cm::kBackupRestore || req.access & 0x01000000) return st::PRIVILEGE_NOT_HELD;
    if (options & ~(cm::kOpenLink | (create ? cm::kCreateVolatile | cm::kCreateLink : 0u)))
        return st::INVALID_PARAMETER;
    NTSTATUS s = string_arg(oa.ObjectName, req.name);
    if (!ok(s)) return s;
    if (transaction_arg) {
        s = cm::transaction_ref(c.arg(transaction_arg), req.transaction);
        if (!ok(s)) return s;
    }
    std::shared_ptr<Key> parent;
    if (oa.RootDirectory) {
        u32 access;
        s = key_ref(oa.RootDirectory, 0, req, &parent, &access);
        if (!ok(s)) return s;
        // A create-or-open needs KEY_CREATE_SUB_KEY only for a new child.
        // A restricted handle can still open an existing child under its own ACL.
        if (create && !req.name.empty() && !(access & create_subkey)) {
            if (options & cm::kCreateLink) return st::ACCESS_DENIED;
            req.op = Command::Open;
            req.options &= ~cm::kCreateVolatile;
        }
    } else if (req.name.empty()) {
        return st::OBJECT_NAME_INVALID;
    }
    if (create) {
        s = string_arg(c.arg(4), req.class_name);
        if (!ok(s)) return s;
        if (oa.SecurityDescriptor) {
            s = cm::capture_security(oa.SecurityDescriptor, req.data);
            if (!ok(s)) return s;
        }
    }
    cm::Reply reply;
    std::shared_ptr<Key> key;
    s = roots::open(req, parent.get(), reply, key);
    if (create && req.op == Command::Open && (s == st::OBJECT_PATH_NOT_FOUND || s == st::OBJECT_NAME_NOT_FOUND))
        return st::ACCESS_DENIED;
    // NtOpenKey relative to an existing key reports a missing subkey even
    // when several components are absent. Crypt32 probes optional physical
    // stores this way and treats ERROR_PATH_NOT_FOUND as a fatal error.
    if (!create && parent && s == st::OBJECT_PATH_NOT_FOUND) return st::OBJECT_NAME_NOT_FOUND;
    if (!ok(s)) return s;
    key->server_obj = reply.object;
    key->name = std::move(reply.key.path);
    *gp<u64>(out) = handles().insert(key, reply.granted, oa.Attributes);
    if (disp) *gp<u32>(disp) = reply.created ? 1 : 2;
    return st::SUCCESS;
}

NTSTATUS mutate(Call& c, Command op, u32 rights) {
    cm::Request req;
    req.op = op;
    NTSTATUS s = key_ref(c.arg(0), rights, req);
    if (!ok(s)) return s;
    if (op == Command::Rename || op == Command::SetValue || op == Command::DeleteValue) {
        s = string_arg(c.arg(1), req.name);
        if (!ok(s)) return s;
    }
    if (op == Command::SetValue) {
        req.type = c.arg32(3);
        const u64 data = c.arg(4);
        const u32 len = c.arg32(5);
        if (len) {
            if (!data || !AddressSpace::get().readable(data, len)) return st::ACCESS_VIOLATION;
            req.data.assign(gp<const u8>(data), gp<const u8>(data) + len);
        }
    }
    cm::Reply reply;
    return cm::call(req, reply);
}

NTSTATUS query(Call& c, Command op) {
    const bool value = op == Command::QueryValue || op == Command::EnumValue;
    const bool indexed = op == Command::EnumKey || op == Command::EnumValue;
    const int arg = op == Command::QueryKey ? 1 : 2;
    const u32 cls = c.arg32(arg), len = c.arg32(arg + 2);
    const u64 buf = c.arg(arg + 1), result = c.arg(arg + 3);
    cm::Request req;
    req.op = op;
    std::shared_ptr<Key> key;
    NTSTATUS s = key_ref(c.arg(0), op == Command::EnumKey ? enumerate : query_value, req, &key);
    if (!ok(s)) return s;
    if (cls > (value ? 4u : indexed ? 2u : 8u)) return st::INVALID_INFO_CLASS;
    if (!writable(result, sizeof(u32)) || !writable(buf, len)) return st::ACCESS_VIOLATION;
    if (value && cls >= 3 && (buf & 7)) return st::DATATYPE_MISALIGNMENT;
    if (indexed) req.index = c.arg32(1);
    if (op == Command::QueryValue) {
        s = string_arg(c.arg(1), req.name);
        if (!ok(s)) return s;
    }
    cm::Reply reply;
    s = roots::query(req, *key, reply);
    if (!ok(s)) {
        if (indexed) *gp<u32>(result) = 0;
        return s;
    }
    std::vector<u8> bytes;
    if (value) {
        if (reply.values.size() != 1) return st::UNSUCCESSFUL;
        s = cm::value_info(cls, reply.values.front(), len, bytes);
    } else {
        s = cm::key_info(cls, reply.key, len, bytes);
    }
    if (indexed && s == st::BUFFER_OVERFLOW) s = st::BUFFER_TOO_SMALL;
    if (!ok(s) && s != st::BUFFER_OVERFLOW && s != st::BUFFER_TOO_SMALL) return s;
    *gp<u32>(result) = static_cast<u32>(bytes.size());
    size_t copy = bytes.size();
    if (s == st::BUFFER_TOO_SMALL) return s;
    if (s == st::BUFFER_OVERFLOW) copy = value ? len : (len >= 4 ? 4 : 0);
    if (copy) std::memcpy(gp<void>(buf), bytes.data(), copy);
    return s;
}
}  // namespace

NTSYS(NtOpenKey) { return open_key(c, Command::Open, 0); }
NTSYS(NtOpenKeyEx) { return open_key(c, Command::Open, c.arg32(3)); }
NTSYS(NtCreateKey) { return open_key(c, Command::Create, c.arg32(5)); }
NTSYS(NtOpenKeyTransacted) { return open_key(c, Command::Open, 0, 3); }
NTSYS(NtOpenKeyTransactedEx) { return open_key(c, Command::Open, c.arg32(3), 4); }
NTSYS(NtCreateKeyTransacted) { return open_key(c, Command::Create, c.arg32(5), 6); }

NTSYS(NtSetInformationKey) {
    if (c.arg32(1) != 0) return st::INVALID_INFO_CLASS;  // KeyWriteTimeInformation
    if (c.arg32(3) != sizeof(u64)) return st::INFO_LENGTH_MISMATCH;
    cm::Request req;
    req.op = Command::SetInformation;
    NTSTATUS s = key_ref(c.arg(0), set_value, req);
    if (!ok(s)) return s;
    const u64 data = c.arg(2);
    if (!data || !AddressSpace::get().readable(data, sizeof(u64))) return st::ACCESS_VIOLATION;
    req.data.assign(gp<const u8>(data), gp<const u8>(data) + sizeof(u64));
    cm::Reply reply;
    return cm::call(req, reply);
}

NTSYS(NtDeleteKey) { return mutate(c, Command::Delete, delete_access); }
NTSYS(NtRenameKey) { return mutate(c, Command::Rename, delete_access); }
NTSYS(NtDeleteValueKey) { return mutate(c, Command::DeleteValue, set_value); }
NTSYS(NtSetValueKey) { return mutate(c, Command::SetValue, set_value); }
NTSYS(NtFlushKey) { return mutate(c, Command::Flush, query_value); }
NTSYS(NtQueryKey) { return query(c, Command::QueryKey); }
NTSYS(NtQueryValueKey) { return query(c, Command::QueryValue); }
NTSYS(NtQueryValueKeyEx) { return query(c, Command::QueryValue); }
NTSYS(NtEnumerateKey) { return query(c, Command::EnumKey); }
NTSYS(NtEnumerateValueKey) { return query(c, Command::EnumValue); }

NTSYS(NtQueryMultipleValueKey) {
    struct Entry {
        u64 name;
        cm::MultipleEntry info;
        u32 pad;
    };
    static_assert(sizeof(Entry) == 24);
    cm::Request req;
    req.op = Command::QueryMultiple;
    std::shared_ptr<Key> key;
    NTSTATUS s = key_ref(c.arg(0), query_value, req, &key);
    if (!ok(s)) return s;
    const u32 count = c.arg32(2);
    const u64 entries = c.arg(1), buf = c.arg(3), length = c.arg(4), required = c.arg(5);
    if (!count) return st::INVALID_PARAMETER;
    const u64 size = sizeof(Entry) * count;
    auto& vm = AddressSpace::get();
    if (!vm.readable(entries, size) || !writable(entries, size) || !vm.readable(length, sizeof(u32)) ||
        !writable(length, sizeof(u32)) || (required && !writable(required, sizeof(u32))))
        return st::ACCESS_VIOLATION;
    const u32 len = *gp<const u32>(length);
    if (!writable(buf, len)) return st::ACCESS_VIOLATION;
    auto* list = gp<Entry>(entries);
    req.names.resize(count);
    for (u32 i = 0; i < count; ++i) {
        s = string_arg(list[i].name, req.names[i]);
        if (!ok(s)) return s;
    }
    cm::Reply reply;
    s = roots::query(req, *key, reply);
    if (!ok(s)) return s;
    if (reply.values.size() != count) return st::UNSUCCESSFUL;
    std::vector<cm::MultipleEntry> info;
    std::vector<u8> bytes;
    s = cm::multiple_info(reply.values, len, info, bytes);
    if (!ok(s) && s != st::BUFFER_OVERFLOW) return s;
    if (required) *gp<u32>(required) = static_cast<u32>(bytes.size());
    if (!ok(s)) return s;
    if (!bytes.empty()) std::memcpy(gp<void>(buf), bytes.data(), bytes.size());
    for (u32 i = 0; i < count; ++i) list[i].info = info[i];
    *gp<u32>(length) = static_cast<u32>(bytes.size());
    return st::SUCCESS;
}


}  // namespace nt
