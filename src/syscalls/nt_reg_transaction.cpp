#include <memory>

#include "cm_rpc.hpp"
#include "ntsync.hpp"
#include "registry_transaction.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
NTSTATUS cm::transaction_ref(u64 guest, u64& server) {
    HandleEntry entry;
    if (!handles().entry(guest, entry)) return st::INVALID_HANDLE;
    if (entry.obj->type != ObjType::RegistryTransaction) return st::OBJECT_TYPE_MISMATCH;
    if (!entry.obj->server_obj) return st::INVALID_HANDLE;
    server = entry.obj->server_obj;
    return st::SUCCESS;
}

namespace {
NTSTATUS open_transaction(Call& c, cm::Command op) {
    const u64 out = c.arg(0), attrs = c.arg(2);
    auto& vm = AddressSpace::get();
    if (!out || !vm.writable(out, sizeof(u64))) return st::ACCESS_VIOLATION;
    if (op == cm::Command::Begin && c.arg32(3)) return st::INVALID_PARAMETER;

    cm::Request req;
    req.op = op;
    req.access = c.arg32(1);
    u32 flags = 0;
    if (attrs) {
        if (!vm.readable(attrs, sizeof(ObjectAttributes))) return st::ACCESS_VIOLATION;
        const auto oa = *gp<const ObjectAttributes>(attrs);
        if (oa.Length != sizeof(ObjectAttributes)) return st::INVALID_PARAMETER;
        if (oa.RootDirectory) return st::NOT_SUPPORTED;
        flags = oa.Attributes;
        if (oa.ObjectName) {
            if (!vm.readable(oa.ObjectName, sizeof(UnicodeString))) return st::ACCESS_VIOLATION;
            const auto name = *gp<const UnicodeString>(oa.ObjectName);
            if ((name.Length & 1) || name.Length > name.MaximumLength) return st::INVALID_PARAMETER;
            if (name.Length) {
                if (!name.Buffer || !vm.readable(name.Buffer, name.Length)) return st::ACCESS_VIOLATION;
                req.name.assign(gp<const char16_t>(name.Buffer), name.Length / 2);
            }
        }
    }
    if (op == cm::Command::OpenTransaction && req.name.empty()) return st::OBJECT_NAME_INVALID;
    cm::Reply reply;
    NTSTATUS status = cm::call(req, reply);
    if (!ok(status)) return status;
    if (!reply.object) return st::UNSUCCESSFUL;
    auto transaction = std::make_shared<Object>(ObjType::RegistryTransaction);
    transaction->server_obj = reply.object;
    *gp<u64>(out) = handles().insert(transaction, req.access, flags);
    return status;
}

NTSTATUS finish_transaction(Call& c, cm::Command op) {
    cm::Request req;
    req.op = op;
    NTSTATUS status = cm::transaction_ref(c.arg(0), req.transaction);
    if (!ok(status)) return status;
    if (c.arg32(1)) return st::INVALID_PARAMETER;
    cm::Reply reply;
    return cm::call(req, reply);
}
}  // namespace

NTSYS(NtCreateRegistryTransaction) { return open_transaction(c, cm::Command::Begin); }
NTSYS(NtOpenRegistryTransaction) { return open_transaction(c, cm::Command::OpenTransaction); }
NTSYS(NtCommitRegistryTransaction) { return finish_transaction(c, cm::Command::Commit); }
NTSYS(NtRollbackRegistryTransaction) { return finish_transaction(c, cm::Command::Rollback); }
}  // namespace nt
