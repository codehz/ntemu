#include <cerrno>
#include <cstring>
#include <sys/stat.h>
#include <unistd.h>

#include "cm_rpc.hpp"
#include "fs.hpp"
#include "object.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {
using cm::Command;

NTSTATUS key_arg(u64 handle, u32 access, cm::Request& req) {
    HandleEntry entry;
    if (!handles().entry(handle, entry)) return st::INVALID_HANDLE;
    if (entry.obj->type != ObjType::Key) return st::OBJECT_TYPE_MISMATCH;
    if (!entry.obj->server_obj) return st::INVALID_HANDLE;
    if ((entry.access & access) != access) return st::ACCESS_DENIED;
    req.key = entry.obj->server_obj;
    return st::SUCCESS;
}

NTSTATUS attributes(u64 addr, u64& root, std::u16string& name) {
    auto& vm = AddressSpace::get();
    if (!addr || !vm.readable(addr, sizeof(ObjectAttributes))) return st::ACCESS_VIOLATION;
    auto oa = *gp<const ObjectAttributes>(addr);
    if (oa.Length != sizeof(oa)) return st::INVALID_PARAMETER;
    if (!oa.ObjectName) return st::OBJECT_NAME_INVALID;
    if (!vm.readable(oa.ObjectName, sizeof(UnicodeString))) return st::ACCESS_VIOLATION;
    auto us = *gp<const UnicodeString>(oa.ObjectName);
    if ((us.Length & 1) || us.Length > us.MaximumLength) return st::INVALID_PARAMETER;
    if (!us.Length) return st::OBJECT_NAME_INVALID;
    if (!us.Buffer || !vm.readable(us.Buffer, us.Length)) return st::ACCESS_VIOLATION;
    name.assign(gp<const char16_t>(us.Buffer), us.Length / 2);
    if (name.find(u'\0') != name.npos) return st::OBJECT_NAME_INVALID;
    root = oa.RootDirectory;
    return st::SUCCESS;
}

NTSTATUS file_path(u64 addr, std::u16string& host, bool create = false) {
    u64 root;
    std::u16string name;
    auto s = attributes(addr, root, name);
    if (!ok(s)) return s;
    if (root) {
        auto obj = handles().get(root);
        if (!obj) return st::INVALID_HANDLE;
        if (obj->type != ObjType::File) return st::OBJECT_TYPE_MISMATCH;
        auto& dir = static_cast<File&>(*obj);
        if (!dir.directory || name.front() == u'\\') return st::OBJECT_NAME_INVALID;
        name = dir.nt_path + u"\\" + name;
    }
    ResolvedPath rp;
    s = resolve_nt_path(name, rp);
    if (!ok(s)) return s;
    if (!rp.device.empty() || rp.is_dir || rp.host.empty()) return st::OBJECT_NAME_INVALID;
    if (create && rp.exists) return st::OBJECT_NAME_COLLISION;
    if (!create && !rp.exists) return st::OBJECT_NAME_NOT_FOUND;
    host = widen(rp.host);
    return st::SUCCESS;
}

NTSTATUS mount(Call& c, Command command, u32 flags) {
    bool load = command == Command::LoadHive;
    if (flags & ~(load ? 4u : 1u)) return st::NOT_SUPPORTED;
    cm::Request req;
    req.op = command;
    req.options = flags;
    u64 root;
    auto s = attributes(c.arg(0), root, req.name);
    if (!ok(s)) return s;
    if (root) {
        s = key_arg(root, 4, req);
        if (!ok(s)) return s;
    }
    if (load) {
        s = file_path(c.arg(1), req.class_name);
        if (!ok(s)) return s;
    }
    cm::Reply reply;
    return cm::call(req, reply);
}

NTSTATUS transfer(Call& c, bool save) {
    cm::Request req;
    req.op = save ? Command::SaveHive : Command::RestoreHive;
    if (!save && (c.arg32(2) & ~8u)) return st::NOT_SUPPORTED;
    auto s = key_arg(c.arg(0), save ? 9 : 6, req);
    if (!ok(s)) return s;
    HandleEntry entry;
    if (!handles().entry(c.arg(1), entry)) return st::INVALID_HANDLE;
    if (entry.obj->type != ObjType::File) return st::OBJECT_TYPE_MISMATCH;
    if (!(entry.access & (save ? 0x50000002u : 0x90000001u))) return st::ACCESS_DENIED;
    auto& file = static_cast<File&>(*entry.obj);
    if (file.dev != File::Dev::Disk || file.directory || file.fd < 0) return st::INVALID_PARAMETER;
    std::lock_guard guard(file.mu);
    struct stat info{};
    if (::fstat(file.fd, &info) || !S_ISREG(info.st_mode)) return st::INVALID_PARAMETER;
    // Never truncate an existing file (in particular, a mapped baseline).
    if (save && info.st_size) return st::OBJECT_NAME_COLLISION;
    if (!save) {
        // Pin the opened inode rather than resolving a potentially renamed file again.
        req.class_name = widen("/proc/" + std::to_string(::getpid()) + "/fd/" + std::to_string(file.fd));
    }
    cm::Reply reply;
    s = cm::call(req, reply);
    if (!save || !ok(s)) return s;
    if (reply.values.size() != 1 || reply.values.front().data.empty()) return st::REGISTRY_IO_FAILED;
    const auto& image = reply.values.front().data;
    size_t done = 0;
    while (done < image.size()) {
        auto n = ::pwrite(file.fd, image.data() + done, image.size() - done, done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return st::REGISTRY_IO_FAILED;
        done += n;
    }
    return ::fsync(file.fd) ? st::REGISTRY_IO_FAILED : st::SUCCESS;
}
}  // namespace

NTSYS(NtLoadKey) { return mount(c, Command::LoadHive, 0); }
NTSYS(NtLoadKey2) { return mount(c, Command::LoadHive, c.arg32(2)); }
NTSYS(NtLoadKeyEx) {
    if (c.arg(3) || c.arg(4) || c.arg(5) || c.arg(6) || c.arg(7)) return st::NOT_SUPPORTED;
    return mount(c, Command::LoadHive, c.arg32(2));
}
NTSYS(NtUnloadKey) { return mount(c, Command::UnloadHive, 0); }
NTSYS(NtUnloadKey2) { return mount(c, Command::UnloadHive, c.arg32(1)); }
NTSYS(NtSaveKey) { return transfer(c, true); }
NTSYS(NtSaveKeyEx) {
    if (c.arg32(2) != 2) return st::NOT_SUPPORTED;  // REG_LATEST_FORMAT
    return transfer(c, true);
}
NTSYS(NtRestoreKey) { return transfer(c, false); }
NTSYS(NtReplaceKey) {
    cm::Request req;
    req.op = Command::ReplaceHive;
    auto s = key_arg(c.arg(1), 6, req);
    if (!ok(s)) return s;
    s = file_path(c.arg(0), req.class_name);
    if (!ok(s)) return s;
    std::u16string backup;
    s = file_path(c.arg(2), backup, true);
    if (!ok(s)) return s;
    req.data.resize(backup.size() * 2);
    std::memcpy(req.data.data(), backup.data(), req.data.size());
    cm::Reply reply;
    return cm::call(req, reply);
}

}  // namespace nt
