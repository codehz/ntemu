// Registry services. The loader probes the registry for configuration and falls back to
// defaults when keys are absent, so for now everything reports that the key is missing.
#include <cstring>

#include "fs.hpp"
#include "log.hpp"
#include "object.hpp"
#include "syscall.hpp"

namespace nt {

static NTSTATUS key_path(u64 attrs, std::u16string& path, u64 root_handle) {
    std::u16string root;
    if (root_handle && root_handle != kCurrentProcess) {
        auto o = handles().get(root_handle);
        if (o && o->type == ObjType::Key) root = o->name;
        else if (o && o->type == ObjType::Directory) root = o->name;
    }
    NTSTATUS s = object_path_with_root(attrs, root, path);
    if (!nt::ok(s)) return s;
    // Relative names under a key root need the root's full path, even when attrs carries RootDirectory.
    if (!root.empty()) {
        const auto* oa = gp<const ObjectAttributes>(attrs);
        std::u16string name = oa->ObjectName ? read_ustr(oa->ObjectName) : std::u16string();
        if (!name.empty() && name[0] != u'\\') path = root + (root.empty() || root.back() == u'\\' ? u"" : u"\\") + name;
    }
    return st::SUCCESS;
}

NTSYS(NtOpenKey) {
    u64 out = c.arg(0);
    std::u16string path;
    u64 root = gp<const ObjectAttributes>(c.arg(2))->RootDirectory;
    NTSTATUS s = key_path(c.arg(2), path, root);
    if (!nt::ok(s)) return s;
    LOG_TRACE("[registry] open %s", narrow(path).c_str());
    return st::OBJECT_NAME_NOT_FOUND;
    (void)out;
}

NTSYS(NtOpenKeyEx) {
    u64 out = c.arg(0);
    std::u16string path;
    NTSTATUS s = key_path(c.arg(2), path, gp<const ObjectAttributes>(c.arg(2))->RootDirectory);
    if (!nt::ok(s)) return s;
    LOG_TRACE("[registry] openEx %s", narrow(path).c_str());
    return st::OBJECT_NAME_NOT_FOUND;
    (void)out;
}
NTSYS(NtOpenKeyTransacted) { return sys_NtOpenKey(c); }
NTSYS(NtOpenKeyTransactedEx) { return sys_NtOpenKeyEx(c); }

NTSYS(NtCreateKey) {
    LOG_TRACE("[registry] create key not supported");
    return st::ACCESS_DENIED;
}
NTSYS(NtCreateKeyTransacted) { return sys_NtCreateKey(c); }
NTSYS(NtDeleteKey) { return st::OBJECT_NAME_NOT_FOUND; }
NTSYS(NtDeleteValueKey) { return st::OBJECT_NAME_NOT_FOUND; }
NTSYS(NtSetValueKey) { return st::ACCESS_DENIED; }
NTSYS(NtQueryValueKey) { return st::OBJECT_NAME_NOT_FOUND; }
NTSYS(NtQueryValueKeyEx) { return st::OBJECT_NAME_NOT_FOUND; }
NTSYS(NtEnumerateKey) { return st::NO_MORE_ENTRIES; }
NTSYS(NtEnumerateValueKey) { return st::NO_MORE_ENTRIES; }
NTSYS(NtQueryKey) { return st::OBJECT_NAME_NOT_FOUND; }
NTSYS(NtFlushKey) { return st::SUCCESS; }
NTSYS(NtNotifyChangeKey) { return st::NOT_SUPPORTED; }

}  // namespace nt
