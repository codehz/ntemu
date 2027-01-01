// Guest NT registry ABI. Only server object IDs cross the CM boundary.
#include <algorithm>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include "cm_rpc.hpp"
#include "key_security.hpp"
#include "kernel_client.hpp"
#include "proxy.hpp"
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

enum class InternetKey { None, Settings, Lan, WinHttp };

InternetKey internet_key(const std::u16string& path) {
    // Computed per call: the profile SID can appear after initial setup.
    static const auto settings = upcase(cm::user_internet());
    static const auto lan = upcase(cm::user_connections());
    static const auto winhttp = upcase(std::u16string(cm::machine_connections));
    if (path.size() != settings.size() && path.size() != lan.size() && path.size() != winhttp.size())
        return InternetKey::None;
    auto folded = upcase(path);
    if (folded == settings) return InternetKey::Settings;
    if (folded == lan) return InternetKey::Lan;
    if (folded == winhttp) return InternetKey::WinHttp;
    return InternetKey::None;
}

std::vector<u8> connection_profile(const ProxySettings& settings, bool machine) {
    std::vector<u8> bytes;
    bytes.reserve((machine ? 24 : 56) + settings.server.size() + settings.bypass.size());
    auto dword = [&](u32 n) {
        for (unsigned i = 0; i < 32; i += 8) bytes.push_back(static_cast<u8>(n >> i));
    };
    auto text = [&](const std::string& s) {
        dword(s.size());
        bytes.insert(bytes.end(), s.begin(), s.end());
    };
    dword(machine ? 0x28 : 0x46);
    dword(1);
    dword(1 | (settings.server.empty() ? 0 : 2) | (settings.automatic ? 8 : 0));
    text(settings.server);
    text(settings.bypass);
    dword(0); // no PAC URL
    if (!machine) bytes.resize(bytes.size() + 32);
    return bytes;
}

NTSTATUS query_view(const cm::Request& req, const Key& key, cm::Reply& reply) {
    auto kind = internet_key(key.name);
    if (kind == InternetKey::None || req.op == Command::EnumKey || !process().session_id)
        return roots::query(req, key, reply);
    std::u16string requested;
    if (req.op == Command::QueryValue) {
        requested = upcase(req.name);
        bool projected = kind == InternetKey::Settings
            ? requested == u"PROXYENABLE" || requested == u"PROXYSERVER" || requested == u"PROXYOVERRIDE"
            : requested == (kind == InternetKey::Lan ? u"DEFAULTCONNECTIONSETTINGS" : u"WINHTTPSETTINGS");
        if (!projected) return roots::query(req, key, reply);
    }
    const auto& settings = proxy_settings();
    if (settings.server.empty() && !settings.automatic) return roots::query(req, key, reply);

    cm::Request probe;
    probe.op = Command::QueryKey;
    probe.key = req.key;
    probe.options = cm::kInternetView;
    probe.index = req.op != Command::QueryValue;
    auto s = cm::call(probe, reply);
    if (!ok(s)) return s;
    if (reply.granted || internet_key(reply.key.path) != kind) return roots::query(req, key, reply);

    auto& values = reply.values;
    auto find = [&](const std::u16string& name) {
        auto folded = upcase(name);
        return std::find_if(values.begin(), values.end(), [&](const RegValue& v) {
            return upcase(v.name) == folded;
        });
    };
    auto put = [&](const char16_t* name, u32 type, std::vector<u8> data) {
        auto it = find(name);
        if (it == values.end()) values.push_back({0, name, type, std::move(data)});
        else {
            it->type = type;
            it->data = std::move(data);
        }
    };
    if (kind == InternetKey::Settings) {
        auto string_value = [&](const char16_t* name, const std::string& text) {
            auto wide = widen(text);
            auto bytes = reinterpret_cast<const u8*>(wide.c_str());
            put(name, 1, {bytes, bytes + (wide.size() + 1) * 2});
        };
        if (requested.empty() || requested == u"PROXYENABLE")
            put(u"ProxyEnable", 4, {static_cast<u8>(!settings.server.empty()), 0, 0, 0});
        if (requested.empty() || requested == u"PROXYSERVER") string_value(u"ProxyServer", settings.server);
        if (requested.empty() || requested == u"PROXYOVERRIDE") string_value(u"ProxyOverride", settings.bypass);
    } else {
        bool machine = kind == InternetKey::WinHttp;
        put(machine ? u"WinHttpSettings" : u"DefaultConnectionSettings", 3, connection_profile(settings, machine));
    }
    if (req.op == Command::QueryKey) {
        auto& info = reply.key;
        info.values = values.size();
        info.max_value_name_len = info.max_value_data_len = 0;
        for (const auto& v : values) {
            info.max_value_name_len = std::max<u32>(info.max_value_name_len, v.name.size() * 2);
            info.max_value_data_len = std::max<u32>(info.max_value_data_len, v.data.size());
        }
    } else if (req.op == Command::QueryMultiple) {
        std::vector<RegValue> result;
        for (const auto& name : req.names) {
            auto it = find(name);
            if (it == values.end()) return st::OBJECT_NAME_NOT_FOUND;
            result.push_back(*it);
        }
        values = std::move(result);
    } else if (req.op == Command::EnumValue) {
        if (req.index >= values.size()) return st::NO_MORE_ENTRIES;
        auto it = values.begin() + req.index;
        if (it != values.begin()) values.front() = std::move(*it);
        values.resize(1);
    }
    return st::SUCCESS;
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
    // KERNELBASE queries KeyNameInformation and KeyHandleTagsInformation
    // before opening children relative to an enumerate-only parent.
    const bool identity = op == Command::QueryKey && (cls == 3 || cls == 7);
    const u32 rights = op == Command::EnumKey ? enumerate : identity ? 0 : query_value;
    NTSTATUS s = key_ref(c.arg(0), rights, req, &key);
    if (!ok(s)) return s;
    if (value) {
        // The Align64 classes are query-only, not valid enumeration formats.
        if (cls > (indexed ? 2u : 4u)) return st::INVALID_PARAMETER;
    } else if (cls > (indexed ? 2u : 8u)) return st::INVALID_INFO_CLASS;
    if (!writable(result, sizeof(u32)) || !writable(buf, len)) return st::ACCESS_VIOLATION;
    if (op == Command::QueryKey && cls == 7) {
        *gp<u32>(result) = sizeof(u32);
        if (len < sizeof(u32)) return st::BUFFER_TOO_SMALL;
        const u32 tags = key->handle_tags.load(std::memory_order_relaxed);
        std::memcpy(gp<void>(buf), &tags, sizeof(tags));
        return st::SUCCESS;
    }
    if (value && cls >= 3 && (buf & 7)) return st::DATATYPE_MISALIGNMENT;
    if (indexed) req.index = c.arg32(1);
    if (op == Command::EnumKey && cls < 2) req.options = cm::kEnumWithoutStats;
    if (op == Command::QueryValue) {
        s = string_arg(c.arg(1), req.name);
        if (!ok(s)) return s;
    }
    cm::Reply reply;
    s = query_view(req, *key, reply);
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
    if (!ok(s) && s != st::BUFFER_OVERFLOW && s != st::BUFFER_TOO_SMALL) return s;
    *gp<u32>(result) = static_cast<u32>(bytes.size());
    size_t copy = bytes.size();
    if (s == st::BUFFER_TOO_SMALL) return s;
    if (s == st::BUFFER_OVERFLOW) {
        copy = value ? len : (len >= 4 ? 4 : 0);
        // Windows zeroes a lone byte at the end of a truncated UTF-16 name,
        // but copies partial value data byte for byte, even for REG_SZ.
        if (value && (len & 1) && (cls == 0 || cls == 1 || cls == 3)) {
            size_t name_end = (cls == 0 ? 12 : 20) + reply.values.front().name.size() * 2;
            if (len < name_end) bytes[len - 1] = 0;
        }
    }
    if (copy) std::memcpy(gp<void>(buf), bytes.data(), copy);
    return s;
}
}  // namespace

bool guest_proxy_configured() {
    cm::Request req;
    req.op = Command::Open;
    req.name = u"\\Registry";
    req.options = cm::kInternetView;
    req.access = query_value;
    cm::Reply reply;
    if (!ok(cm::call(req, reply))) return true;
    client().release_object(reply.object);
    return !reply.values.empty();
}

NTSYS(NtQueryLicenseValue) {
    std::u16string name;
    NTSTATUS status = string_arg(c.arg(0), name);
    if (!ok(status)) return status;
    if (name.empty()) return st::INVALID_PARAMETER;
    // winbrand's implicit edition path reads three kinds of values. The DWORDs
    // carry the edition id under two names, the MUI switches list which
    // interface languages the edition may install, and the AppServerMode switch
    // gates terminal-services branding. WindowsExcludedProcs is absent on a
    // client install, so it stays an unknown name.
    const bool branding = name == cm::branding_info;
    const bool product = name == u"Kernel-ProductInfo";
    const bool app_server = name == u"TerminalServices-RemoteConnectionManager-AllowAppServerMode";
    const bool allowed = name == u"Kernel-MUI-Language-Allowed";
    const bool disallowed = name == u"Kernel-MUI-Language-Disallowed";
    const bool sku = name == u"Kernel-MUI-Language-SKU";
    const bool number = name == u"Kernel-MUI-Number-Allowed";
    if (!branding && !product && !app_server && !allowed && !disallowed && !sku && !number)
        return st::OBJECT_NAME_NOT_FOUND;

    const u64 type = c.arg(1), data = c.arg(2), result = c.arg(4);
    const u32 capacity = c.arg32(3);
    if (!writable(result, sizeof(u32)) || (type && !writable(type, sizeof(u32))) || !writable(data, capacity))
        return st::ACCESS_VIOLATION;

    // The AppServerMode switch is independent of the edition id: a desktop
    // install reports zero, which selects the client branding resources.
    if (app_server) {
        const u32 enabled = 0;
        *gp<u32>(result) = sizeof(enabled);
        if (type) *gp<u32>(type) = 4;  // REG_DWORD
        if (capacity < sizeof(enabled)) return st::BUFFER_TOO_SMALL;
        std::memcpy(gp<void>(data), &enabled, sizeof(enabled));
        return st::SUCCESS;
    }

    // The MUI switches are per-edition data rather than registry state. A client
    // install permits every language its SKU lists, forbids none, and reports
    // the English baseline pair plus a number count.
    if (allowed || disallowed || sku || number) {
        static const char16_t baseline[] = u"EMPTY";
        static const char16_t languages[] =
            u"en-US;en-AU;en-CA;en-GB;en-HK;en-IE;en-NZ;en-SG;ar-SA;pt-BR;zh-TW;zh-CN;zh-HK;zh-SG;"
            u"cs-CZ;da-DK;el-GR;es-AR;es-CL;es-CO;es-ES;es-MX;es-US;fi-FI;fr-BE;fr-CA;fr-CH;fr-FR;"
            u"de-AT;de-CH;de-DE;he-IL;hu-HU;it-IT;ja-JP;ko-KR;nl-BE;nl-NL;nb-NO;pl-PL;pt-PT;ru-RU;"
            u"sv-SE;tr-TR;bg-BG;hr-HR;et-EE;lv-LV;lt-LT;ro-RO;sr-Latn-CS;sr-Latn-RS;sk-SK;sl-SI;"
            u"th-TH;uk-UA;fy-NL;qps-ploc;qps-plocm;qps-Latn-x-sh";
        const char16_t* text = sku ? languages : baseline;
        const u32 bytes = number ? sizeof(u32)
                                 : (u32)((std::char_traits<char16_t>::length(text) + 1) * sizeof(char16_t));
        *gp<u32>(result) = bytes;
        if (type) *gp<u32>(type) = number ? 4u : 1u;  // REG_DWORD / REG_SZ
        if (capacity < bytes) return st::BUFFER_TOO_SMALL;
        if (number) {
            const u32 count = 1000;
            std::memcpy(gp<void>(data), &count, sizeof(count));
        } else {
            std::memcpy(gp<void>(data), text, bytes);
        }
        return st::SUCCESS;
    }

    cm::Request req;
    req.access = query_value;
    req.name = u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\ProductOptions";
    cm::Reply reply;
    status = cm::call(req, reply);
    if (!ok(status)) return status == st::OBJECT_PATH_NOT_FOUND ? st::OBJECT_NAME_NOT_FOUND : status;
    req = {};
    req.op = Command::QueryValue;
    req.key = reply.object;
    req.name = u"ProductPolicy";
    status = cm::call(req, reply);
    client().release_object(req.key);
    if (!ok(status)) return status;
    const u32 id = reply.values.size() == 1 ? cm::branding_id(reply.values.front()) : 0;

    if (!id) return st::OBJECT_NAME_NOT_FOUND;

    *gp<u32>(result) = sizeof(id);
    if (type) *gp<u32>(type) = 4; // REG_DWORD
    if (capacity < sizeof(id)) return st::BUFFER_TOO_SMALL;
    std::memcpy(gp<void>(data), &id, sizeof(id));
    return st::SUCCESS;
}

NTSYS(NtOpenKey) { return open_key(c, Command::Open, 0); }
NTSYS(NtOpenKeyEx) { return open_key(c, Command::Open, c.arg32(3)); }
NTSYS(NtCreateKey) { return open_key(c, Command::Create, c.arg32(5)); }
NTSYS(NtOpenKeyTransacted) { return open_key(c, Command::Open, 0, 3); }
NTSYS(NtOpenKeyTransactedEx) { return open_key(c, Command::Open, c.arg32(3), 4); }
NTSYS(NtCreateKeyTransacted) { return open_key(c, Command::Create, c.arg32(5), 6); }

NTSYS(NtSetInformationKey) {
    if (c.arg32(1) == 5) {  // KeySetHandleTagsInformation
        // RegOpenKeyExW tags explicit WOW64 views even for read-only opens.
        if (c.arg32(3) != sizeof(u32)) return st::INFO_LENGTH_MISMATCH;
        cm::Request req;
        std::shared_ptr<Key> key;
        NTSTATUS s = key_ref(c.arg(0), 0, req, &key);
        if (!ok(s)) return s;
        const u64 data = c.arg(2);
        if (!data || !AddressSpace::get().readable(data, sizeof(u32))) return st::ACCESS_VIOLATION;
        u32 tags;
        std::memcpy(&tags, gp<const void>(data), sizeof(tags));
        key->handle_tags.store(tags, std::memory_order_relaxed);
        return st::SUCCESS;
    }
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
    s = query_view(req, *key, reply);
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
