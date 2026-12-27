// Registry services backed by the SQLite registry in src/registry/.
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include "fs.hpp"
#include "log.hpp"
#include "ntsync.hpp"
#include "object.hpp"
#include "registry.hpp"
#include "vm.hpp"
#include "syscall.hpp"

namespace nt {

namespace {

struct KeyData : Key {
    u64 key_id = 0;
    std::u16string path;
};

// One-shot, event-based key notifications within this guest process.
struct KeyWatch {
    std::weak_ptr<KeyData> key;
    std::shared_ptr<Event> event;
    u32 filter;
    bool subtree;
};
std::mutex watches_mu;
std::vector<KeyWatch> watches;

void changed(const std::u16string& path, u32 mask) {
    std::lock_guard lk(watches_mu);
    if (watches.empty()) return;
    auto target = upcase(path);
    std::erase_if(watches, [&](const KeyWatch& w) {
        auto key = w.key.lock();
        if (!key) return true;
        if (!(mask & w.filter)) return false;
        auto parent = upcase(key->path);
        if (target != parent && !(w.subtree && target.starts_with(parent + u"\\"))) return false;
        ntsync::event_set(w.event->sync_fd);
        return true;
    });
}

std::shared_ptr<KeyData> key_of(u64 h, NTSTATUS& s) {
    s = st::INVALID_HANDLE;
    auto o = handles().get(h);
    if (!o) return nullptr;
    if (o->type != ObjType::Key) {
        s = st::OBJECT_TYPE_MISMATCH;
        return nullptr;
    }
    s = st::SUCCESS;
    return std::dynamic_pointer_cast<KeyData>(o);
}


NTSTATUS resolve_key_path(u64 attrs, std::u16string& path, bool for_create) {
    if (!attrs) return st::OBJECT_NAME_INVALID;
    const auto* oa = gp<const ObjectAttributes>(attrs);
    std::u16string name = oa->ObjectName ? read_ustr(oa->ObjectName) : std::u16string();
    if (oa->RootDirectory) {
        auto o = handles().get(oa->RootDirectory);
        if (!o) return st::INVALID_HANDLE;
        if (o->type != ObjType::Key) return st::OBJECT_TYPE_MISMATCH;
        std::u16string root = o->name;
        if (root.empty()) return st::INVALID_PARAMETER;
        if (name.empty()) {
            path = root;
            return st::SUCCESS;
        }
        if (name[0] != u'\\') {
            if (root.back() != u'\\') root += u'\\';
            path = root + name;
            return st::SUCCESS;
        }
    }
    if (name.empty()) return st::OBJECT_NAME_INVALID;
    if (name[0] != u'\\' && name.size() > 1 && name[1] == u':') {
        // DOS-style registry paths are not object paths; reject rather than guessing.
        return st::OBJECT_NAME_INVALID;
    }
    if (name[0] != u'\\') name = u"\\" + name;
    path = name;
    (void)for_create;
    return st::SUCCESS;
}

NTSTATUS insert_key_handle(const RegKeyInfo& info, u32 access, u32 attrs, u64 out_addr) {
    if (!out_addr) return st::ACCESS_VIOLATION;
    auto k = std::make_shared<KeyData>();
    k->key_id = info.id;
    k->path = info.path;
    k->name = info.path;
    *gp<u64>(out_addr) = handles().insert(k, access, attrs);
    return st::SUCCESS;
}

NTSTATUS key_info_of(const std::shared_ptr<KeyData>& k, RegKeyInfo& info) {
    if (k->key_id) return registry_get_key(k->key_id, info);
    return registry_open(k->path, info);
}


NTSTATUS check_put(NTSTATUS s, u64 buf, u32 len, u32* ret_ptr, const std::vector<u8>& bytes) {
    if (ret_ptr) *gp<u32>(reinterpret_cast<u64>(ret_ptr)) = static_cast<u32>(bytes.size());
    if (len < bytes.size()) return st::BUFFER_TOO_SMALL;
    if (!bytes.empty()) {
        if (!buf || !AddressSpace::get().writable(buf, static_cast<u64>(bytes.size())))
            return st::ACCESS_VIOLATION;
        std::memcpy(gp<void>(buf), bytes.data(), bytes.size());
    }
    return st::SUCCESS;
}

void put_u32(std::vector<u8>& b, u32 v) {
    u8 x[4];
    std::memcpy(x, &v, 4);
    b.insert(b.end(), x, x + 4);
}
void put_u64(std::vector<u8>& b, u64 v) {
    u8 x[8];
    std::memcpy(x, &v, 8);
    b.insert(b.end(), x, x + 8);
}
void put_u16(std::vector<u8>& b, const std::u16string& s) {
    if (s.empty()) return;
    const u8* p = reinterpret_cast<const u8*>(s.data());
    b.insert(b.end(), p, p + s.size() * 2);
}


std::vector<u8> build_key_info(u32 cls, const RegKeyInfo& info) {
    std::vector<u8> b;
    if (cls == 0) {  // KeyBasicInformation
        put_u64(b, info.last_write);
        put_u32(b, 0);
        put_u32(b, info.name_bytes);
        put_u16(b, info.name);
    } else if (cls == 1) {  // KeyNodeInformation
        put_u64(b, info.last_write);
        put_u32(b, 0);
        put_u32(b, 0xffffffffu);
        put_u32(b, 0);
        put_u32(b, info.name_bytes);
        size_t name_at = b.size();
        put_u16(b, info.name);
        u32 class_off = static_cast<u32>(name_at + info.name_bytes);
        if (!info.class_name.empty()) {
            put_u16(b, info.class_name);
        } else {
            b.resize(class_off);
        }
        std::memcpy(b.data() + 12, &class_off, 4);
    } else if (cls == 2) {  // KeyFullInformation
        put_u64(b, info.last_write);
        put_u32(b, 0);
        put_u32(b, 0xffffffffu);
        put_u32(b, 0);
        put_u32(b, info.subkeys);
        put_u32(b, info.max_name_len);
        put_u32(b, info.max_class_len);
        put_u32(b, info.values);
        put_u32(b, info.max_value_name_len);
        put_u32(b, info.max_value_data_len);
        if (!info.class_name.empty()) put_u16(b, info.class_name);
    } else if (cls == 3) {  // KeyNameInformation
        u32 nbytes = static_cast<u32>(info.path.size() * 2);
        put_u32(b, nbytes);
        put_u16(b, info.path);
    } else if (cls == 4) {  // KeyCachedInformation
        put_u64(b, info.last_write);
        put_u32(b, 0);
        put_u32(b, info.subkeys);
        put_u32(b, info.max_name_len);
        put_u32(b, info.values);
        put_u32(b, info.max_value_name_len);
        put_u32(b, info.max_value_data_len);
        put_u32(b, info.name_bytes);
        put_u32(b, 0);
    } else if (cls == 5) {  // KeyFlagsInformation
        // 3 DWORDs: flags, handle tags, virtualization info.
        put_u32(b, 0);
        put_u32(b, 0);
        put_u32(b, 0);
    } else if (cls == 6) {  // KeyVirtualizationInformation
        put_u32(b, 0);
    } else if (cls == 7) {  // KeyHandleTagsInformation
        put_u32(b, 0);
    } else if (cls == 8) {  // KeyTrustInformation
        put_u32(b, 1);
    }
    return b;
}

std::vector<u8> build_value_info(u32 cls, const RegValue& value) {
    std::vector<u8> b;
    u32 nbytes = static_cast<u32>(value.name.size() * 2);
    if (cls == 0) {  // KeyValueBasicInformation
        put_u32(b, 0);
        put_u32(b, value.type);
        put_u32(b, nbytes);
        put_u16(b, value.name);
    } else if (cls == 1 || cls == 3) {  // KeyValueFullInformation(+Align64)
        const u32 data_off = 20 + nbytes;
        put_u32(b, 0);
        put_u32(b, value.type);
        put_u32(b, data_off);
        put_u32(b, static_cast<u32>(value.data.size()));
        put_u32(b, nbytes);
        put_u16(b, value.name);
        size_t fill = 20 + nbytes;
        if (b.size() < fill) b.resize(fill, 0);
        if (!value.data.empty()) b.insert(b.end(), value.data.begin(), value.data.end());
    } else if (cls == 2) {  // KeyValuePartialInformation
        put_u32(b, 0);
        put_u32(b, value.type);
        put_u32(b, static_cast<u32>(value.data.size()));
        if (!value.data.empty()) b.insert(b.end(), value.data.begin(), value.data.end());
    } else if (cls == 4) {  // KeyValuePartialInformationAlign64
        put_u32(b, value.type);
        put_u32(b, static_cast<u32>(value.data.size()));
        if (!value.data.empty()) b.insert(b.end(), value.data.begin(), value.data.end());
    }
    return b;
}

std::u16string read_value_name(u64 ustr) {
    if (!ustr) return {};
    const auto* us = gp<const UnicodeString>(ustr);
    return read_ustr(reinterpret_cast<u64>(us));
}

}  // namespace

NTSYS(NtOpenKey) {
    std::u16string path;
    NTSTATUS s = resolve_key_path(c.arg(2), path, false);
    if (!nt::ok(s)) return s;
    RegKeyInfo info;
    s = registry_open(path, info);
    if (!nt::ok(s)) {
        LOG_TRACE("[registry] open %s failed 0x%x", narrow(path).c_str(), s);
        return s;
    }
    LOG_TRACE("[registry] open %s -> id %llu", narrow(path).c_str(), (unsigned long long)info.id);
    return insert_key_handle(info, c.arg32(1), handle_attributes(c.arg(2)), c.arg(0));
}

NTSYS(NtOpenKeyEx) {
    // OpenOptions only affect link resolution; links are not stored separately.
    return sys_NtOpenKey(c);
}
NTSYS(NtOpenKeyTransacted) { return sys_NtOpenKey(c); }
NTSYS(NtOpenKeyTransactedEx) { return sys_NtOpenKeyEx(c); }

NTSYS(NtCreateKey) {
    u64 out_addr = c.arg(0);
    u32 access = c.arg32(1);
    u64 attrs = c.arg(2);
    u32 options = c.arg32(4);
    u64 class_ustr = c.arg(5);
    u32 disp = c.arg32(6);
    if (!out_addr) return st::ACCESS_VIOLATION;
    if (options & 0x2) return st::ACCESS_DENIED;  // volatile links are not supported
    const auto* oa = gp<const ObjectAttributes>(attrs);
    if (!oa) return st::OBJECT_NAME_INVALID;
    std::u16string class_name;
    if (class_ustr) {
        const auto* us = gp<const UnicodeString>(class_ustr);
        if (us && us->Buffer && us->Length)
            class_name.assign(gp<const char16_t>(us->Buffer), us->Length / 2);
    }
    std::u16string path;
    NTSTATUS ps = resolve_key_path(attrs, path, true);
    if (!nt::ok(ps)) return ps;
    RegKeyInfo info;
    bool created = false;
    NTSTATUS s = st::SUCCESS;
    if (oa->RootDirectory) {
        NTSTATUS ks = st::SUCCESS;
        auto parent = key_of(oa->RootDirectory, ks);
        if (!parent) return ks;
        const auto* name_ustr = oa->ObjectName ? gp<const UnicodeString>(oa->ObjectName) : nullptr;
        std::u16string rel = name_ustr ? read_ustr(oa->ObjectName) : std::u16string();
        s = registry_create_child(parent->key_id, rel, class_name, info, created);
    } else {
        s = registry_create(path, class_name, info, created);
    }
    if (s == st::OBJECT_NAME_EXISTS && created) s = st::SUCCESS;
    if (s == st::OBJECT_NAME_EXISTS) s = st::SUCCESS;
    if (!nt::ok(s)) return s;
    NTSTATUS hs = insert_key_handle(info, access, handle_attributes(attrs), out_addr);
    if (!nt::ok(hs)) return hs;
    if (disp) *gp<u32>(disp) = created ? 1u : 2u;
    if (created) changed(path.substr(0, path.rfind(u'\\')), 1);
    return st::SUCCESS;
}
NTSYS(NtCreateKeyTransacted) { return sys_NtCreateKey(c); }

NTSYS(NtDeleteKey) {
    NTSTATUS s = st::SUCCESS;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    NTSTATUS ds = registry_delete_key(k->key_id);
    if (ok(ds)) changed(k->path.substr(0, k->path.rfind(u'\\')), 1);
    return ds;
}

NTSYS(NtDeleteValueKey) {
    NTSTATUS s = st::INVALID_HANDLE;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    std::u16string name = read_value_name(c.arg(1));
    s = registry_delete_value(k->key_id, name);
    if (ok(s)) changed(k->path, 4);
    return s;
}

NTSYS(NtSetValueKey) {
    NTSTATUS s = st::INVALID_HANDLE;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    std::u16string name = read_value_name(c.arg(1));
    u32 type = c.arg32(3);
    u32 len = c.arg32(5);
    u64 data = c.arg(4);
    if (len && (!data || !AddressSpace::get().readable(data, len))) return st::ACCESS_VIOLATION;
    s = registry_set_value(k->key_id, name, type, len ? gp<const void>(data) : nullptr, len);
    if (ok(s)) changed(k->path, 4);
    return s;
}

static NTSTATUS query_value_key(Call& c, bool ex) {
    NTSTATUS s = st::INVALID_HANDLE;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    u64 name_ptr = c.arg(1);
    u32 cls = c.arg32(2);
    u64 buf = c.arg(3);
    u32 len = c.arg32(4);
    u64 ret_ptr = c.arg(5);
    (void)ex;
    if (cls > 4) return st::INVALID_INFO_CLASS;
    std::u16string name = read_value_name(name_ptr);
    RegValue value;
    s = registry_get_value(k->key_id, name, value);
    if (!nt::ok(s)) return s;
    std::vector<u8> out = build_value_info(cls, value);
    // RegQueryValueEx probes with a header and a short data prefix. Return
    // the full DataLength and a warning so it can grow the buffer.
    if ((cls == 2 || cls == 4) && len >= (cls == 2 ? 12u : 8u) && len < out.size()) {
        if (!AddressSpace::get().writable(buf, len)) return st::ACCESS_VIOLATION;
        if (ret_ptr) *gp<u32>(ret_ptr) = static_cast<u32>(out.size());
        std::memcpy(gp<void>(buf), out.data(), len);
        return st::BUFFER_OVERFLOW;
    }
    return check_put(s, buf, len, out_ptr<u32>(ret_ptr), out);
}

NTSYS(NtQueryValueKey) { return query_value_key(c, false); }
NTSYS(NtQueryValueKeyEx) { return query_value_key(c, true); }

static NTSTATUS query_key(Call& c) {
    NTSTATUS s = st::INVALID_HANDLE;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    u32 cls = c.arg32(1);
    if (cls > 8) return st::INVALID_INFO_CLASS;
    RegKeyInfo info;
    s = key_info_of(k, info);
    if (!nt::ok(s)) return s;
    std::vector<u8> out = build_key_info(cls, info);
    if (cls == 3) {
        // KeyNameInformation returns BUFFER_OVERFLOW instead of BUFFER_TOO_SMALL.
        u64 buf = c.arg(2);
        u32 len = c.arg32(3);
        if (c.arg(4)) *gp<u32>(c.arg(4)) = static_cast<u32>(out.size());
        if (len < out.size()) {
            if (len >= 4 && buf && AddressSpace::get().writable(buf, 4))
                std::memcpy(gp<void>(buf), out.data(), 4);
            return st::BUFFER_OVERFLOW;
        }
        if (!out.empty() && (!buf || !AddressSpace::get().writable(buf, static_cast<u64>(out.size()))))
            return st::ACCESS_VIOLATION;
        if (!out.empty()) std::memcpy(gp<void>(buf), out.data(), out.size());
        return st::SUCCESS;
    }
    return check_put(s, c.arg(2), c.arg32(3), out_ptr<u32>(c.arg(4)), out);
}

NTSYS(NtQueryKey) { return query_key(c); }

NTSYS(NtEnumerateKey) {
    NTSTATUS s = st::INVALID_HANDLE;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    u32 index = c.arg32(1);
    u32 cls = c.arg32(2);
    u64 buf = c.arg(3);
    u32 len = c.arg32(4);
    u64 ret_ptr = c.arg(5);
    if (cls > 2) return st::INVALID_INFO_CLASS;
    RegKeyInfo info;
    s = registry_enum_key(k->key_id, index, info);
    if (!nt::ok(s)) {
        if (ret_ptr) *gp<u32>(ret_ptr) = 0;
        return s;
    }
    std::vector<u8> out = build_key_info(cls, info);
    return check_put(s, buf, len, out_ptr<u32>(ret_ptr), out);
}

NTSYS(NtEnumerateValueKey) {
    NTSTATUS s = st::INVALID_HANDLE;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    u32 index = c.arg32(1);
    u32 cls = c.arg32(2);
    u64 buf = c.arg(3);
    u32 len = c.arg32(4);
    u64 ret_ptr = c.arg(5);
    if (cls > 4) return st::INVALID_INFO_CLASS;
    RegValue value;
    s = registry_enum_value(k->key_id, index, value);
    if (!nt::ok(s)) {
        if (ret_ptr) *gp<u32>(ret_ptr) = 0;
        return s;
    }
    std::vector<u8> out = build_value_info(cls, value);
    return check_put(s, buf, len, out_ptr<u32>(ret_ptr), out);
}

NTSYS(NtRenameKey) {
    NTSTATUS s = st::INVALID_HANDLE;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    std::u16string new_name = read_ustr(c.arg(1));
    std::u16string new_path;
    NTSTATUS rs = registry_rename_key(k->key_id, new_name, new_path);
    if (nt::ok(rs)) {
        k->path = new_path;
        k->name = new_path;
    }
    return rs;
}

NTSYS(NtQueryMultipleValueKey) {
    NTSTATUS s = st::INVALID_HANDLE;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    u64 entries_ptr = c.arg(1);
    u32 entry_count = c.arg32(2);
    u64 out_buf = c.arg(3);
    u32 out_len = c.arg32(4);
    u64 ret_len_ptr = c.arg(5);
    if (!entries_ptr || !entry_count) return st::INVALID_PARAMETER;
    struct EntryIn {
        u64 name_ptr;
        u32 data_len;
        u32 data_off;
        u32 type;
        u32 pad;
    };
    std::vector<EntryIn> entries(entry_count);
    if (!AddressSpace::get().readable(entries_ptr, static_cast<u64>(entry_count) * sizeof(EntryIn)))
        return st::ACCESS_VIOLATION;
    std::memcpy(entries.data(), gp<const void>(entries_ptr), entries.size() * sizeof(EntryIn));
    u32 total = 0;
    std::vector<std::vector<u8>> datas(entry_count);
    for (u32 i = 0; i < entry_count; ++i) {
        std::u16string name = read_value_name(entries[i].name_ptr);
        RegValue value;
        NTSTATUS vs = registry_get_value(k->key_id, name, value);
        if (!nt::ok(vs)) return vs;
        datas[i] = std::move(value.data);
        entries[i].type = value.type;
        entries[i].data_len = static_cast<u32>(datas[i].size());
        entries[i].data_off = total;
        total += entries[i].data_len;
    }
    if (ret_len_ptr) *gp<u32>(ret_len_ptr) = total;
    if (out_len < total) return st::BUFFER_TOO_SMALL;
    if (total && (!out_buf || !AddressSpace::get().writable(out_buf, total))) return st::ACCESS_VIOLATION;
    for (u32 i = 0; i < entry_count; ++i) {
        if (!datas[i].empty())
            std::memcpy(gp<void>(out_buf + entries[i].data_off), datas[i].data(), datas[i].size());
    }
    if (entries_ptr) {
        if (!AddressSpace::get().writable(entries_ptr, entries.size() * sizeof(EntryIn)))
            return st::ACCESS_VIOLATION;
        std::memcpy(gp<void>(entries_ptr), entries.data(), entries.size() * sizeof(EntryIn));
    }
    return st::SUCCESS;
}

NTSYS(NtFlushKey) {
    NTSTATUS s = st::INVALID_HANDLE;
    auto k = key_of(c.arg(0), s);
    if (!k) return s;
    return registry_flush();
}

NTSYS(NtNotifyChangeKey) {
    if (!c.flag(9) || !c.arg(1) || c.arg(2) || c.arg32(8)) return st::NOT_SUPPORTED;
    NTSTATUS s;
    auto key = key_of(c.arg(0), s);
    if (!key) return s;
    auto event = ref_as<Event>(c.arg(1), ObjType::Event, s);
    if (!event) return s;
    std::lock_guard lk(watches_mu);
    std::erase_if(watches, [](const KeyWatch& w) { return w.key.expired(); });
    ntsync::event_reset(event->sync_fd);
    watches.push_back({key, event, c.arg32(5), c.flag(6)});
    return st::PENDING;
}

}  // namespace nt
