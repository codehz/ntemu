#include "tree.hpp"
#include "key_security.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sys/stat.h>
#include <filesystem>
#include <set>

namespace nt::cm {
namespace {
constexpr u64 kNamespace = 3ull << 62;
constexpr u64 kRegistry = kNamespace | 1;
constexpr u64 kMachine = kNamespace | 2;
constexpr u64 kUser = kNamespace | 3;
constexpr u64 kDefault = kNamespace | 4;
constexpr u64 kSid = kNamespace | 5;
constexpr u64 kUserSoftware = kNamespace | 6;
constexpr u64 kClasses = kNamespace | 7;
constexpr u64 kClassesLink = kNamespace | 8;
constexpr u64 kClassesWow = kNamespace | 9;
constexpr u64 kProfile = kNamespace | 10;
constexpr u64 kLocalService = kNamespace | 11;
constexpr u64 kNetworkService = kNamespace | 13;

NTSTATUS load_security(HiveView& view, u32 cell, Delta& d) {
    std::span<const u8> sd;
    auto status = view.security(cell, sd);
    if (status == st::OBJECT_NAME_NOT_FOUND) return st::SUCCESS;
    if (status == st::SUCCESS) d.security.assign(sd.begin(), sd.end());
    return status;
}
constexpr u32 kSymbolicLink = 0x10;
constexpr u32 kRegLink = 6;
constexpr NameView machineSoftware = u"\\REGISTRY\\MACHINE\\SOFTWARE";
constexpr NameView wow = u"\\WOW6432NODE";

bool under(NameView path, NameView prefix) {
    return path.starts_with(prefix) && (path.size() == prefix.size() || path[prefix.size()] == u'\\');
}

// Windows 7+ shared-registry-keys table, relative to HKLM\Software.
bool shared_software(NameView path) {
    constexpr NameView shared[] = {
        u"\\CLIENTS", u"\\POLICIES", u"\\REGISTEREDAPPLICATIONS",
        u"\\MICROSOFT\\COM3", u"\\MICROSOFT\\CRYPTOGRAPHY\\CALAIS\\CURRENT",
        u"\\MICROSOFT\\CRYPTOGRAPHY\\CALAIS\\READERS", u"\\MICROSOFT\\CRYPTOGRAPHY\\SERVICES",
        u"\\MICROSOFT\\CTF\\SYSTEMSHARED", u"\\MICROSOFT\\CTF\\TIP", u"\\MICROSOFT\\DFS",
        u"\\MICROSOFT\\DRIVER SIGNING", u"\\MICROSOFT\\ENTERPRISECERTIFICATES",
        u"\\MICROSOFT\\EVENTSYSTEM", u"\\MICROSOFT\\MSMQ", u"\\MICROSOFT\\NON-DRIVER SIGNING",
        u"\\MICROSOFT\\NOTEPAD\\DEFAULTFONTS", u"\\MICROSOFT\\OLE", u"\\MICROSOFT\\RAS",
        u"\\MICROSOFT\\RPC", u"\\MICROSOFT\\SHARED TOOLS\\MSINFO", u"\\MICROSOFT\\SYSTEMCERTIFICATES",
        u"\\MICROSOFT\\TERMSERVLICENSING", u"\\MICROSOFT\\TRANSACTIONSERVER",
        u"\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\APP PATHS",
        u"\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\CONTROL PANEL\\CURSORS\\SCHEMES",
        u"\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\EXPLORER\\AUTOPLAYHANDLERS",
        u"\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\EXPLORER\\DRIVEICONS",
        u"\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\EXPLORER\\KINDMAP",
        u"\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\GROUP POLICY",
        u"\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\POLICIES",
        u"\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\PREVIEWHANDLERS",
        u"\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\SETUP",
        u"\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\TELEPHONY\\LOCATIONS",
        u"\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\CONSOLE",
        u"\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\FONTDPI",
        u"\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\FONTLINK",
        u"\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\FONTMAPPER",
        u"\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\FONTS",
        u"\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\FONTSUBSTITUTES",
        u"\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\GRE_INITIALIZE",
        u"\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\IMAGE FILE EXECUTION OPTIONS",
        u"\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\LANGUAGE PACK",
        u"\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\NETWORKCARDS",
        u"\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\PERFLIB",
        u"\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\PORTS",
        u"\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\PRINT",
        u"\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\PROFILELIST",
        u"\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\TIME ZONES",
    };
    for (auto key : shared) if (under(path, key)) return true;
    return false;
}

void append32(std::vector<u8>& v, u32 x) {
    for (unsigned i = 0; i < 4; ++i) v.push_back(static_cast<u8>(x >> (8 * i)));
}
void append64(std::vector<u8>& v, u64 x) {
    for (unsigned i = 0; i < 8; ++i) v.push_back(static_cast<u8>(x >> (8 * i)));
}
void append_string(std::vector<u8>& v, NameView s) {
    append32(v, static_cast<u32>(s.size()));
    for (char16_t c : s) {
        v.push_back(static_cast<u8>(c));
        v.push_back(static_cast<u8>(c >> 8));
    }
}

std::u16string control_set(u32 value) {
    char text[32];
    std::snprintf(text, sizeof(text), "ControlSet%03u", value);
    std::u16string out;
    for (const char* p = text; *p; ++p) out.push_back(static_cast<char16_t>(*p));
    return out;
}

}  // namespace

std::u16string Tree::fold(NameView name) const {
    std::u16string out;
    out.reserve(name.size());
    for (char16_t c : name) out.push_back(names_.upper(c));
    return out;
}

HiveView* Tree::hive(u64 id) const {
    if (!id || (id >> 62)) return nullptr;
    auto it = hives_.find(static_cast<u32>(id >> 32));
    return it == hives_.end() ? nullptr : it->second.get();
}

bool Tree::matches_identity(std::span<const u8> saved) const {
    // V1: compare the hive slot, file metadata and header fingerprint.
    // Re-extraction may change device/inode. For the two profile hives the
    // mount label used to be a SID; it is not part of their storage identity.
    if (saved.size() < 4 || std::memcmp(saved.data(), identity.data(), 4)) return false;
    size_t start = 4;
    saved = saved.subspan(4);
    for (size_t offset : location_offsets_) {
        if (saved.size() < 8 || std::memcmp(saved.data(), identity.data() + start, 4)) return false;
        u32 slot, chars;
        std::memcpy(&slot, saved.data(), 4);
        std::memcpy(&chars, saved.data() + 4, 4);
        const size_t label_end = 8 + size_t(chars) * 2;
        if (saved.size() < label_end + 48) return false;
        if (slot != u32(HiveId::User) && slot != u32(HiveId::UserClasses) &&
            (start + label_end + 24 != offset || std::memcmp(saved.data(), identity.data() + start, label_end)))
            return false;
        if (std::memcmp(saved.data() + label_end, identity.data() + offset - 24, 24) ||
            std::memcmp(saved.data() + label_end + 40, identity.data() + offset + 16, 8)) return false;
        saved = saved.subspan(label_end + 48);
        start = offset + 24;
    }
    return saved.empty();
}

// The SOFTWARE hive describes a complete installation. EventAggregation
// binds to advertised background brokers while SCM holds its configuration
// lock. Only project an object out of the image catalog when its installed
// RPC trigger identifies a System32 ServiceDll that is actually absent.
// Do not touch service definitions, TriggerInfo, ACLs, or the journal.
void Tree::project_brokers(const std::string& root) {
    u64 catalog, services;
    if (!ok(resolve(kMachine, u"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\BackgroundModel\\Brokers", 0, catalog)) ||
        !ok(resolve(kMachine, u"SYSTEM\\CurrentControlSet\\Services", 0, services))) return;
    // Inspect raw NK/VK records, without materializing every service's SD
    // and enumeration index on every registry cold start.
    auto* view = hive(services);
    HiveKey entries;
    if (!view || !ok(view->key(static_cast<u32>(services), entries))) return;
    constexpr NameView broker_rpc = u"D09BDEB5-6171-4A34-BFE2-06FA82652568:";
    constexpr NameView system32 = u"%SYSTEMROOT%\\SYSTEM32\\";
    auto text = [&](u32 key, NameView name) -> std::u16string {
        HiveValue v;
        if (!ok(view->find_value(key, name, v)) || v.data.empty() || v.data.size() % 2) return {};
        // Trigger strings are REG_BINARY with a separate DataType field.
        if (name == u"Data0" ? v.type != 3 : (v.type != 1 && v.type != 2)) return {};
        std::u16string s(v.data.size() / 2, 0);
        std::memcpy(s.data(), v.data.data(), v.data.size());
        if (s.back() == 0) s.pop_back();
        return fold(s);
    };
    auto dword = [&](u32 key, NameView name, u32 expected) {
        HiveValue v;
        return ok(view->find_value(key, name, v)) && v.type == 4 && v.data.size() == sizeof(expected) &&
               !std::memcmp(v.data.data(), &expected, sizeof(expected));
    };
    std::map<std::u16string, std::vector<std::u16string>> owners;
    for (u32 i = 0; i < entries.meta.subkeys; ++i) {
        u32 service, triggers;
        if (!ok(view->child(static_cast<u32>(services), i, service))) return;
        auto status = view->find_child(service, u"TriggerInfo", triggers);
        if (status == st::OBJECT_NAME_NOT_FOUND) continue;
        HiveKey list;
        if (!ok(status) || !ok(view->key(triggers, list))) return;
        for (u32 j = 0; j < list.meta.subkeys; ++j) {
            u32 trigger;
            if (!ok(view->child(triggers, j, trigger))) return;
            if (!dword(trigger, u"Type", 6) || !dword(trigger, u"Action", 1) || !dword(trigger, u"DataType0", 2)) continue;
            auto spec = text(trigger, u"Data0");
            if (!spec.starts_with(broker_rpc) || spec.size() != broker_rpc.size() + 36) continue;
            auto name = u"{" + spec.substr(broker_rpc.size()) + u"}";
            u64 registration;
            if (!ok(child(catalog, name, registration))) continue;
            u32 params;
            auto dll = ok(view->find_child(service, u"Parameters", params)) ? text(params, u"ServiceDll") : std::u16string{};
            if (!dll.starts_with(system32)) dll.clear();
            else dll.erase(0, system32.size());
            if (!dll.ends_with(u".DLL") || dll.find_first_not_of(u"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") != dll.npos)
                dll.clear();
            owners[name].push_back(std::move(dll));
        }
    }
    if (owners.empty()) return;
    std::error_code ec;
    std::set<std::u16string> files;
    std::filesystem::directory_iterator it(root + "/Windows/System32", ec), end;
    for (; !ec && it != end; it.increment(ec)) {
        const auto filename = it->path().filename().string();
        if (filename.size() < 4 || filename.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") != filename.npos)
            continue;
        auto leaf = fold(std::u16string(filename.begin(), filename.end()));
        if (leaf.ends_with(u".DLL")) files.insert(std::move(leaf));
    }
    if (ec) return;
    for (const auto& [name, dlls] : owners) {
        if (std::ranges::all_of(dlls, [&](const auto& dll) { return !dll.empty() && !files.contains(dll); }))
            baseline_.at(catalog).children[name] = 0;
    }
}

NTSTATUS Tree::init(const std::string& root) {
    names_ = Names{};
    auto nls = names_.load(root + "/Windows/System32/l_intl.nls");
    if (!ok(nls)) return nls;

    nodes_.clear();
    baseline_.clear();
    hives_.clear();
    cache_.clear();
    identity.clear();
    location_offsets_.clear();
    next_ = 1ull << 62;
    session_ = 2ull << 62;
    system_ = alias_ = 0;

    auto add_synthetic = [&](u64 id, u64 parent, NameView name) -> Delta& {
        Delta d;
        d.parent = parent;
        d.name = name;
        return baseline_.emplace(id, std::move(d)).first->second;
    };
    add_synthetic(kRegistry, 0, u"REGISTRY").security = namespace_key_security();
    add_synthetic(kMachine, kRegistry, u"MACHINE").security = namespace_key_security();
    add_synthetic(kUser, kRegistry, u"USER").security = namespace_key_security();
    baseline_.at(kRegistry).children.emplace(fold(u"Machine"), kMachine);
    baseline_.at(kRegistry).children.emplace(fold(u"User"), kUser);

    constexpr u32 identity_version = 1;
    append32(identity, identity_version);
    auto mount = [&](HiveId hive_id, const char* filename, u64 parent, NameView name) -> NTSTATUS {
        std::string path = root + filename;
        struct stat stbuf {};
        if (::stat(path.c_str(), &stbuf) != 0)
            return errno == ENOENT || errno == ENOTDIR ? st::SUCCESS : st::ACCESS_DENIED;
        auto view = std::make_unique<HiveView>(names_);
        auto status = view->mount(path);
        if (!ok(status)) return status;
        u32 cell = view->root();
        u64 id = KeyId::base({hive_id, cell}).value;
        HiveKey descriptor;
        status = view->key(cell, descriptor);
        if (!ok(status)) return status;

        Delta d;
        d.parent = parent;
        d.name = name;
        d.cls = descriptor.class_name;
        d.time = descriptor.meta.last_write;
        status = load_security(*view, cell, d);
        if (!ok(status)) return status;
        if (descriptor.flags & kSymbolicLink) {
            HiveValue link_value;
            if (view->find_value(cell, u"SymbolicLinkValue", link_value) == st::SUCCESS &&
                link_value.type == kRegLink && link_value.data.size() % 2 == 0) {
                d.link = true;
                d.target.resize(link_value.data.size() / 2);
                if (!d.target.empty()) std::memcpy(d.target.data(), link_value.data.data(), link_value.data.size());
                if (!d.target.empty() && d.target.back() == u'\0') d.target.pop_back();
            }
        }
        baseline_.emplace(id, std::move(d));
        baseline_.at(parent).children.emplace(fold(name), id);
        hives_.emplace(static_cast<u32>(hive_id), std::move(view));

        // Fingerprint the source file without eagerly reading its data cells.
        append32(identity, static_cast<u32>(hive_id));
        // Keep the persistent slot independent of the transient mount name.
        if (hive_id == HiveId::User) append_string(identity, u"NTUSER.DAT");
        else if (hive_id == HiveId::UserClasses) append_string(identity, u"UsrClass.dat");
        else append_string(identity, name);
        append64(identity, static_cast<u64>(stbuf.st_size));
        append64(identity, static_cast<u64>(stbuf.st_mtim.tv_sec));
        append64(identity, static_cast<u64>(stbuf.st_mtim.tv_nsec));
        location_offsets_.push_back(identity.size());
        append64(identity, static_cast<u64>(stbuf.st_dev));
        append64(identity, static_cast<u64>(stbuf.st_ino));
        std::ifstream in(path, std::ios::binary);
        std::array<u8, 4096> header{};
        if (!in.read(reinterpret_cast<char*>(header.data()), header.size())) return st::NOT_REGISTRY_FILE;
        u64 fingerprint = 1469598103934665603ull;
        for (u8 byte : header) fingerprint = (fingerprint ^ byte) * 1099511628211ull;
        append64(identity, fingerprint);
        return st::SUCCESS;
    };

    auto status = mount(HiveId::System, "/Windows/System32/config/SYSTEM", kMachine, u"SYSTEM");
    if (!ok(status)) return status;
    status = mount(HiveId::Software, "/Windows/System32/config/SOFTWARE", kMachine, u"SOFTWARE");
    if (!ok(status)) return status;
    status = mount(HiveId::Sam, "/Windows/System32/config/SAM", kMachine, u"SAM");
    if (!ok(status)) return status;
    status = mount(HiveId::Security, "/Windows/System32/config/SECURITY", kMachine, u"SECURITY");
    if (!ok(status)) return status;
    status = mount(HiveId::Default, "/Windows/System32/config/DEFAULT", kUser, u".DEFAULT");
    if (!ok(status)) return status;
    // The install image has no NTUSER.DAT for the service accounts. Give
    // each its own stable CM roots; writes live in the instance overlay.
    auto service_profile = [&](u64 id, u8 rid) {
        Subject service{};
        service.service_account = rid;
        const auto owner = subject_sid(service);
        const auto name = sid_text(owner);
        auto& profile = add_synthetic(id, kUser, name);
        profile.security = service_profile_security(owner);
        profile.children.emplace(fold(u"Software"), id + 1);
        baseline_.at(kUser).children.emplace(fold(name), id);
        add_synthetic(id + 1, id, u"Software").security = profile.security;
    };
    service_profile(kLocalService, 19);
    service_profile(kNetworkService, 20);
    const std::u16string profile_sid_text = sid_text(profile_sid());
    status = mount(HiveId::User, "/Users/Default/NTUSER.DAT", kUser, profile_sid_text);
    if (!ok(status)) return status;

    // Offline images have a default hive but no ProfileList entry for the
    // interactive SID. ProfAPI expands per-user folders through this key.
    u64 profiles, existing_profile;
    if (profile_sid().size() == 28 &&
        ok(resolve(kMachine, u"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList", 0, profiles)) &&
        child(profiles, profile_sid_text, existing_profile) == st::OBJECT_NAME_NOT_FOUND) {
        auto& profile = add_synthetic(kProfile, profiles, profile_sid_text);
        auto& parent = baseline_.at(profiles);
        profile.security = parent.security;
        parent.children[fold(profile_sid_text)] = kProfile;
        constexpr char16_t path[] = u"C:\\Users\\Administrator";
        auto& image = profile.values.emplace_back();
        image.name = u"ProfileImagePath";
        image.type = 2; // REG_EXPAND_SZ
        image.data.resize(sizeof(path));
        std::memcpy(image.data.data(), path, sizeof(path));
    }

    const auto& children = baseline_.at(kMachine).children;
    auto system_it = children.find(fold(u"SYSTEM"));
    if (system_it != children.end() && hives_.contains(static_cast<u32>(HiveId::System))) {
        system_ = system_it->second;
        u64 current = 0;
        auto status = child(system_, u"Select", current);
        if (status == st::SUCCESS) {
            RegValue selected;
            if (value(current, u"Current", selected) == st::SUCCESS && selected.data.size() >= sizeof(u32)) {
                u32 number;
                std::memcpy(&number, selected.data.data(), sizeof(number));
                std::u16string target_name = control_set(number);
                u64 target = 0;
                if (child(system_, target_name, target) == st::SUCCESS) {
                    alias_ = kNamespace | 16;
                    Delta link;
                    link.parent = system_;
                    link.name = u"CurrentControlSet";
                    link.link = true;
                    link.target = u"\\REGISTRY\\MACHINE\\SYSTEM\\" + target_name;
                    baseline_.emplace(alias_, std::move(link));
                    baseline_.at(system_).children[fold(u"CurrentControlSet")] = alias_;
                }
            }
        }
    }

    project_brokers(root);

    // If the image has no user profile hive, expose a minimal empty Software key.
    if (!hives_.contains(static_cast<u32>(HiveId::User))) {
        auto& sid = add_synthetic(kSid, kUser, profile_sid_text);
        sid.children.emplace(fold(u"Software"), kUserSoftware);
        add_synthetic(kUserSoftware, kSid, u"Software");
        baseline_.at(kUser).children[fold(profile_sid_text)] = kSid;
    }
    const auto classesName = profile_sid_text + u"_Classes";
    status = mount(HiveId::UserClasses, "/Users/Default/AppData/Local/Microsoft/Windows/UsrClass.dat",
                   kUser, classesName);
    if (!ok(status)) return status;
    u64 sid = baseline_.at(kUser).children.at(fold(profile_sid_text));
    u64 software;
    status = child(sid, u"Software", software);
    if (status == st::OBJECT_NAME_NOT_FOUND) {
        software = kUserSoftware;
        add_synthetic(software, sid, u"Software");
        baseline_.at(sid).children[fold(u"Software")] = software;
    } else if (!ok(status)) return status;
    // find_child returns an NK offset, not a materialized baseline descriptor.
    const Delta* softwareKey;
    status = node(software, softwareKey);
    if (!ok(status)) return status;
    if (!hives_.contains(static_cast<u32>(HiveId::UserClasses))) {
        // Profiles without a separate classes hive can have real registrations
        // in NTUSER.DAT. Keep them visible through both NT spellings.
        u64 existing;
        status = child(software, u"Classes", existing);
        if (status == st::SUCCESS) {
            const Delta* cls;
            status = node(existing, cls);
            if (!ok(status)) return status;
            if (!cls->link) {
                auto& alias = add_synthetic(kClassesLink, kUser, classesName);
                alias.link = true;
                alias.target = std::u16string(u"\\REGISTRY\\USER\\") + profile_sid_text + u"\\Software\\Classes";
                baseline_.at(kUser).children[fold(classesName)] = kClassesLink;
                return st::SUCCESS;
            }
        } else if (status != st::OBJECT_NAME_NOT_FOUND) return status;
        auto& classes = add_synthetic(kClasses, kUser, classesName);
        // RpcSs opens this namespace under the caller's identity. A
        // package can enumerate the root, not inherit access to its keys.
        classes.security = namespace_key_security();
        baseline_.at(kUser).children[fold(classesName)] = kClasses;
        add_synthetic(kClassesWow, kClasses, u"Wow6432Node");
        classes.children[fold(u"Wow6432Node")] = kClassesWow;
    }
    auto& alias = add_synthetic(kClassesLink, software, u"Classes");
    alias.link = true;
    alias.target = u"\\REGISTRY\\USER\\" + classesName;
    baseline_.at(software).children[fold(alias.name)] = kClassesLink;
    return st::SUCCESS;
}


NTSTATUS Tree::node(u64 id, const Delta*& out) const {
    if (!id) return st::OBJECT_NAME_NOT_FOUND;
    auto current = nodes_.find(id);
    if (current != nodes_.end()) {
        if (current->second.deleted) return st::KEY_DELETED;
        out = &current->second;
        return st::SUCCESS;
    }
    if (committed_) {
        auto it = committed_->find(id);
        if (it != committed_->end()) {
            if (it->second.deleted) return st::KEY_DELETED;
            out = &it->second;
            return st::SUCCESS;
        }
    }
    auto cached = baseline_.find(id);
    if (cached != baseline_.end()) {
        if (cached->second.deleted) return st::KEY_DELETED;
        out = &cached->second;
        return st::SUCCESS;
    }
    auto* view = hive(id);
    if (!view) return st::OBJECT_NAME_NOT_FOUND;
    HiveKey key;
    auto status = view->key(static_cast<u32>(id), key);
    if (!ok(status)) return status;
    u32 slot = static_cast<u32>(id >> 32);
    Delta d;
    d.name = std::move(key.name);
    d.cls = std::move(key.class_name);
    d.time = key.meta.last_write;
    status = load_security(*view, static_cast<u32>(id), d);
    if (!ok(status)) return status;
    d.parent = key.parent == 0xffffffffu ? 0 : KeyId::base({static_cast<HiveId>(slot), key.parent}).value;
    d.link = (key.flags & kSymbolicLink) != 0;
    if (d.link) {
        HiveValue target;
        if (view->find_value(static_cast<u32>(id), u"SymbolicLinkValue", target) == st::SUCCESS &&
            target.type == kRegLink && target.data.size() % 2 == 0) {
            d.target.resize(target.data.size() / 2);
            if (!d.target.empty()) std::memcpy(d.target.data(), target.data.data(), target.data.size());
            if (!d.target.empty() && d.target.back() == u'\0') d.target.pop_back();
        }
    }
    auto [it, inserted] = baseline_.try_emplace(id, std::move(d));
    out = &it->second;
    return st::SUCCESS;
}

NTSTATUS Tree::child(u64 id, NameView name, u64& result) const {
    const Delta* parent;
    auto status = node(id, parent);
    if (!ok(status)) return status;
    auto folded = fold(name);
    if (auto it = parent->children.find(folded); it != parent->children.end()) {
        if (!it->second) return st::OBJECT_NAME_NOT_FOUND;
        const Delta* target;
        status = node(it->second, target);
        if (status == st::KEY_DELETED) return st::OBJECT_NAME_NOT_FOUND;
        if (!ok(status)) return status;
        result = it->second;
        return st::SUCCESS;
    }
    auto* view = hive(id);
    if (!view) return st::OBJECT_NAME_NOT_FOUND;
    u32 offset;
    status = view->find_child(static_cast<u32>(id), name, offset);
    if (status == st::SUCCESS) result = KeyId::base({static_cast<HiveId>(id >> 32), offset}).value;
    return status;
}

Tree::ViewPath Tree::view_path(const Request& req) const {
    const auto view = req.access & 0x300;
    if (view == 0x300) return {st::INVALID_PARAMETER, 0, {}};
    if (req.name.find(u'\0') != NameView::npos) return {st::OBJECT_NAME_INVALID, 0, {}};
    if (req.name.starts_with(u"\\\\")) return {st::OBJECT_NAME_INVALID, 0, {}};
    if (!req.key && !req.name.starts_with(u'\\')) return {st::OBJECT_PATH_SYNTAX_BAD, 0, {}};
    if (req.key && req.name.starts_with(u'\\')) return {st::OBJECT_PATH_SYNTAX_BAD, 0, {}};
    // DNS Client joins a trailing separator and a GUID suffix beginning
    // with another separator. Collapse runs before applying WOW64 rules.
    auto name = req.name;
    auto first = name.find(u"\\\\");
    if (first != name.npos) {
        size_t next = first + 1;
        for (size_t i = next; i < name.size(); ++i) {
            if (name[i] != u'\\' || name[next - 1] != u'\\') name[next++] = name[i];
        }
        name.resize(next);
    }
    if (!view || name.empty()) return {st::SUCCESS, req.key, std::move(name)};

    // The parent may already be redirected. Undo only inherited Wow6432Node
    // components before consulting exceptions for the full logical path.
    std::vector<NameView> parents;
    for (auto id = req.key; id;) {
        const Delta* d;
        auto status = node(id, d);
        if (status != st::SUCCESS) return {status, 0, {}};
        parents.push_back(d->name);
        id = d->parent;
    }
    std::u16string path;
    for (auto it = parents.rbegin(); it != parents.rend(); ++it) {
        path += u'\\';
        path += *it;
    }
    const size_t inherited = path.size();
    if (req.key) path += u'\\';
    path += name;
    auto upper = fold(path);
    static const auto userSoftware = std::u16string(u"\\REGISTRY\\USER\\") + sid_text(profile_sid()) + u"\\SOFTWARE";
    const bool machine = under(upper, machineSoftware);
    size_t pos = machine ? machineSoftware.size() : userSoftware.size();
    static const auto userClasses = std::u16string(u"\\REGISTRY\\USER\\") + sid_text(profile_sid()) + u"_CLASSES";
    bool classes = under(upper, userClasses);
    if (classes) pos = userClasses.size();
    else if (!machine && !under(upper, userSoftware)) return {st::SUCCESS, req.key, std::move(name)};
    NameView suffix = NameView(upper).substr(pos);
    size_t removed = 0;
    if (machine && pos < inherited && under(suffix, wow)) {
        suffix.remove_prefix(wow.size());
        removed = wow.size();
    }
    constexpr NameView cls = u"\\CLASSES";
    if (!classes && under(suffix, cls)) {
        classes = true;
        pos += cls.size();
        suffix.remove_prefix(cls.size());
    }
    bool redirect = false;
    if (classes) {
        if (pos + removed < inherited && under(suffix, wow)) {
            path.erase(pos + removed, wow.size());
            suffix.remove_prefix(wow.size());
        }
        constexpr NameView redirected[] = {u"\\CLSID", u"\\DIRECTSHOW", u"\\INTERFACE",
                                           u"\\MEDIA TYPE", u"\\MEDIAFOUNDATION"};
        for (auto key : redirected) if (under(suffix, key)) redirect = true;
    } else if (machine) redirect = !under(suffix, wow) && !shared_software(suffix);
    if (removed) path.erase(machineSoftware.size(), removed);
    if (view == 0x200 && redirect) path.insert(pos, u"\\Wow6432Node");
    return {st::SUCCESS, 0, std::move(path)};
}

NTSTATUS Tree::resolve(u64 root, NameView path, u32 options, u64& id, unsigned depth) const {
    if (depth > 32) return st::OBJECT_PATH_NOT_FOUND;
    u64 current = root;
    if (!root) {
        if (!path.starts_with(u'\\')) return st::OBJECT_PATH_SYNTAX_BAD;
        auto end = path.find(u'\\', 1);
        if (names_.compare(path.substr(1, end - 1), u"Registry") != 0)
            return end == NameView::npos ? st::OBJECT_NAME_NOT_FOUND : st::OBJECT_PATH_NOT_FOUND;
        current = kRegistry;
        path = end == NameView::npos ? NameView{} : path.substr(end + 1);
    } else if (path.starts_with(u'\\')) return st::OBJECT_PATH_SYNTAX_BAD;
    if (path.empty()) {
        const Delta* empty;
        auto status = node(current, empty);
        if (ok(status)) id = current;
        return status;
    }
    std::vector<NameView> parts;
    size_t at = 0;
    while (at < path.size()) {
        size_t end = path.find(u'\\', at);
        if (end == NameView::npos) end = path.size();
        if (end == at || end - at > 255) return st::OBJECT_NAME_INVALID;
        parts.push_back(path.substr(at, end - at));
        at = end + 1;
    }
    for (size_t i = 0; i < parts.size(); ++i) {
        auto status = child(current, parts[i], current);
        if (status != st::SUCCESS)
            return i + 1 < parts.size() && status == st::OBJECT_NAME_NOT_FOUND ? st::OBJECT_PATH_NOT_FOUND : status;
        const Delta* opened;
        status = node(current, opened);
        if (!ok(status)) return status;
        bool final = i + 1 == parts.size();
        if (opened->link && (!final || !(options & kOpenLink))) {
            if (opened->target.empty()) return st::OBJECT_PATH_NOT_FOUND;
            u64 target;
            status = resolve(0, opened->target, 0, target, depth + 1);
            if (!ok(status)) return status;
            current = target;
        }
    }
    id = current;
    return st::SUCCESS;
}

RegValue Tree::base_value(u64 id, HiveValue&& native) const {
    RegValue result{0, std::move(native.name), native.type, {native.data.begin(), native.data.end()}};
    // Offline SOFTWARE embeds the image drive. Only adjust the returned UTF-16 copy.
    constexpr u32 regSz = 1, regExpandSz = 2;
    constexpr NameView root = u"X:\\Windows";
    auto& data = result.data;
    if ((id >> 32) != static_cast<u32>(HiveId::Software) ||
        (result.type != regSz && result.type != regExpandSz) ||
        data.size() % 2 || data.size() < root.size() * 2) return result;

    auto unit = [&](size_t i) { return char16_t(data[2 * i] | (data[2 * i + 1] << 8)); };
    for (size_t i = 0; i < root.size(); ++i)
        if (names_.upper(unit(i)) != names_.upper(root[i])) return result;
    if (data.size() == root.size() * 2 || unit(root.size()) == 0 || unit(root.size()) == u'\\')
        data[0] = 'C';
    return result;
}

NTSTATUS Tree::value(u64 id, NameView name, RegValue& result) const {
    const Delta* key;
    auto status = node(id, key);
    if (!ok(status)) return status;
    auto folded = fold(name);
    for (const auto& value : key->values) {
        if (names_.compare(value.name, name) == 0) {
            result = value;
            return st::SUCCESS;
        }
    }
    if (std::find(key->hidden.begin(), key->hidden.end(), folded) != key->hidden.end())
        return st::OBJECT_NAME_NOT_FOUND;
    auto* view = hive(id);
    if (!view) return st::OBJECT_NAME_NOT_FOUND;
    HiveValue native;
    status = view->find_value(static_cast<u32>(id), name, native);
    if (!ok(status)) return status;
    result = base_value(id, std::move(native));
    return st::SUCCESS;
}

bool Tree::below(u64 id, u64 ancestor) const {
    for (unsigned depth = 0; id && depth < 128; ++depth) {
        if (id == ancestor) return true;
        const Delta* current;
        if (!ok(node(id, current))) return false;
        id = current->parent;
    }
    return false;
}

}  // namespace nt::cm
