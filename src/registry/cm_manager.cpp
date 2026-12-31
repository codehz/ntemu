#include "cm_manager.hpp"
#include "hive_io.hpp"
#include "overlay_codec.hpp"
#include "store.hpp"

#include "resolver.hpp"
#include <filesystem>
#include <algorithm>
#include <cstring>
#include <cstdio>
#include <net/if.h>

#include <cerrno>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>

namespace nt::cm {


struct Manager::State {
    Tree tree;
    Store store;
    struct Change { u64 key; u32 mask; u64 deleted; };
    struct Transaction {
        std::u16string name;
        u64 revision, session, refs = 1;
        Batch pending;
        std::vector<Change> events;
        bool active = true;
    };
    std::map<u64, Transaction> transactions;
    u64 next_tx = 1, revision = 0;
    u64 namespace_catalog = 0;
    u64 security_providers = 0;
    std::u16string user_providers;
    struct Watch {
        u64 key;
        u32 mask;
        bool subtree;
        int fd;
        ~Watch() { close(fd); }
        void complete(NTSTATUS status) const {
            while (send(fd, &status, sizeof(status), MSG_NOSIGNAL | MSG_DONTWAIT) < 0 && errno == EINTR) {}
        }
    };
    using WatchId = std::pair<std::u16string, u64>;
    static WatchId watch_id(const Request& req) {
        return {req.name, (u64(req.access) << 32) | req.type};
    }
    std::map<WatchId, Watch> watches;

    NTSTATUS watch(const Request& req, int event) {
        auto id = watch_id(req);
        if (req.name.empty() || !req.type || watches.contains(id)) return st::INVALID_PARAMETER;
        Request query;
        query.op = Command::QueryKey;
        query.key = req.key;
        Reply out;
        auto status = tree.read(query, out);
        if (!ok(status)) return status;
        if (event < 0) return st::INVALID_HANDLE;
        int fd = fcntl(event, F_DUPFD_CLOEXEC, 0);
        if (fd < 0) return st::INSUFFICIENT_RESOURCES;
        watches.try_emplace(std::move(id), req.key, req.options, req.index != 0, fd);
        return st::SUCCESS;
    }

    void notify(u64 key, u32 mask, u64 deleted) {
        for (auto it = watches.begin(); it != watches.end();) {
            const auto& w = it->second;
            if (w.key == deleted || ((w.mask & mask) &&
                (key == w.key || (w.subtree && tree.below(key, w.key))))) {
                w.complete(w.key == deleted ? 0x10b : st::SUCCESS); // STATUS_NOTIFY_CLEANUP
                it = watches.erase(it);
            } else ++it;
        }
    }

    NTSTATUS publish(Batch& batch, bool durable) {
        if (batch.changes.empty()) return st::SUCCESS;
        if (durable) {
            for (const auto& [id, delta] : batch.changes) {
                if (delta.transient || (id >> 62) == 2) continue;
                if (store.needs_checkpoint()) {
                    auto status = store.checkpoint(encode_overlay(tree.state(), tree.next()));
                    if (!ok(status)) return status;
                }
                auto status = store.append(encode_overlay(batch.changes, batch.next));
                if (!ok(status)) return status;
                break;
            }
        }
        tree.apply(batch);
        ++revision;
        return st::SUCCESS;
    }

    NTSTATUS execute(const Request& req, Reply& out, int event = -1) {
        out = {};
        if (req.op == Command::Begin || req.op == Command::OpenTransaction) {
            if (!req.name.empty()) {
                for (auto& [id, tx] : transactions) {
                    if (!tx.active || tx.name != req.name) continue;
                    if (req.op == Command::Begin) return st::OBJECT_NAME_COLLISION;
                    ++tx.refs;
                    out.object = id;
                    return st::SUCCESS;
                }
            }
            if (req.op == Command::OpenTransaction) return st::OBJECT_NAME_NOT_FOUND;
            out.object = next_tx++;
            auto& tx = transactions[out.object];
            tx.name = req.name;
            tx.revision = revision;
            tx.pending.next = tree.next();
            tx.session = tree.session();
            return st::SUCCESS;
        }
        if (!req.transaction) return operate(req, out, event, nullptr);
        auto it = transactions.find(req.transaction);
        if (it == transactions.end()) return st::INVALID_HANDLE;
        auto& tx = it->second;
        if (req.op == Command::ReleaseTransaction) {
            if (!--tx.refs) transactions.erase(it);
            return st::SUCCESS;
        }
        if (!tx.active) return st::TRANSACTION_NOT_ACTIVE;
        if (req.op == Command::Rollback) {
            tx.active = false;
            tx.pending = {};
            tx.events.clear();
            return st::SUCCESS;
        }
        // Coarse optimistic serialization: no private key ID can be mistaken
        // for one allocated by a competing writer after this view was opened.
        if (tx.revision != revision) return st::TRANSACTIONAL_CONFLICT;
        if (req.op == Command::Commit) {
            auto status = publish(tx.pending, true);
            if (!ok(status)) return status;
            tx.active = false;
            for (auto change : tx.events) notify(change.key, change.mask, change.deleted);
            tx.events.clear();
            return st::SUCCESS;
        }
        if (req.op == Command::Watch || req.op == Command::Unwatch ||
            (req.op >= Command::LoadHive && req.op <= Command::ReplaceHive)) return st::NOT_SUPPORTED;
        tree.swap_overlay(tx.pending.changes, tx.pending.next, tx.session);
        auto status = operate(req, out, event, &tx);
        tree.swap_overlay(tx.pending.changes, tx.pending.next, tx.session);
        return status;
    }

    NTSTATUS operate(const Request& req, Reply& out, int event, Transaction* tx) {
        bool hive = false;
        switch (req.op) {
        case Command::Watch: return watch(req, event);
        case Command::Unwatch:
            if (req.type) {
                watches.erase(watch_id(req));
            } else {
                auto it = watches.lower_bound({req.name, 0});
                while (it != watches.end() && it->first.first == req.name) {
                    it->second.complete(0x10b); // STATUS_NOTIFY_CLEANUP
                    it = watches.erase(it);
                }
            }
            return st::SUCCESS;
        case Command::Flush: return store.flush();
        case Command::LoadHive:
        case Command::UnloadHive:
        case Command::SaveHive:
        case Command::RestoreHive:
        case Command::ReplaceHive: hive = true; break;
        case Command::SetSecurity:
        case Command::SetInformation:
        case Command::SetValue:
        case Command::DeleteValue:
        case Command::Delete:
        case Command::Rename:
        case Command::Create: break;
        default: {
            auto status = tree.read(req, out);
            // Expose user-mode SSPs for this session only. Preserve installed
            // providers, never write the host build directory into the hive.
            if (security_providers && req.key == security_providers && req.op == Command::QueryValue &&
                req.name == u"SecurityProviders") {
                if (status == st::OBJECT_NAME_NOT_FOUND) {
                    out.values.push_back({0, req.name, 1, {}});
                    status = st::SUCCESS;
                }
                if (ok(status) && out.values.size() == 1 && out.values.front().type == 1) {
                    auto& data = out.values.front().data;
                    while (data.size() >= 2 && !data.back() && !data[data.size() - 2]) data.resize(data.size() - 2);
                    if (!data.empty()) data.insert(data.end(), {',', 0});
                    auto bytes = reinterpret_cast<const u8*>(user_providers.c_str());
                    data.insert(data.end(), bytes, bytes + (user_providers.size() + 1) * 2);
                }
            }
            if (namespace_catalog && req.key == namespace_catalog && req.op == Command::QueryValue &&
                ok(status) && req.name == u"Num_Catalog_Entries64" && out.values.size() == 1 &&
                out.values[0].data.size() == 4) {
                auto& data = out.values[0].data;
                u32 count;
                std::memcpy(&count, data.data(), 4);
                ++count;
                std::memcpy(data.data(), &count, 4);
            }
            return status;
        }
        }

        Batch batch;
        auto status = hive ? HiveIO::prepare(tree, req, batch, out) : tree.prepare(req, batch, out);
        if (!ok(status)) return status;
        if (!batch.changes.empty()) {
            Change change{batch.notify, batch.mask, req.op == Command::Delete ? req.key : 0};
            if (tx) {
                tx->events.push_back(change);
                tree.apply(batch);
            } else {
                std::vector<u64> removed;
                if (hive && !watches.empty()) {
                    for (const auto& [id, d] : batch.changes) if (d.deleted) removed.push_back(id);
                }
                status = publish(batch, !hive || req.op == Command::RestoreHive);
                if (!ok(status)) return status;
                for (auto id : removed) notify(0, 0, id);
                notify(change.key, change.mask, change.deleted);
            }
        }
        if (req.op == Command::Create || req.op == Command::Rename) {
            Request query;
            query.op = Command::QueryKey;
            query.key = req.op == Command::Create ? out.key.id : req.key;
            bool created = out.created;
            auto granted = out.granted;
            out.key = {};
            status = tree.read(query, out);
            out.created = created;
            out.granted = granted;
        }
        return status;
    }

    NTSTATUS seed(u64 key, NameView name, NameView value) {
        Request req;
        req.op = Command::QueryValue;
        req.key = key;
        req.name = name;
        Reply out;
        auto status = execute(req, out);
        if (status != st::OBJECT_NAME_NOT_FOUND) return status;
        req.op = Command::SetValue;
        req.type = 1;
        auto bytes = reinterpret_cast<const u8*>(value.data());
        req.data.assign(bytes, bytes + value.size() * sizeof(char16_t));
        req.data.resize(req.data.size() + sizeof(char16_t));
        return execute(req, out);
    }

    // Append a session-only Winsock NSP. Neither the installation catalog
    // nor the durable registry should contain the host build directory.
    void register_resolver() {
        std::error_code error;
        auto path = std::filesystem::read_symlink("/proc/self/exe", error).parent_path() / "netns.dll";
        if (error || !std::filesystem::is_regular_file(path, error)) return;
        Request req;
        Reply out;
        const std::u16string catalog = u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\WinSock2\\Parameters\\NameSpace_Catalog5";
        req.name = catalog;
        if (!ok(execute(req, out))) return;
        auto key = out.key.id;
        req.op = Command::QueryValue;
        req.key = key;
        req.name = u"Num_Catalog_Entries64";
        if (!ok(execute(req, out)) || out.values.empty() || out.values[0].data.size() != 4) return;
        u32 count;
        std::memcpy(&count, out.values[0].data.data(), 4);
        if (count > 1024) return;
        char index[13];
        std::snprintf(index, sizeof(index), "%012u", count + 1);
        req = {};
        req.op = Command::Create;
        req.options = kCreateVolatile;
        req.name = catalog + u"\\Catalog_Entries64\\";
        req.name.append(index, index + 12);
        if (!ok(execute(req, out)) || !out.created) return;
        auto entry = out.key.id;
        auto library = u"Z:" + path.u16string();
        std::replace(library.begin(), library.end(), u'/', u'\\');
        if (!ok(seed(entry, u"LibraryPath", library)) || !ok(seed(entry, u"DisplayString", u"ntemu host resolver"))) return;
        req = {};
        req.op = Command::SetValue;
        req.key = entry;
        req.type = 3;
        req.name = u"ProviderId";
        req.data = {0x31,0x32,0x54,0x4e,0x54,0x4e,0x4d,0x45,0x80,0,0,0,0,0,0,1};
        if (!ok(execute(req, out))) return;
        req.type = 4;
        for (auto name : {u"Enabled", u"Version", u"SupportedNameSpace", u"StoresServiceClassInfo"}) {
            req.name = name;
            req.data = {1,0,0,0};
            if (req.name == u"SupportedNameSpace") req.data[0] = 12;
            if (req.name == u"StoresServiceClassInfo") req.data[0] = 0;
            if (!ok(execute(req, out))) return;
        }
        namespace_catalog = key;
    }

    NTSTATUS boot() {
        register_resolver();
        // RtlGetPersistedStateLocation falls back to the supplied location
        // on NAME_NOT_FOUND but not PATH_NOT_FOUND. Provide empty parents,
        // never a redirection or process-specific connection settings.
        constexpr NameView redirection = u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\StateSeparation\\RedirectionMap";
        const auto& connections = user_connections();
        for (NameView path : {redirection, machine_connections, NameView(connections)}) {
            Request profile;
            profile.op = Command::Create;
            Reply opened;
            profile.name = path.substr(0, path.rfind(u'\\'));
            if (ok(execute(profile, opened))) {
                profile.name = path;
                execute(profile, opened);
            }
        }
        Request req;
        req.name = u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName";
        Reply out;
        std::error_code error;
        auto dir = std::filesystem::read_symlink("/proc/self/exe", error).parent_path();
        if (!error) for (auto name : {"ntdigest.dll"}) {
            auto dll = dir / name;
            if (!std::filesystem::is_regular_file(dll, error)) continue;
            if (!user_providers.empty()) user_providers += u',';
            user_providers += u"Z:" + dll.u16string();
        }
        if (!user_providers.empty()) {
            std::replace(user_providers.begin(), user_providers.end(), u'/', u'\\');
            Request providers;
            providers.name = u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\SecurityProviders";
            if (ok(execute(providers, out))) security_providers = out.key.id;
        }
        auto status = execute(req, out);
        if (status == st::OBJECT_NAME_NOT_FOUND) {
            req.op = Command::Create;
            status = execute(req, out);
        }
        if (ok(status)) status = seed(out.key.id, u"ComputerName", u"NTEMU");
        if (!ok(status) && status != st::OBJECT_PATH_NOT_FOUND) return status;
        req.op = Command::Open;
        req.name = u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Tcpip\\Parameters";
        status = execute(req, out);
        if (status == st::OBJECT_NAME_NOT_FOUND || status == st::OBJECT_PATH_NOT_FOUND) return st::SUCCESS;
        if (!ok(status)) return status;
        status = seed(out.key.id, u"Hostname", u"NTEMU");
        if (!ok(status)) return status;
        status = seed(out.key.id, u"Domain", u"");
        if (!ok(status)) return status;

        // Match NSI's synthetic adapter GUIDs. Keep host settings ephemeral
        // and leave any static NameServer or guest DHCP override intact.
        std::u16string servers;
        for (auto& server : name_servers()) {
            if (!servers.empty()) servers += u' ';
            servers.append(server.text.begin(), server.text.end());
        }
        if (servers.empty()) return st::SUCCESS;
        req.name += u"\\Interfaces";
        status = execute(req, out);
        if (status == st::OBJECT_NAME_NOT_FOUND) return st::SUCCESS;
        if (!ok(status)) return status;
        auto interfaces = std::unique_ptr<struct if_nameindex, decltype(&if_freenameindex)>(
            if_nameindex(), if_freenameindex);
        if (!interfaces) return st::SUCCESS;
        const auto prefix = req.name + u"\\";
        req.op = Command::Create;
        req.options = kCreateVolatile;
        for (auto* it = interfaces.get(); it->if_index; ++it) {
            char guid[39];
            std::snprintf(guid, sizeof(guid), "{%08X-4E54-454D-8000-000000000001}", it->if_index);
            req.name = prefix;
            req.name.append(guid, guid + sizeof(guid) - 1);
            status = execute(req, out);
            if (!ok(status)) return status;
            if (!out.created) continue;
            status = seed(out.key.id, u"DhcpNameServer", servers);
            if (!ok(status)) return status;
        }
        return st::SUCCESS;
    }
};

Manager::Manager() = default;
Manager::~Manager() = default;

NTSTATUS Manager::init(const std::string& root, const std::string& storage) {
    if (state_) return st::INVALID_PARAMETER;
    auto state = std::make_unique<State>();
    auto& tree = state->tree;
    auto status = tree.init(root);
    if (!ok(status)) return status;
    status = state->store.open(storage, tree.identity,
        [&](std::span<const u8> bytes, bool snapshot) -> NTSTATUS {
            if (snapshot && bytes.empty()) return st::SUCCESS;
            Batch batch;
            auto result = decode_overlay(bytes, batch);
            if (!ok(result) || batch.next < tree.next()) return st::REGISTRY_CORRUPT;
            tree.apply(batch);
            return st::SUCCESS;
        }, [&](std::span<const u8> saved) { return tree.matches_identity(saved); });
    if (!ok(status)) return status;
    status = state->boot();
    if (ok(status)) state_ = std::move(state);
    return status;
}

NTSTATUS Manager::execute(const Request& req, Reply& out, int event) {
    if (!state_) return st::INVALID_PARAMETER;
    return state_->execute(req, out, event);
}

}  // namespace nt::cm
