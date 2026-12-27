#include "cm_manager.hpp"
#include "overlay_codec.hpp"
#include "store.hpp"

#include <cerrno>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>

namespace nt::cm {

struct Manager::State {
    Tree tree;
    Store store;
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

    NTSTATUS execute(const Request& req, Reply& out, int event = -1) {
        out = {};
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
        case Command::SetValue:
        case Command::DeleteValue:
        case Command::Delete:
        case Command::Rename:
        case Command::Create: break;
        default: return tree.read(req, out);
        }

        Batch batch;
        auto status = tree.prepare(req, batch, out);
        if (!ok(status)) return status;
        if (!batch.changes.empty()) {
            // Compact before committing so a checkpoint error never reports a
            // failed mutation that has already become visible.
            if (store.needs_checkpoint()) {
                status = store.checkpoint(encode_overlay(tree.state(), tree.next()));
                if (!ok(status)) return status;
            }
            for (const auto& [id, delta] : batch.changes) {
                if (delta.transient || (id >> 62) == 2) continue;
                status = store.append(encode_overlay(batch.changes, batch.next));
                if (!ok(status)) return status;
                break;
            }
            auto target = batch.notify;
            auto mask = batch.mask;
            tree.apply(batch);
            notify(target, mask, req.op == Command::Delete ? req.key : 0);
        }
        if (req.op == Command::Create || req.op == Command::Rename) {
            Request query;
            query.op = Command::QueryKey;
            query.key = req.op == Command::Create ? out.key.id : req.key;
            bool created = out.created;
            out.key = {};
            status = tree.read(query, out);
            out.created = created;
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

    NTSTATUS boot() {
        Request req;
        req.name = u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName";
        Reply out;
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
        return seed(out.key.id, u"Domain", u"");
    }
};

Manager::Manager() = default;
Manager::~Manager() = default;

NTSTATUS Manager::init(const std::string& root) {
    if (state_) return st::INVALID_PARAMETER;
    auto state = std::make_unique<State>();
    auto& tree = state->tree;
    auto status = tree.init(root);
    if (!ok(status)) return status;
    status = state->store.open(root + "/.ntemu/registry", tree.identity,
        [&](std::span<const u8> bytes, bool snapshot) -> NTSTATUS {
            if (snapshot && bytes.empty()) return st::SUCCESS;
            Batch batch;
            auto result = decode_overlay(bytes, batch);
            if (!ok(result) || batch.next < tree.next()) return st::REGISTRY_CORRUPT;
            tree.apply(batch);
            return st::SUCCESS;
        });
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
