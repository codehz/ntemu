#include "object.hpp"

#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>

#include "syscall.hpp"
#include "kernel_client.hpp"
#include "ntsync.hpp"
#include "console.hpp"

namespace nt {

Object::~Object() {
    if (sync_fd >= 0) ::close(sync_fd);
}

Thread::~Thread() {
    if (alert_fd >= 0) ::close(alert_fd);
    if (stop_fd >= 0) ::close(stop_fd);
    if (suspend_gate) ::munmap(suspend_gate, 0x1000);
}

void Thread::close_alerts() {
    std::lock_guard lk(alert_mu);
    exited = true;
    apcs.clear();
    // A concurrent wait may still be using these descriptors. Wake it, and
    // let the thread object's final reference close the descriptors.
    if (alert_fd >= 0) ntsync::event_set(alert_fd);
    if (stop_fd >= 0) ntsync::event_set(stop_fd);
    address_cv.notify_all();
}

HandleTable& handles() { return process().handles; }

const char* type_name(ObjType t) {
    static const char* names[] = {"File", "Directory", "SymbolicLink", "Section", "Event", "Mutant",
                                  "Semaphore", "Timer", "Key", "Process", "Thread", "Token",
                                  "IoCompletion", "Port", "Pipe", "Other", "WaitCompletionPacket", "TpWorkerFactory",
                                  "RegistryTransaction", "Job", "WindowStation", "Desktop"};
    return names[static_cast<int>(t)];
}

File::~File() {
    if (fd >= 0 && owns_fd) ::close(fd);
    if (local_close_fd >= 0) ::close(local_close_fd);
}

// SCM_RIGHTS preserves the open file description, including its current offset.
i64 File::pos() const {
    return dev == Dev::Disk && !directory ? ::lseek(fd, 0, SEEK_CUR) : 0;
}

bool File::set_pos(i64 p) {
    return dev == Dev::Disk && !directory && ::lseek(fd, p, SEEK_SET) >= 0;
}

bool transferable(const Object& obj) {
    return obj.server_obj && transferable_type(obj.type);
}

u64 HandleTable::insert(std::shared_ptr<Object> obj, u32 access, u32 attributes) {
    std::lock_guard lk(mu_);
    u32 idx;
    if (!free_.empty()) {
        idx = free_.back();
        free_.pop_back();
    } else {
        idx = static_cast<u32>(entries_.size());
        entries_.emplace_back();
    }
    entries_[idx] = HandleEntry{std::move(obj), access, attributes};
    u64 handle = (static_cast<u64>(idx) + 1) * 4;
    auto& entry = entries_[idx];
    if (transferable(*entry.obj) && !ok(client().publish_handle(handle, entry.obj->server_obj, access, attributes))) {
        client().release_object(entry.obj->server_obj);
        entry = {};
        free_.push_back(idx);
        return 0;
    }
    return handle;
}

bool HandleTable::insert_at(u64 handle, std::shared_ptr<Object> obj, u32 access, u32 attributes) {
    handle &= ~3ull;
    if (!handle || handle > 0xFFFFFFFFull) return false;
    std::lock_guard lk(mu_);
    if (handle >= kRemoteHandleBase)
        return remote_.emplace(handle, HandleEntry{std::move(obj), access, attributes}).second;
    u64 idx = handle / 4 - 1;
    while (entries_.size() <= idx) {
        free_.push_back(static_cast<u32>(entries_.size()));
        entries_.emplace_back();
    }
    if (entries_[idx].obj) return false;
    free_.erase(std::remove(free_.begin(), free_.end(), static_cast<u32>(idx)), free_.end());
    entries_[idx] = HandleEntry{std::move(obj), access, attributes};
    return true;
}


std::vector<std::pair<u64, HandleEntry>> HandleTable::snapshot() {
    std::lock_guard lk(mu_);
    std::vector<std::pair<u64, HandleEntry>> out;
    auto live = client().list_transfers();
    for (auto h : live)
        if (h >= kRemoteHandleBase && !remote_.contains(h)) lookup_locked(h);
    auto visible = [&](u64 h, const HandleEntry& e) {
        return !transferable(*e.obj) || std::binary_search(live.begin(), live.end(), h);
    };
    for (size_t i = 0; i < entries_.size(); ++i)
        if (entries_[i].obj && visible((i + 1) * 4, entries_[i])) out.emplace_back((i + 1) * 4, entries_[i]);
    for (auto& [h, e] : remote_)
        if (visible(h, e)) out.emplace_back(h, e);
    return out;
}

std::shared_ptr<Object> HandleTable::get(u64 handle) {
    HandleEntry e;
    return entry(handle, e) ? e.obj : nullptr;
}

HandleTable::~HandleTable() {
    if (epoch_) ::munmap(const_cast<u64*>(epoch_), 4096);
}

HandleEntry* HandleTable::lookup_locked(u64 handle) {
    if (!handle || handle >= 0x80000000) return nullptr;
    bool remote = handle >= kRemoteHandleBase;
    auto idx = handle / 4 - 1;
    HandleEntry* cached = nullptr;
    if (!remote) {
        if (idx >= entries_.size() || !entries_[idx].obj) return nullptr;
        cached = &entries_[idx];
    } else if (auto it = remote_.find(handle); it != remote_.end()) cached = &it->second;
    if (cached && !transferable(*cached->obj)) return cached;
    // Only a server-side move can revoke a slot outside mu_. Sample before
    // validation: a move racing the reply must invalidate the next hit too.
    if (!epoch_) epoch_ = client().map_handle_epoch();
    u64 epoch = epoch_ ? __atomic_load_n(epoch_, __ATOMIC_ACQUIRE) : 0;
    if (cached && epoch && cached->validated_epoch == epoch) return cached;
    InheritedHandle info;
    if (!ok(client().lookup_handle(handle, info)) || (cached && cached->obj->server_obj != info.objid)) {
        // A remote move already released this reference. Never release it twice.
        if (cached) {
            if (cached->wait) {
                std::lock_guard guard(cached->wait->mu);
                cached->wait->closed = true;
                if (cached->wait->sync_fd >= 0) ntsync::event_set(cached->wait->sync_fd);
            }
            if (remote) remote_.erase(handle);
            else {
                *cached = {};
                free_.push_back(static_cast<u32>(idx));
            }
        }
        return nullptr;
    }
    if (cached) {
        cached->validated_epoch = epoch;
        return cached;
    }
    auto obj = import_object(info);
    // Commit a staged copy only after successful import. Update also checks
    // that a concurrent move did not revoke the source during import.
    if (!obj || !ok(client().publish_handle(handle, info.objid, info.access, info.attributes, true))) return nullptr;
    auto& entry = remote_[handle];
    entry = HandleEntry{std::move(obj), info.access, info.attributes};
    entry.validated_epoch = epoch;
    return &entry;
}

bool HandleTable::entry(u64 handle, HandleEntry& out) {
    handle &= ~3ull;
    if (!handle || handle > 0xFFFFFFFFull) return false;
    std::lock_guard lk(mu_);
    auto e = lookup_locked(handle);
    if (!e) return false;
    out = *e;
    return true;
}

NTSTATUS HandleTable::completion_entry(u64 handle, HandleEntry& out) {
    if (!handle || handle > 0xFFFFFFFFull) return st::INVALID_HANDLE;
    std::lock_guard lk(mu_);
    auto e = lookup_locked(handle & ~3ull);
    if (!e) return st::INVALID_HANDLE;
    if (e->obj->type != ObjType::IoCompletion) return st::OBJECT_TYPE_MISMATCH;
    if (!e->wait) e->wait = std::make_shared<CompletionWait>();
    out = *e;
    return st::SUCCESS;
}

NTSTATUS HandleTable::set_flags(u64 handle, bool inherit, bool protect) {
    std::lock_guard lk(mu_);
    auto e = lookup_locked(handle & ~3ull);
    if (!e) return st::INVALID_HANDLE;
    auto& flags = e->attributes;
    u32 updated = (flags & ~3u) | (inherit ? OBJ_INHERIT : 0) | (protect ? 1 : 0);
    if (transferable(*e->obj)) {
        auto s = client().publish_handle(handle & ~3ull, e->obj->server_obj, e->access, updated, true);
        if (!ok(s)) return s;
    }
    flags = updated;
    return st::SUCCESS;
}

void ipc_cleanup(u64 port_id);

NTSTATUS HandleTable::close(u64 handle, u64& server_obj) {
    std::shared_ptr<Object> dropped;
    bool last_file = false;
    bool last_port = false;
    {
        std::lock_guard lk(mu_);
        handle &= ~3ull;
        if (!handle || handle > 0xFFFFFFFFull) return st::INVALID_HANDLE;
        auto e = lookup_locked(handle);
        if (!e) return st::INVALID_HANDLE;
        if (e->attributes & 1) return 0xc0000235; // STATUS_HANDLE_NOT_CLOSABLE
        if (e->wait) {
            std::lock_guard guard(e->wait->mu);
            e->wait->closed = true;
            if (e->wait->sync_fd >= 0) ntsync::event_set(e->wait->sync_fd);
        }
        server_obj = e->obj->server_obj;
        if (transferable(*e->obj) && !ok(client().publish_handle(handle, 0, 0, 0))) {
            server_obj = 0;
            return st::INVALID_HANDLE;
        }
        dropped = std::move(e->obj);
        if (handle >= kRemoteHandleBase) remote_.erase(handle);
        else {
            *e = {};
            free_.push_back(static_cast<u32>(handle / 4 - 1));
        }
        if (dropped->type == ObjType::Port && !static_cast<Port&>(*dropped).csr)
            last_port = std::none_of(entries_.begin(), entries_.end(), [&](const auto& item) { return item.obj == dropped; });
        if (dropped->type == ObjType::File)
            last_file = std::none_of(entries_.begin(), entries_.end(), [&](const auto& item) { return item.obj == dropped; }) &&
                        std::none_of(remote_.begin(), remote_.end(), [&](const auto& item) { return item.second.obj == dropped; });
    }
    if (last_port) ipc_cleanup(server_obj);
    if (last_file) {
        // File users can still hold references after lookup. Close admission
        // before draining, without nesting the table lock with File::mu.
        auto& file = static_cast<File&>(*dropped);
        {
            std::lock_guard lk(file.mu);
            file.locally_closed = true;
        }
        if (file.dev == File::Dev::Console && file.con == static_cast<u8>(ConKind::Connect))
            console_close_connection(file);
        file.close_io();
    }
    return st::SUCCESS;
}

void HandleTable::local_counts(const std::shared_ptr<Object>& obj, u32& handles, u32& pointers) {
    std::lock_guard lk(mu_);
    handles = 0;
    for (const auto& e : entries_) handles += e.obj == obj;
    for (const auto& [h, e] : remote_) handles += e.obj == obj;
    // No snapshot copies: the caller's reference is the query pin.
    pointers = obj.use_count();
}

size_t HandleTable::size() {
    auto n = client().list_transfers().size();
    std::lock_guard lk(mu_);
    for (auto& e : entries_)
        if (e.obj && !transferable(*e.obj)) ++n;
    return n;
}
std::shared_ptr<Object> Namespace::exact(const std::u16string& path) {
    if (auto p = permanent_.find(path); p != permanent_.end()) return p->second;
    auto it = names_.find(path);
    return it == names_.end() ? nullptr : it->second.lock();
}

NTSTATUS Namespace::resolve(std::u16string& path, bool insensitive, bool follow_final, std::shared_ptr<Object>& found) {
    found.reset();
    if (path.empty()) return st::SUCCESS;
    std::lock_guard lk(mu_);
    for (unsigned hops = 0; hops <= 32; ++hops) {
        if (path.empty() || path.front() != u'\\') return st::OBJECT_PATH_SYNTAX_BAD;
        if (path.size() > 32767 || path.find(char16_t{}) != path.npos) return st::OBJECT_NAME_INVALID;
        if (path.size() == 1) {
            found = exact(path);
            return st::SUCCESS;
        }
        std::u16string prefix;
        for (size_t pos = 1;;) {
            size_t end = path.find(u'\\', pos);
            if (end == pos || pos == path.size()) return st::OBJECT_NAME_INVALID;
            prefix.append(path, pos - 1, end == path.npos ? end : end - pos + 1);
            auto obj = exact(prefix);
            if (!obj && insensitive) {
                // Only fold this component; earlier components already identify the parent.
                auto key = prefix.substr(0, pos) + upcase(prefix.substr(pos));
                auto it = folded_.find(key);
                if (it != folded_.end()) obj = exact(it->second.front());
            }
            if (obj) prefix = obj->name;
            if (obj && obj->type == ObjType::SymbolicLink && (follow_final || end != path.npos)) {
                auto target = static_cast<SymbolicLink&>(*obj).target;
                if (end != path.npos) target.append(path, target == u"\\" ? end + 1 : end);
                path = std::move(target);
                break;
            }
            if (end == path.npos) {
                found = std::move(obj);
                path = std::move(prefix);
                return st::SUCCESS;
            }
            if (!obj) return st::OBJECT_PATH_NOT_FOUND;
            if (obj->type != ObjType::Directory) return st::OBJECT_TYPE_MISMATCH;
            pos = end + 1;
        }
    }
    return 0xc0000280; // STATUS_REPARSE_POINT_NOT_RESOLVED
}

static std::u16string folded_leaf(const std::u16string& path) {
    auto pos = path.rfind(u'\\') + 1;
    return path.substr(0, pos) + upcase(path.substr(pos));
}

static std::u16string parent_path(const std::u16string& path) {
    return path.substr(0, std::max<size_t>(1, path.rfind(u'\\')));
}

bool Namespace::insert(const std::u16string& path, std::shared_ptr<Object> obj, std::shared_ptr<Object>& existing) {
    std::lock_guard lk(mu_);
    existing = exact(path);
    if (existing) return false;
    obj->name = path;
    if (obj->permanent) permanent_[path] = obj;
    else names_[path] = obj;
    folded_[folded_leaf(path)].push_back(path);
    if (path.size() > 1) ++children_[parent_path(path)];
    return true;
}

bool Namespace::populated(const std::u16string& path) {
    std::lock_guard lk(mu_);
    return children_.contains(path);
}

u64 Namespace::remove(const std::u16string& path, Object* obj) {
    std::lock_guard lk(mu_);
    auto it = names_.find(path);
    if (it == names_.end() || it->second.lock().get() != obj) return 0;
    names_.erase(it);
    auto group = folded_.find(folded_leaf(path));
    std::erase(group->second, path);
    if (group->second.empty()) folded_.erase(group);
    auto parent = children_.find(parent_path(path));
    if (--parent->second) return 0;
    auto dir = exact(parent->first);
    children_.erase(parent);
    return dir && !dir->permanent ? dir->server_obj : 0;
}

std::vector<std::pair<std::u16string, std::shared_ptr<Object>>> Namespace::list(const std::u16string& dir) {
    std::lock_guard lk(mu_);
    std::vector<std::pair<std::u16string, std::shared_ptr<Object>>> out;
    auto prefix = dir;
    if (prefix.empty() || prefix.back() != u'\\') prefix += u'\\';
    auto take = [&](const std::u16string& key, std::shared_ptr<Object> o) {
        if (!o || key.size() <= prefix.size() || key.compare(0, prefix.size(), prefix) != 0) return;
        if (key.find(u'\\', prefix.size()) != std::u16string::npos) return;
        out.emplace_back(o->name.substr(prefix.size()), o);
    };
    for (auto& [k, o] : permanent_) take(k, o);
    for (auto& [k, w] : names_) take(k, w.lock());
    return out;
}

}  // namespace nt
