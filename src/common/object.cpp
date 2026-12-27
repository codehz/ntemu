#include "object.hpp"

#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>

#include "syscall.hpp"
#include "kernel_client.hpp"
#include "ntsync.hpp"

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
                                  "RegistryTransaction"};
    return names[static_cast<int>(t)];
}

File::~File() {
    if (fd >= 0 && owns_fd) ::close(fd);
    if (local_close_fd >= 0) ::close(local_close_fd);
}

bool transferable(const Object& obj) {
    return obj.server_obj && (is_registry_object(obj.type) || is_transferable_sync(obj.type) ||
        (obj.type == ObjType::File && static_cast<const File&>(obj).dev == File::Dev::Pipe));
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
    if (transferable(*entry.obj)) client().publish_handle(handle, entry.obj->server_obj, access);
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
    if (transferable(*entries_[idx].obj)) client().publish_handle(handle, entries_[idx].obj->server_obj, access);
    return true;
}


std::vector<std::pair<u64, HandleEntry>> HandleTable::snapshot() {
    std::lock_guard lk(mu_);
    std::vector<std::pair<u64, HandleEntry>> out;
    for (size_t i = 0; i < entries_.size(); ++i)
        if (entries_[i].obj) out.emplace_back((i + 1) * 4, entries_[i]);
    out.insert(out.end(), remote_.begin(), remote_.end());
    return out;
}

std::shared_ptr<Object> HandleTable::get(u64 handle) {
    HandleEntry e;
    return entry(handle, e) ? e.obj : nullptr;
}

HandleEntry* HandleTable::lookup_locked(u64 handle) {
    if (handle < kRemoteHandleBase) {
        u64 idx = handle / 4 - 1;
        return idx < entries_.size() && entries_[idx].obj ? &entries_[idx] : nullptr;
    }
    if (handle >= 0x80000000) return nullptr;
    auto it = remote_.find(handle);
    if (it != remote_.end()) return &it->second;

    // The transfer acquired the target reference; materialize it on first use.
    InheritedHandle info;
    if (!ok(client().lookup_handle(handle, info))) return nullptr;
    auto di = client().describe_object(info.objid);
    if (!ok(di.status)) return nullptr;
    auto type = static_cast<ObjType>(di.type);
    if (is_registry_object(type)) {
        std::shared_ptr<Object> key;
        if (type == ObjType::Key) key = std::make_shared<Key>();
        else key = std::make_shared<Object>(type);
        key->server_obj = info.objid;
        return &remote_.emplace(handle, HandleEntry{std::move(key), info.access, info.attributes}).first->second;
    }
    if (is_transferable_sync(type)) {
        std::shared_ptr<Object> obj;
        if (type == ObjType::Semaphore) obj = std::make_shared<Semaphore>();
        else obj = std::make_shared<Object>(type);
        obj->server_obj = info.objid;
        if (!ok(client().get_sync_fd(info.objid, obj->sync_fd))) return nullptr;
        return &remote_.emplace(handle, HandleEntry{std::move(obj), info.access, info.attributes}).first->second;
    }
    if (di.fd < 0) return nullptr;
    auto f = std::make_shared<File>();
    f->server_obj = info.objid;
    f->fd = di.fd;
    f->owns_fd = true;
    f->dev = File::Dev::Pipe;
    f->pipe_name = di.u1;
    f->nt_path = di.u1;
    f->pipe_server_end = di.v[0] == 0;
    f->pipe_message = di.v[3];
    f->pipe_read_message = di.v[4];
    f->options = static_cast<u32>(di.v[2]);
    f->access = info.access;
    if (!(f->options & 0x30)) f->sync_fd = ntsync::create_event(ntsync_device_fd(), true, true);
    return &remote_.emplace(handle, HandleEntry{std::move(f), info.access, info.attributes}).first->second;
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
    flags = (flags & ~3u) | (inherit ? OBJ_INHERIT : 0) | (protect ? 1 : 0);
    return st::SUCCESS;
}

NTSTATUS HandleTable::close(u64 handle, u64& server_obj) {
    std::shared_ptr<Object> dropped;
    bool last_file = false;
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
        if (transferable(*e->obj)) client().publish_handle(handle, 0, 0);
        dropped = std::move(e->obj);
        if (handle >= kRemoteHandleBase) remote_.erase(handle);
        else {
            *e = {};
            free_.push_back(static_cast<u32>(handle / 4 - 1));
        }
        if (dropped->type == ObjType::File)
            last_file = std::none_of(entries_.begin(), entries_.end(), [&](const auto& item) { return item.obj == dropped; }) &&
                        std::none_of(remote_.begin(), remote_.end(), [&](const auto& item) { return item.second.obj == dropped; });
    }
    if (last_file) {
        // File users can still hold references after lookup. Close admission
        // before draining, without nesting the table lock with File::mu.
        auto& file = static_cast<File&>(*dropped);
        {
            std::lock_guard lk(file.mu);
            file.locally_closed = true;
        }
        file.close_io();
    }
    return st::SUCCESS;
}

size_t HandleTable::size() {
    std::lock_guard lk(mu_);
    size_t n = remote_.size();
    for (auto& e : entries_)
        if (e.obj) ++n;
    return n;
}
std::shared_ptr<Object> Namespace::lookup(const std::u16string& path) {
    std::lock_guard lk(mu_);
    auto key = upcase(path);
    if (auto p = permanent_.find(key); p != permanent_.end()) return p->second;
    auto it = names_.find(key);
    if (it == names_.end()) return nullptr;
    auto o = it->second.lock();
    if (!o) names_.erase(it);
    return o;
}

bool Namespace::insert(const std::u16string& path, std::shared_ptr<Object> obj, std::shared_ptr<Object>& existing) {
    std::lock_guard lk(mu_);
    auto key = upcase(path);
    if (auto p = permanent_.find(key); p != permanent_.end()) {
        existing = p->second;
        return false;
    }
    auto it = names_.find(key);
    if (it != names_.end()) {
        if (auto o = it->second.lock()) {
            existing = o;
            return false;
        }
    }
    obj->name = path;
    if (obj->type == ObjType::Directory || obj->type == ObjType::SymbolicLink)
        permanent_[key] = obj;
    else
        names_[key] = obj;
    return true;
}

void Namespace::remove(const std::u16string& path, Object* obj) {
    std::lock_guard lk(mu_);
    auto key = upcase(path);
    auto it = names_.find(key);
    if (it != names_.end() && it->second.lock().get() == obj) names_.erase(it);
}

std::vector<std::pair<std::u16string, std::shared_ptr<Object>>> Namespace::list(const std::u16string& dir) {
    std::lock_guard lk(mu_);
    std::vector<std::pair<std::u16string, std::shared_ptr<Object>>> out;
    auto prefix = upcase(dir);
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
