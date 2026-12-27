#include "object.hpp"

#include <unistd.h>

#include <algorithm>

#include "syscall.hpp"

namespace nt {

Object::~Object() {
    if (sync_fd >= 0) ::close(sync_fd);
}

Thread::~Thread() {
    if (alert_fd >= 0) ::close(alert_fd);
}

void Thread::close_alerts() {
    std::lock_guard lk(alert_mu);
    exited = true;
    apcs.clear();
    if (alert_fd >= 0) ::close(alert_fd);
    alert_fd = -1;
}

HandleTable& handles() { return process().handles; }

const char* type_name(ObjType t) {
    static const char* names[] = {"File", "Directory", "SymbolicLink", "Section", "Event", "Mutant",
                                  "Semaphore", "Timer", "Key", "Process", "Thread", "Token",
                                  "IoCompletion", "Port", "Pipe", "Other", "WaitCompletionPacket", "TpWorkerFactory"};
    return names[static_cast<int>(t)];
}

File::~File() {
    if (fd >= 0 && owns_fd) ::close(fd);
    if (local_close_fd >= 0) ::close(local_close_fd);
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
    return (static_cast<u64>(idx) + 1) * 4;
}

bool HandleTable::insert_at(u64 handle, std::shared_ptr<Object> obj, u32 access, u32 attributes) {
    handle &= ~3ull;
    if (!handle || handle > 0xFFFFFFFFull) return false;
    std::lock_guard lk(mu_);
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
    for (size_t i = 0; i < entries_.size(); ++i)
        if (entries_[i].obj) out.emplace_back((i + 1) * 4, entries_[i]);
    return out;
}

std::shared_ptr<Object> HandleTable::get(u64 handle) {
    HandleEntry e;
    return entry(handle, e) ? e.obj : nullptr;
}

bool HandleTable::entry(u64 handle, HandleEntry& out) {
    handle &= ~3ull;
    if (!handle || handle > 0xFFFFFFFFull) return false;
    std::lock_guard lk(mu_);
    u64 idx = handle / 4 - 1;
    if (idx >= entries_.size() || !entries_[idx].obj) return false;
    out = entries_[idx];
    return true;
}

NTSTATUS HandleTable::set_flags(u64 handle, bool inherit, bool protect) {
    std::lock_guard lk(mu_);
    u64 idx = handle / 4 - 1;
    if (idx >= entries_.size() || !entries_[idx].obj) return st::INVALID_HANDLE;
    auto& flags = entries_[idx].attributes;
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
        u64 idx = handle / 4 - 1;
        if (idx >= entries_.size() || !entries_[idx].obj) return st::INVALID_HANDLE;
        if (entries_[idx].attributes & 1) return 0xc0000235; // STATUS_HANDLE_NOT_CLOSABLE
        server_obj = entries_[idx].obj->server_obj;
        dropped = std::move(entries_[idx].obj);
        entries_[idx] = {};
        free_.push_back(static_cast<u32>(idx));
        if (dropped->type == ObjType::File)
            last_file = std::none_of(entries_.begin(), entries_.end(), [&](const auto& e) { return e.obj == dropped; });
    }
    if (last_file) static_cast<File&>(*dropped).close_io();
    return st::SUCCESS;
}

size_t HandleTable::size() {
    std::lock_guard lk(mu_);
    size_t n = 0;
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
