#include "object.hpp"

#include <sys/mman.h>

#include <algorithm>

#include "console.hpp"
#include "kernel_client.hpp"
#include "ntsync.hpp"
#include "syscall.hpp"

namespace nt {

HandleTable& handles() { return process().handles; }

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
    if (auto page = epoch_.load()) ::munmap(const_cast<u64*>(page), 4096);
}

bool HandleTable::range_unlocked(u64 id) const {
    auto page = epoch_.load(std::memory_order_acquire);
    return page && __atomic_load_n(page + proto::unlocked_slot(id), __ATOMIC_ACQUIRE) == id;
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
    auto page = epoch_.load(std::memory_order_relaxed);
    if (!page) {
        page = client().map_handle_epoch();
        epoch_.store(page, std::memory_order_release);
    }
    u64 epoch = page ? __atomic_load_n(page, __ATOMIC_ACQUIRE) : 0;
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
    bool last_factory = false;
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
        if (dropped->type == ObjType::Port)
            last_port = std::none_of(entries_.begin(), entries_.end(), [&](const auto& item) { return item.obj == dropped; });
        if (dropped->type == ObjType::File || dropped->type == ObjType::WorkerFactory) {
            bool last = std::none_of(entries_.begin(), entries_.end(), [&](const auto& item) { return item.obj == dropped; }) &&
                        std::none_of(remote_.begin(), remote_.end(), [&](const auto& item) { return item.second.obj == dropped; });
            last_file = last && dropped->type == ObjType::File;
            last_factory = last && dropped->type == ObjType::WorkerFactory;
        }
    }
    if (last_port) ipc_cleanup(server_obj);
    if (last_factory) close_worker_factory(*dropped);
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

}  // namespace nt
