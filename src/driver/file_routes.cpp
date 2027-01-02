#include "file_routes.hpp"
#include "condrv_host.hpp"
#include <cerrno>
#include <poll.h>

namespace nt::driver {
u64 FileRoutes::Entry::handle(u32 granted) {
    auto& h = handles[kernel().thread.process];
    if (!h) h = add_file(file, granted);
    return h;
}

void FileRoutes::Entry::release() {
    if (auto h = handles.extract(kernel().thread.process)) remove_handle(h.mapped());
}

NTSTATUS FileRoutes::create(FileIo& io, Device& device, std::u16string name, FileObject* related,
                            u32 disposition, u32 access, u16 share, std::span<u8> ea, u32 options) {
    if (related && related->device != &device) return st::INVALID_HANDLE;
    auto [it, inserted] = files_.try_emplace(io.work.id);
    if (!inserted) return st::OBJECT_NAME_COLLISION;
    auto& entry = it->second;
    entry.name = std::move(name);
    entry.owner = kernel().thread.process->pid;
    entry.access = access;
    return io.create(device, entry.file, entry.name, related, disposition, access, share, ea, options);
}

void FileRoutes::created(u64 id, NTSTATUS status) {
    auto it = files_.find(id);
    if (it == files_.end() || it->second.live) return;
    if (ok(status)) it->second.live = true;
    else files_.erase(it);
}

FileRoutes::Entry* FileRoutes::find(Device& device, u64 id) {
    auto it = files_.find(id);
    if (it == files_.end() || !it->second.live || it->second.file.device != &device) return nullptr;
    return &it->second;
}

NTSTATUS FileRoutes::close(Device& device, u64 id) {
    auto* entry = find(device, id);
    if (!entry) return st::INVALID_HANDLE;
    auto saved = kernel().thread;
    while (!entry->handles.empty()) {
        kernel().thread.process = entry->handles.begin()->first;
        entry->release();
    }
    kernel().thread = saved;
    close_file(entry->file);
    files_.erase(id);
    return st::SUCCESS;
}

void FileRoutes::release_process() {
    for (auto& [id, entry] : files_) entry.release();
}

void FileRoutes::clear() {
    // Reverse creation order releases relative opens before their parents.
    while (!files_.empty()) {
        auto& [id, entry] = *files_.rbegin();
        if (entry.live) close(*entry.file.device, id);
        else files_.erase(id);
    }
}

namespace {
using driver_io::Op;

// Default path for software drivers with flat I/O buffers. Pointer-bearing
// IOCTLs need a device adapter; never interpret external handles as pointers.
struct FileService {
    std::map<u64, Kernel::Process> processes;
    FileRoutes routes;
    std::map<u64, FileIo> pending;
    ConsoleChannels consoles;
    u64 last_id = 0;

    NTSTATUS submit(FileIo& io) {
        const auto& w = io.work;
        auto* device = kernel().device(w.device);
        if (!device || !w.process) return st::INVALID_HANDLE;
        auto& process = processes.try_emplace(w.process, w.process).first->second;
        kernel().thread = {&process, w.tid};
        auto* entry = routes.find(*device, w.file);
        if ((w.file || w.op != Op::Create) && (!entry || entry->owner != w.process)) return st::INVALID_HANDLE;
        if (w.op == Op::Create) {
            driver_io::Open open;
            auto in = io.buffers.input;
            if (in.size() < sizeof(open)) return st::INVALID_PARAMETER;
            std::memcpy(&open, in.data(), sizeof(open));
            in = in.subspan(sizeof(open));
            if (open.name_bytes % 2 || open.name_bytes > in.size() || open.share > 7 || open.disposition > 5)
                return st::INVALID_PARAMETER;
            std::u16string name(open.name_bytes / 2, 0);
            if (open.name_bytes) std::memcpy(name.data(), in.data(), open.name_bytes);
            if (name.find(u'\0') != name.npos) return st::OBJECT_NAME_INVALID;
            if ((device->flags & 8) && device->references) return st::ACCESS_DENIED;
            if (w.code & 0xff000000u) return st::INVALID_PARAMETER; // reserved for disposition
            return routes.create(io, *device, std::move(name), entry ? &entry->file : nullptr,
                                 open.disposition, open.access, open.share, in.subspan(open.name_bytes), w.code);
        }
        if (w.op == Op::Close) {
            // No outstanding IRP may retain this FILE_OBJECT or a related open.
            for (auto& [id, other] : pending)
                if (id != w.id && other.work.file == w.file) return st::DEVICE_BUSY;
            return routes.close(*device, w.file);
        }
        u32 required = w.op == Op::Read ? 1 : w.op == Op::Write ? 2 : (w.code >> 14) & 3;
        if (required & ~entry->access) return st::ACCESS_DENIED;
        return io.dispatch(entry->file);
    }

    bool drain(int socket) {
        // Dispatch and cancel callbacks can complete other IRPs synchronously.
        for (auto it = pending.begin(); it != pending.end();) {
            auto& io = it->second;
            if (!io.request->complete) { ++it; continue; }
            auto result = io.request->result;
            if (io.work.op == Op::Create) routes.created(io.work.id, result.Status);
            bool sent = socket < 0 || io.finish(socket, result.Status, result.Information);
            it = pending.erase(it);
            if (!sent) return false;
        }
        return true;
    }

    bool receive(int socket) {
        driver_io::Work w{};
        driver_io::Payload payload;
        if (!driver_io::receive_work(socket, w, payload) || w.op == Op::Stop) return false;
        if (w.op == Op::Attach) {
            consoles.attach(w, std::move(payload.fd));
            return true;
        }
        if (w.op == Op::Cancel) {
            auto it = pending.find(w.id);
            if (it != pending.end()) {
                kernel().thread = it->second.request->issuer;
                it->second.cancel();
            }
            return drain(socket);
        }
        if (w.id <= last_id) return false;
        last_id = w.id;
        auto& io = pending[w.id];
        io.work = w;
        if (!io.buffers.bind(w, std::move(payload))) {
            pending.erase(w.id);
            return false;
        }
        auto status = submit(io);
        if (!io.request) {
            bool sent = io.finish(socket, status, 0);
            pending.erase(w.id);
            if (!sent) return false;
        }
        return drain(socket);
    }

    ~FileService() {
        for (auto& [id, io] : pending) {
            kernel().thread = io.request->issuer;
            io.cancel();
        }
        drain(-1);
        require(pending.empty(), "outstanding file IRP on driver shutdown");
        kernel().thread = {&kernel().system, 4};
        routes.clear();
    }
};
} // namespace

void serve_files(int socket) {
    FileService service;
    std::vector<pollfd> fds;
    for (;;) {
        fds.clear();
        fds.push_back({socket, POLLIN, 0});
        service.consoles.append(fds);
        int n = ::poll(fds.data(), fds.size(), -1);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        // Consume the snapshot before Attach can add a channel or reuse a closed fd.
        service.consoles.dispatch(std::span(fds).subspan(1));
        if (fds.front().revents && !service.receive(socket)) break;
        kernel().thread = {&kernel().system, 4};
    }
}
} // namespace nt::driver
