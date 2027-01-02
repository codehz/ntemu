// One Runtime device namespace, one file table per isolated driver. Only the dispatcher
// touches this table. Every accepted IRP gets a private one-result socket:
// no blocking RPC while it pends, and EOF wakes waiters on driver loss.
#include "server_internal.hpp"
#include "driver_host.hpp"
#include <deque>
#include <filesystem>

namespace nt::server {
using DOp = driver_io::Op;
using driver_io::Work;

class DriverFiles;

class DriverManager {
    struct Entry {
        DriverFiles* owner;
        u64 local;
        std::shared_ptr<Object> object;
        std::shared_ptr<Object> global;
    };
    Server& server;
    std::deque<std::string> images;
    std::vector<std::unique_ptr<DriverFiles>> hosts;
    Clock::time_point deadline;
    bool started = false;
    std::map<std::u16string, Entry, std::less<>> names;
    std::map<u64, Entry*> devices;

    NTSTATUS publish(DriverFiles& host, u64 local, std::u16string path, std::shared_ptr<Object> obj);
    void remove(const Entry& entry);
public:
    explicit DriverManager(Server& s);
    ~DriverManager();
    bool boot();
    NTSTATUS update(DriverFiles& host, BufIn& in);
    void detach(DriverFiles& host);
    void disconnect(u64 pid);
    void lookup(Conn& c, BufIn& in);
    void request(Conn& c, BufIn& in, driver_io::Fd fd);
};

class DriverFiles final : public DriverHost {
    struct File {
        u64 pid, device, related;
        unsigned pins = 0;
        bool closing = false;
    };
    struct Job {
        Work work;
        driver_io::Fd result;
        u64 pin;
        bool cancelled = false;
    };
    struct Packet { Work work; driver_io::Payload payload; };
    Server& server;
    DriverManager& manager;
    std::map<u64, File> files;
    std::map<u64, Job> jobs;
    std::deque<Packet> queue;
    u64 next_id = 1;

    bool management(int socket) override {
        // One request in flight per driver. The driver can call us from
        // DriverEntry or an IRP callback, even while more IRPs are queued.
        ssize_t n;
        auto& buffer = server.recv_buffer;
        do n = ::recv(socket, buffer.data(), buffer.size(), MSG_DONTWAIT | MSG_TRUNC);
        while (n < 0 && errno == EINTR);
        if (n <= 0 || size_t(n) > buffer.size()) return false;
        BufIn in{std::span(buffer).first(n)};
        NTSTATUS status = manager.update(*this, in);
        do n = ::send(socket, &status, sizeof(status), MSG_DONTWAIT | MSG_NOSIGNAL);
        while (n < 0 && errno == EINTR);
        return n == sizeof(status);
    }

    bool registered() override { return true; }

    void lost() override {
        manager.detach(*this);
        queue.clear();
        jobs.clear();
        files.clear();
    }

    bool send_one(int socket) override {
        auto& p = queue.front();
        auto progress = driver_io::send_work(socket, p.work, p.payload.bytes, {}, p.payload.fd.value);
        if (progress == driver_io::Progress::Failed) return false;
        if (progress == driver_io::Progress::Done) queue.pop_front();
        return arm(!queue.empty());
    }

    void cancel(Job& job) {
        if (job.cancelled || job.work.op == DOp::Close) return;
        job.cancelled = true;
        auto w = job.work;
        w.op = DOp::Cancel;
        w.input_size = w.output_size = 0;
        queue.push_back({w, {}});
    }

    // A relative create's pin becomes a child reference on success. Do not
    // free RelatedFileObject until the driver's CLOSE on the child returns.
    void retire(u64 id) {
        auto it = files.find(id);
        auto& f = it->second;
        if (!f.closing || f.pins) return;
        Work w{next_id++, f.pid, id, 0, DOp::Close, 0, 0, 0, f.device};
        jobs.emplace(w.id, Job{w, {}, f.related});
        queue.push_back({w, {}});
        files.erase(it);
    }

    bool receive(driver_io::Completion completion) override {
        auto& r = completion.result;
        auto job = jobs.extract(r.id);
        if (!job) return false;
        auto& j = job.mapped();
        auto& w = j.work;
        if (w.output_size != r.output_size) return false;
        if (w.op == DOp::Close && !ok(r.status)) return false;
        bool delivered = !j.cancelled && j.result.value >= 0 &&
            driver_io::send_result(j.result.value, r, completion.output.bytes, completion.output.fd.value);
        if (w.op == DOp::Create && ok(r.status)) {
            files.emplace(w.id, File{w.process, w.device, w.file, 0, !delivered});
            if (!delivered) retire(w.id);
        } else if (j.pin) {
            --files.at(j.pin).pins;
            retire(j.pin);
        }
        return arm(!queue.empty());
    }

public:
    DriverFiles(Server& s, DriverManager& m) : DriverHost(s), server(s), manager(m) {}
    using DriverHost::start;
    using DriverHost::ready;

    void request(Conn& c, DOp op, u64 device, BufIn& in, driver_io::Fd fd) {
        if (!ready()) return server.reply_status(c, st::PIPE_DISCONNECTED);
        u64 file = in.r64();
        if (op == DOp::Cancel || op == DOp::Close) {
            if (!in.ok || in.at != in.n || fd.value >= 0) return server.reply_status(c, st::INVALID_PARAMETER);
            if (op == DOp::Cancel) {
                auto it = jobs.find(file);
                if (it == jobs.end() || it->second.work.process != c.pid || it->second.work.device != device)
                    return server.reply_status(c, st::NOT_FOUND);
                cancel(it->second);
            } else {
                auto it = files.find(file);
                if (it == files.end() || it->second.pid != c.pid || it->second.device != device || it->second.closing)
                    return server.reply_status(c, st::INVALID_HANDLE);
                it->second.closing = true;
                for (auto& [id, j] : jobs) if (j.work.file == file && j.work.op != DOp::Create) cancel(j);
                retire(file);
            }
            arm(!queue.empty());
            return server.reply_status(c, st::SUCCESS);
        }
        Work w{next_id++, c.pid, file, c.tid, op, in.r32(), in.r32(), in.r32(), device};
        if (!in.ok || op < DOp::Create || op > DOp::Control ||
            w.input_size > driver_io::MaxTransfer || w.output_size > driver_io::MaxTransfer ||
            (op == DOp::Read && w.input_size) || ((op == DOp::Write || op == DOp::Create) && w.output_size))
            return server.reply_status(c, st::INVALID_PARAMETER);
        auto it = files.find(file);
        if ((file || op != DOp::Create) && (it == files.end() || it->second.pid != c.pid ||
            it->second.device != device || it->second.closing)) return server.reply_status(c, st::INVALID_HANDLE);
        driver_io::Payload payload;
        payload.fd = std::move(fd);
        payload.bytes.assign(in.p + in.at, in.p + in.n);
        if (!payload.valid(w.input_size + w.output_size)) return server.reply_status(c, st::INVALID_PARAMETER);
        int ends[2];
        if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, ends))
            return server.reply_status(c, st::INSUFFICIENT_RESOURCES);
        driver_io::Fd client;
        client.value = ends[0];
        if (file) ++it->second.pins;
        jobs.emplace(w.id, Job{w, {}, file}).first->second.result.value = ends[1];
        queue.push_back({w, std::move(payload)});
        if (!arm(true)) return server.reply_status(c, st::PIPE_DISCONNECTED);
        BufOut out;
        out.w32(st::SUCCESS);
        out.w64(w.id);
        server.reply(c, out, client.value);
    }

    void disconnect(u64 pid) {
        for (auto& [id, job] : jobs) if (job.work.process == pid) cancel(job);
        for (auto it = files.begin(); it != files.end();) {
            auto& [id, f] = *it++;
            if (f.pid != pid) continue;
            f.closing = true;
            retire(id);
        }
        arm(!queue.empty());
    }
};

DriverManager::DriverManager(Server& s) : server(s) {
    if (auto single = std::getenv("NTEMU_NATIVE_DRIVER"); single && *single) images.emplace_back(single);
    if (auto list = std::getenv("NTEMU_NATIVE_DRIVERS")) {
        std::string_view paths(list);
        while (!paths.empty()) {
            auto end = paths.find(':');
            if (end) images.emplace_back(paths.substr(0, end));
            if (end == paths.npos) break;
            paths.remove_prefix(end + 1);
        }
    }
}

DriverManager::~DriverManager() {
    for (auto& [name, entry] : names) remove(entry);
}

bool DriverManager::boot() {
    // Start in configuration order, so name collisions are deterministic.
    // The dispatcher keeps pumping management calls until DriverEntry ends.
    if (started) return true;
    if (!hosts.empty()) {
        auto& host = *hosts.back();
        if (host.active() && !host.ready()) {
            if (Clock::now() < deadline) return false;
            std::fprintf(stderr, "[driver] initialization timed out\n");
            host.stop();
            detach(host);
        }
    }
    while (!images.empty()) {
        auto image = std::move(images.front());
        images.pop_front();
        if (image.front() != '/') {
            std::fprintf(stderr, "[driver] expected an absolute image path: %s\n", image.c_str());
            continue;
        }
        auto host = std::make_unique<DriverFiles>(server, *this);
        auto name = u"\\Driver\\" + std::filesystem::path(image).stem().u16string();
        auto status = publish(*host, 0, std::move(name), std::make_shared<Object>(ObjType::Driver));
        if (!ok(status) || !host->start(image.c_str())) {
            std::fprintf(stderr, "[driver] cannot start %s: %s\n", image.c_str(),
                         ok(status) ? std::strerror(errno) : "invalid or duplicate driver name");
            detach(*host);
            continue;
        }
        hosts.push_back(std::move(host));
        deadline = Clock::now() + std::chrono::seconds(5);
        return false;
    }
    started = true;
    return true;
}

NTSTATUS DriverManager::publish(DriverFiles& host, u64 local, std::u16string path, std::shared_ptr<Object> obj) {
    path = driver_io::normalize_name(std::move(path));
    auto key = driver_io::name_key(path);
    if (!driver_io::valid_name(path)) return st::OBJECT_NAME_INVALID;
    if (names.contains(key)) return st::OBJECT_NAME_COLLISION;
    if (key.starts_with(u"\\DEVICE\\")) path.replace(0, 8, u"\\Device\\");
    else if (!key.starts_with(u"\\??\\") && obj->type != ObjType::Driver) return st::OBJECT_PATH_NOT_FOUND;

    // Keep NT link handles valid after unlink, but immediately revoke their
    // directory entries. The Runtime object ID never names a second device.
    auto insert = [&](const std::u16string& name, const std::shared_ptr<Object>& value) {
        std::shared_ptr<Object> old;
        auto candidate = name;
        server.k.ns().resolve(candidate, true, false, old);
        if (old || !server.k.ns().insert(name, value, old)) return false;
        server.ss.pin(server.ss.add_object(value));
        return true;
    };
    if (!insert(path, obj)) return st::OBJECT_NAME_COLLISION;
    auto& entry = names.emplace(key, Entry{&host, local, std::move(obj), {}}).first->second;
    if (key.starts_with(u"\\??\\") && entry.object->type == ObjType::SymbolicLink) {
        auto mirror = std::make_shared<SymbolicLink>(static_cast<SymbolicLink&>(*entry.object).target);
        if (!insert(u"\\GLOBAL??\\" + path.substr(4), mirror)) {
            remove(entry);
            names.erase(key);
            return st::OBJECT_NAME_COLLISION;
        }
        entry.global = std::move(mirror);
    }
    if (local) devices.emplace(entry.object->server_obj, &entry);
    return st::SUCCESS;
}

void DriverManager::remove(const Entry& entry) {
    if (entry.local) devices.erase(entry.object->server_obj);
    for (auto* obj : {entry.object.get(), entry.global.get()}) {
        if (!obj) continue;
        server.k.ns().remove(obj->name, obj);
        server.ss.unpin(obj->server_obj);
    }
}

NTSTATUS DriverManager::update(DriverFiles& host, BufIn& in) {
    using driver_io::NameOp;
    auto op = static_cast<NameOp>(in.r32());
    u64 local = in.r64();
    auto path = in.rstr();
    auto target = in.rstr();
    if (!in.ok || in.at != in.n || op > NameOp::DeleteLink ||
        (op <= NameOp::DeleteDevice) != bool(local)) return st::INVALID_PARAMETER;
    if (op == NameOp::CreateDevice)
        return publish(host, local, std::move(path), std::make_shared<Object>(ObjType::Device));
    if (op == NameOp::CreateLink) {
        if (!driver_io::valid_name(target)) return st::OBJECT_NAME_INVALID;
        return publish(host, 0, std::move(path), std::make_shared<SymbolicLink>(std::move(target)));
    }
    auto it = names.find(driver_io::name_key(std::move(path)));
    if (it == names.end()) return st::OBJECT_NAME_NOT_FOUND;
    auto& entry = it->second;
    if (entry.owner != &host || entry.local != local || entry.object->type == ObjType::Driver)
        return st::ACCESS_DENIED;
    remove(entry);
    names.erase(it);
    return st::SUCCESS;
}

void DriverManager::detach(DriverFiles& host) {
    std::erase_if(names, [&](auto& item) {
        if (item.second.owner != &host) return false;
        remove(item.second);
        return true;
    });
}

void DriverManager::disconnect(u64 pid) {
    for (auto& host : hosts) if (host->active()) host->disconnect(pid);
}

void DriverManager::lookup(Conn& c, BufIn& in) {
    auto path = in.rstr();
    if (!in.ok || in.at != in.n || path.find(u'\0') != path.npos)
        return server.reply_status(c, st::OBJECT_NAME_INVALID);
    for (unsigned hops = 0; hops <= 32; ++hops) {
        path = driver_io::normalize_name(std::move(path));
        auto key = driver_io::name_key(path);
        // Only component boundaries may terminate the matched name.
        std::u16string_view prefix(key);
        auto it = names.end();
        while (!prefix.empty()) {
            it = names.find(prefix);
            if (it != names.end()) break;
            auto slash = prefix.rfind(u'\\');
            if (slash == prefix.npos) break;
            prefix = prefix.substr(0, slash);
        }
        if (it == names.end()) return server.reply_status(c, st::OBJECT_NAME_NOT_FOUND);
        auto& entry = it->second;
        if (!entry.owner->ready()) return server.reply_status(c, st::DEVICE_NOT_READY);
        auto& obj = *entry.object;
        path.erase(0, prefix.size());
        if (obj.type == ObjType::SymbolicLink) {
            path.insert(0, static_cast<SymbolicLink&>(obj).target);
            if (path.size() > 32767) return server.reply_status(c, st::NAME_TOO_LONG);
            continue;
        }
        if (obj.type != ObjType::Device) return server.reply_status(c, st::OBJECT_TYPE_MISMATCH);
        if (16 + path.size() * 2 > proto::kMaxPayload) return server.reply_status(c, st::NAME_TOO_LONG);
        BufOut out;
        out.w32(st::SUCCESS);
        out.w64(obj.server_obj);
        out.wstr(path);
        return server.reply(c, out);
    }
    server.reply_status(c, 0xc0000280); // STATUS_REPARSE_POINT_NOT_RESOLVED
}

void DriverManager::request(Conn& c, BufIn& in, driver_io::Fd fd) {
    auto op = static_cast<DOp>(in.r32());
    auto it = devices.find(in.r64());
    if (it == devices.end()) return server.reply_status(c, st::PIPE_DISCONNECTED);
    auto& route = *it->second;
    route.owner->request(c, op, route.local, in, std::move(fd));
}

bool Server::boot_drivers() {
    if (!drivers) drivers = std::make_shared<DriverManager>(*this);
    return drivers->boot();
}

void Server::handle_driver(Conn& c, Op op, BufIn& in, int fd) {
    driver_io::Fd input;
    input.value = fd;
    auto ps = ss.procs.find(c.pid);
    if (ps == ss.procs.end() || ps->second->exited ||
        (ps->second->logon && ps->second->logon->restrictions.package.active()))
        return reply_status(c, st::ACCESS_DENIED);
    if (!drivers) return reply_status(c, st::OBJECT_NAME_NOT_FOUND);
    if (op == Op::DriverResolve) {
        if (fd >= 0) return reply_status(c, st::INVALID_PARAMETER);
        return drivers->lookup(c, in);
    }
    drivers->request(c, in, std::move(input));
}

void Server::disconnect_driver(u64 pid) {
    if (drivers) drivers->disconnect(pid);
}
} // namespace nt::server
