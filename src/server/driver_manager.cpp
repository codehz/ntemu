// One Runtime device namespace, one file table per isolated driver. Only the dispatcher
// touches this table. Every accepted IRP gets a private one-result socket:
// no blocking RPC while it pends, and EOF wakes waiters on driver loss.
#include "server_internal.hpp"
#include "driver_host.hpp"
#include <deque>
#include <filesystem>
#include <linux/openat2.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>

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
    std::map<std::u16string, driver_io::Fd> trusted;
    std::vector<std::unique_ptr<DriverFiles>> hosts;
    Clock::time_point deadline;
    bool started = false;
    u64 console_device = 0;
    std::map<std::u16string, Entry, std::less<>> names;
    std::map<u64, Entry*> devices;

    NTSTATUS publish(DriverFiles& host, u64 local, std::u16string path, std::shared_ptr<Object> obj);
    void remove(const Entry& entry);
public:
    explicit DriverManager(Server& s);
    ~DriverManager();
    NTSTATUS boot();
    NTSTATUS attach(std::u16string_view device, u64 pid, int socket, int peer, int& channel, u64& local);
    void service(Conn& c, BufIn& in);
    void load(Conn& c, const std::u16string& service, std::u16string image);
    void monitor(Clock::time_point now, Clock::time_point& wake);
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
    // Only one lifecycle operation can own a service. A disconnected client
    // must never deliver its delayed response to another user of that fd.
    int caller = -1;
    u64 serial = 0;
    Clock::time_point expires;
    bool demand = false, unloading = false, acknowledged = false;

    void wait_for_driver(Conn& c) {
        caller = c.fd;
        serial = c.serial;
        expires = Clock::now() + std::chrono::seconds(5);
    }

    void complete(NTSTATUS status) {
        if (caller < 0) return;
        auto it = server.ss.conns.find(std::exchange(caller, -1));
        if (it != server.ss.conns.end() && it->second->serial == serial && !it->second->dead)
            server.reply_status(*it->second, status);
    }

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

    bool registered() override {
        complete(st::SUCCESS);
        return true;
    }

    void lost() override {
        manager.detach(*this);
        queue.clear();
        jobs.clear();
        files.clear();
        complete(unloading ? (acknowledged ? st::SUCCESS : st::UNSUCCESSFUL) : entry_status);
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
        if (unloading && !r.id) {
            acknowledged = r.status == st::SUCCESS && jobs.empty() && files.empty();
            return false; // detach names and finish the waiting unload
        }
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
        if (unloading) drain();
        return arm(!queue.empty());
    }

public:
    DriverFiles(Server& s, DriverManager& m) : DriverHost(s), server(s), manager(m) {}
    using DriverHost::start;
    using DriverHost::start_service;
    using DriverHost::ready;
    bool accepting() const { return ready() && !unloading; }
    NTSTATUS attach(const Work& work, int& channel) {
        driver_io::Payload payload;
        payload.fd.value = std::exchange(channel, -1);
        queue.push_back({work, std::move(payload)});
        return arm(true) ? st::SUCCESS : st::PIPE_DISCONNECTED;
    }

    bool load(Conn& c, int image, const std::u16string& service) {
        if (!start_service(image, service)) return false;
        demand = true;
        wait_for_driver(c);
        return true;
    }

    void unload(Conn& c) {
        // Native SCM treats other failures as an accepted asynchronous
        // stop and waits for the driver name to vanish. Reject the control
        // explicitly when we have not begun rundown; direct NT callers
        // retain the distinction between ownership and outstanding opens.
        auto reject = [&](NTSTATUS status) {
            server.reply_status(c, server.is_scm(c) ? st::INVALID_DEVICE_REQUEST : status);
        };
        if (!demand) return reject(st::ACCESS_DENIED);
        if (!accepting()) return reject(st::DEVICE_BUSY);
        // Last-close is queued asynchronously. Permit its rundown, but not
        // an outstanding CREATE or a file with any live guest handles.
        for (const auto& [id, f] : files) if (!f.closing) return reject(st::DEVICE_BUSY);
        for (const auto& [id, j] : jobs)
            if (j.work.op == DOp::Create) return reject(st::DEVICE_BUSY);
        unloading = true;
        wait_for_driver(c);
        drain();
    }

    void drain() {
        if (unloading && files.empty() && jobs.empty()) {
            queue.push_back({{}, {}}); // Stop after all relative CLOSEs
            arm(true);
        }
    }

    void monitor(Clock::time_point now, Clock::time_point& wake) {
        if (caller < 0) return;
        if (now < expires) {
            wake = std::min(wake, expires);
            return;
        }
        stop();
        manager.detach(*this);
        complete(st::IO_TIMEOUT);
    }

    void request(Conn& c, DOp op, u64 device, BufIn& in, driver_io::Fd fd) {
        if (!accepting()) return server.reply_status(c, st::PIPE_DISCONNECTED);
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

namespace {
// Resolve authorization before any Guest can modify a path or its contents.
// Do not follow redirections inside the trusted installation.
driver_io::Fd snapshot(const std::string& path, int root = AT_FDCWD) {
    driver_io::Fd input, image;
    open_how how{};
    how.flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW;
    if (root != AT_FDCWD) how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS;
    input.value = ::syscall(SYS_openat2, root, path.c_str(), &how, sizeof(how));
    struct stat file{};
    if (input.value < 0 || ::fstat(input.value, &file) || !S_ISREG(file.st_mode) ||
        file.st_size <= 0 || file.st_size > (64 << 20)) return {};
    image.value = ::memfd_create("ntemu-sys", MFD_ALLOW_SEALING | MFD_CLOEXEC | MFD_NOEXEC_SEAL);
    if (image.value < 0) return {};
    off_t offset = 0;
    while (offset < file.st_size) {
        auto n = ::sendfile(image.value, input.value, &offset, file.st_size - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return {};
    }
    if (::fcntl(image.value, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL)) return {};
    return image;
}
} // namespace

DriverManager::DriverManager(Server& s) : server(s) {
    if (auto single = std::getenv("NTEMU_NATIVE_DRIVER"); single && *single) images.emplace_back(single);
    auto paths = [](const char* variable, auto consume) {
        auto list = std::getenv(variable);
        if (!list) return;
        std::string_view paths(list);
        while (!paths.empty()) {
            auto end = paths.find(':');
            if (end) consume(std::string(paths.substr(0, end)));
            if (end == paths.npos) break;
            paths.remove_prefix(end + 1);
        }
    };
    paths("NTEMU_NATIVE_DRIVERS", [&](std::string path) { images.push_back(std::move(path)); });
    paths("NTEMU_DRIVER_ALLOWLIST", [&](const std::string& path) {
        auto leaf = driver_io::name_key(std::filesystem::path(path).filename().u16string());
        if (path.front() == '/' && leaf.ends_with(u".SYS") && !trusted.contains(leaf)) {
            auto image = snapshot(path);
            if (image.value >= 0) {
                trusted.emplace(std::move(leaf), std::move(image));
                return;
            }
        }
        std::fprintf(stderr, "[driver] invalid or duplicate trusted image: %s\n", path.c_str());
    });
}

DriverManager::~DriverManager() {
    for (auto& [name, entry] : names) remove(entry);
}

NTSTATUS DriverManager::boot() {
    // Start in configuration order, so name collisions are deterministic.
    // The dispatcher keeps pumping management calls until DriverEntry ends.
    if (started) return st::SUCCESS;
    if (hosts.empty()) {
        // prepare_instance pins NTEMU_ROOT to the installation, never the
        // writable C: copy. The system driver is not a demand-load grant.
        driver_io::Fd root;
        auto installation = std::getenv("NTEMU_ROOT");
        if (installation) root.value = ::open(installation, O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        const char* path = "Windows/System32/drivers/condrv.sys";
        auto image = snapshot(path, root.value);
        if (image.value < 0) {
            std::fprintf(stderr, "[driver] missing or invalid trusted installation image: %s/%s\n",
                         installation ? installation : "", path);
            return st::INVALID_IMAGE_FORMAT;
        }
        auto host = std::make_unique<DriverFiles>(server, *this);
        auto status = publish(*host, 0, u"\\Driver\\ConDrv", std::make_shared<Object>(ObjType::Driver));
        if (!ok(status)) return status;
        if (!host->start_service(image.value, u"ConDrv")) {
            std::perror("[driver] cannot launch ConDrv");
            detach(*host);
            return st::UNSUCCESSFUL;
        }
        hosts.push_back(std::move(host));
        deadline = Clock::now() + std::chrono::seconds(5);
        return st::PENDING;
    } else {
        auto& host = *hosts.back();
        if (host.active() && !host.ready()) {
            if (Clock::now() < deadline) return st::PENDING;
            std::fprintf(stderr, "[driver] initialization timed out\n");
            host.stop();
            detach(host);
        }
    }
    auto device = names.find(u"\\DEVICE\\CONDRV");
    if (device == names.end() || device->second.owner != hosts.front().get() ||
        device->second.object->type != ObjType::Device || !device->second.owner->accepting()) {
        std::fprintf(stderr, "[driver] ConDrv failed to register its device\n");
        return st::DEVICE_NOT_READY;
    }
    console_device = device->second.object->server_obj;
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
        return st::PENDING;
    }
    started = true;
    return st::SUCCESS;
}

NTSTATUS DriverManager::attach(std::u16string_view device, u64 pid, int socket, int peer, int& channel, u64& local) {
    auto it = names.find(driver_io::name_key(std::u16string(device)));
    if (it == names.end() || it->second.object->type != ObjType::Device) return st::OBJECT_NAME_NOT_FOUND;
    auto& entry = it->second;
    if (!entry.owner->accepting() || entry.object->server_obj != console_device) return st::DEVICE_NOT_READY;
    local = entry.local;
    // Seed the private channel before publishing its other end. The shared
    // file dispatcher can consume both descriptors without waiting on us.
    Work work{0, pid, 0, 0, DOp::Attach, 0, 0, 0, local};
    if (driver_io::send_work(socket, work, {}, {}, peer) != driver_io::Progress::Done)
        return st::INSUFFICIENT_RESOURCES;
    return entry.owner->attach(work, channel);
}

void DriverManager::service(Conn& c, BufIn& in) {
    auto unload = in.r8();
    auto path = in.rstr();
    constexpr auto root = driver_io::Services;
    if (!in.ok || in.at != in.n || unload > 1 || !driver_io::valid_name(path) ||
        path.size() <= root.size() || path.size() > root.size() + 256 ||
        upcase(path.substr(0, root.size())) != upcase(std::u16string(root)))
        return server.reply_status(c, st::INVALID_PARAMETER);
    path.erase(0, root.size());
    if (path.find_first_of(u"\\/:*?\"<>|") != path.npos || path == u"." || path == u"..")
        return server.reply_status(c, st::OBJECT_NAME_INVALID);
    auto it = names.find(driver_io::name_key(u"\\Driver\\" + path));
    if (unload) {
        if (it == names.end()) return server.reply_status(c, st::OBJECT_NAME_NOT_FOUND);
        return it->second.owner->unload(c);
    }
    if (it != names.end()) return server.reply_status(c, st::IMAGE_ALREADY_LOADED);
    if (trusted.empty()) return server.reply_status(c, st::ACCESS_DENIED);
    server.registry.driver_service(c, std::move(path));
}

void DriverManager::load(Conn& c, const std::u16string& service, std::u16string image) {
    auto source = trusted.find(driver_io::name_key(std::move(image)));
    if (source == trusted.end()) return server.reply_status(c, st::ACCESS_DENIED);
    auto host = std::make_unique<DriverFiles>(server, *this);
    // Publishing the driver name serializes concurrent registry completions.
    auto status = publish(*host, 0, u"\\Driver\\" + service, std::make_shared<Object>(ObjType::Driver));
    if (!ok(status)) return server.reply_status(c, status == st::OBJECT_NAME_COLLISION ? st::IMAGE_ALREADY_LOADED : status);
    if (!host->load(c, source->second.value, service)) {
        detach(*host);
        return server.reply_status(c, st::DEVICE_NOT_READY);
    }
    hosts.push_back(std::move(host));
}

void DriverManager::monitor(Clock::time_point now, Clock::time_point& wake) {
    if (!started) {
        if (!hosts.empty()) wake = std::min(wake, deadline);
        return;
    }
    // Never destroy a host from inside its own dispatch callback.
    std::erase_if(hosts, [&](auto& host) {
        host->monitor(now, wake);
        return !host->active();
    });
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
        if (!entry.owner->accepting()) return server.reply_status(c, st::DEVICE_NOT_READY);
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

NTSTATUS Server::attach_driver(std::u16string_view device, u64 pid, int socket, int peer, int& channel, u64& local) {
    if (!drivers) return st::DEVICE_NOT_READY;
    return drivers->attach(device, pid, socket, peer, channel, local);
}

NTSTATUS Server::boot_drivers() {
    if (!drivers) drivers = std::make_shared<DriverManager>(*this);
    return drivers->boot();
}

void Server::monitor_drivers(Clock::time_point now, Clock::time_point& wake) {
    if (drivers) drivers->monitor(now, wake);
}

void Server::driver_configured(Conn& c, std::u16string service, NTSTATUS status, std::u16string image) {
    if (!ok(status)) return reply_status(c, status);
    auto ps = ss.procs.find(c.pid);
    if (c.dead || ps == ss.procs.end() || ps->second->exited) return;
    drivers->load(c, service, std::move(image));
}

void Server::handle_driver(Conn& c, Op op, BufIn& in, int fd) {
    driver_io::Fd input;
    input.value = fd;
    auto ps = ss.procs.find(c.pid);
    if (ps == ss.procs.end() || ps->second->exited ||
        (ps->second->logon && ps->second->logon->restrictions.package.active()))
        return reply_status(c, st::ACCESS_DENIED);
    if (!drivers) return reply_status(c, st::OBJECT_NAME_NOT_FOUND);
    if (op == Op::DriverService) {
        if (fd >= 0) return reply_status(c, st::INVALID_PARAMETER);
        const auto& token = ps->second->logon;
        if (!token || !(token->available_privileges & driver_io::LoadPrivilege))
            return reply_status(c, st::PRIVILEGE_NOT_HELD);
        if (token->restrictions.filtered) return reply_status(c, st::ACCESS_DENIED);
        return drivers->service(c, in);
    }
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
