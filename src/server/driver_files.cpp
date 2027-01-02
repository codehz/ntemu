// Runtime-side ownership of one opt-in software driver. Only the dispatcher
// touches this table. Every accepted IRP gets a private one-result socket:
// no blocking RPC while it pends, and EOF wakes waiters on driver loss.
#include "server_internal.hpp"
#include "driver_host.hpp"
#include <deque>

namespace nt::server {
using DOp = driver_io::Op;
using driver_io::Work;

class DriverFiles final : public DriverHost {
    struct Lookup { int fd; u64 serial; std::u16string path; };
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
    std::vector<Lookup> lookups;
    std::map<u64, File> files;
    std::map<u64, Job> jobs;
    std::deque<Packet> queue;
    u64 next_id = 1;

    void lookup(Conn& c, std::u16string path) {
        if (!active()) return server.reply_status(c, st::PIPE_DISCONNECTED);
        if (!ready()) {
            lookups.push_back({c.fd, c.serial, std::move(path)});
            return;
        }
        u32 prefix;
        auto device = match(std::move(path), prefix);
        if (!device) return server.reply_status(c, st::OBJECT_NAME_NOT_FOUND);
        BufOut out;
        out.w32(st::SUCCESS);
        out.w64(device->id);
        out.w32(prefix);
        server.reply(c, out);
    }

    bool registered() override {
        for (auto& q : lookups) {
            auto it = server.ss.conns.find(q.fd);
            if (it != server.ss.conns.end() && it->second->serial == q.serial && !it->second->dead)
                lookup(*it->second, std::move(q.path));
        }
        lookups.clear();
        return true;
    }

    void lost() override {
        registered(); // fail outstanding lookups, without reusing IDs on a new host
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
    explicit DriverFiles(Server& s) : DriverHost(s), server(s) {}
    using DriverHost::start;
    void resolve_path(Conn& c, BufIn& in) {
        auto path = in.rstr();
        if (!in.ok || in.at != in.n || path.find(u'\0') != path.npos)
            return server.reply_status(c, st::OBJECT_NAME_INVALID);
        lookup(c, std::move(path));
    }

    void request(Conn& c, BufIn& in, driver_io::Fd fd) {
        if (!ready()) return server.reply_status(c, st::PIPE_DISCONNECTED);
        auto op = static_cast<DOp>(in.r32());
        u64 device = in.r64(), file = in.r64();
        if (op == DOp::Cancel || op == DOp::Close) {
            if (!in.ok || in.at != in.n || fd.value >= 0) return server.reply_status(c, st::INVALID_PARAMETER);
            if (op == DOp::Cancel) {
                auto it = jobs.find(file);
                if (it == jobs.end() || it->second.work.process != c.pid) return server.reply_status(c, st::NOT_FOUND);
                cancel(it->second);
            } else {
                auto it = files.find(file);
                if (it == files.end() || it->second.pid != c.pid || it->second.closing)
                    return server.reply_status(c, st::INVALID_HANDLE);
                it->second.closing = true;
                for (auto& [id, j] : jobs) if (j.work.file == file && j.work.op != DOp::Create) cancel(j);
                retire(file);
            }
            arm(!queue.empty());
            return server.reply_status(c, st::SUCCESS);
        }
        Work w{next_id++, c.pid, file, c.tid, op, in.r32(), in.r32(), in.r32(), device};
        if (!in.ok || op < DOp::Create || op > DOp::Control || !has_device(device) ||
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

void Server::handle_driver(Conn& c, Op op, BufIn& in, int fd) {
    driver_io::Fd input;
    input.value = fd;
    auto ps = ss.procs.find(c.pid);
    if (ps == ss.procs.end() || ps->second->exited ||
        (ps->second->logon && ps->second->logon->restrictions.package.active()))
        return reply_status(c, st::ACCESS_DENIED);
    if (op == Op::DriverResolve) {
        if (fd >= 0) return reply_status(c, st::INVALID_PARAMETER);
        if (!driver_files) {
            auto image = std::getenv("NTEMU_NATIVE_DRIVER");
            if (!image || !*image) return reply_status(c, st::OBJECT_NAME_NOT_FOUND);
            if (*image != '/') return reply_status(c, st::INVALID_PARAMETER);
            driver_files = std::make_shared<DriverFiles>(*this);
            if (!driver_files->start(image)) return reply_status(c, st::DEVICE_NOT_READY);
        }
        return driver_files->resolve_path(c, in);
    }
    if (!driver_files) return reply_status(c, st::INVALID_HANDLE);
    driver_files->request(c, in, std::move(input));
}

void Server::disconnect_driver(u64 pid) {
    if (driver_files) driver_files->disconnect(pid);
}
} // namespace nt::server
