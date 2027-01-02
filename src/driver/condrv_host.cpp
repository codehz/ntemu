// One isolated process per console. Runtime requests contain only captured
// bytes and object identities. All pointers passed to ConDrv are local.
#include <set>
#include "condrv_files.hpp"
#include "protocol.hpp"
#include "wire/condrv.hpp"
#include "wire/native_condrv.hpp"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <deque>
#include <map>
#include <optional>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace nt::driver {
namespace {
using namespace condrv;
constexpr u64 input_key = UINT64_MAX, output_key = UINT64_MAX - 1;
constexpr int runtime_fd = 3, host_fd = 4;

bool send_result(u64 id, NTSTATUS status, u64 info) {
    NativeResult result{id, status, 0, info};
    return send(runtime_fd, &result, sizeof(result), MSG_NOSIGNAL) == sizeof(result);
}

bool reply(NTSTATUS status, u32 count = 0, void* data = nullptr, int fd = -1) {
    NativeReply header{status, count};
    iovec parts[]{{&header, sizeof(header)}, {data, data ? count : 0}};
    msghdr msg{};
    msg.msg_iov = parts;
    msg.msg_iovlen = 2;
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
    if (fd >= 0) {
        msg.msg_control = control;
        msg.msg_controllen = sizeof(control);
        auto c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        std::memcpy(CMSG_DATA(c), &fd, sizeof(fd));
    }
    return sendmsg(host_fd, &msg, MSG_NOSIGNAL) >= 0;
}

struct Endpoint {
    FileObject file{};
    // Each inheriting process opens its own handle to the same file object.
    std::map<ClientFiles*, u64> handles;
    u64 handle(ClientFiles& client) {
        auto& h = handles[&client];
        if (!h) h = add_file(file, console_access);
        return h;
    }
    void release(ClientFiles& client) {
        if (auto h = handles.extract(&client)) {
            client.enter();
            remove_handle(h.mapped());
        }
    }
    void close() {
        while (!handles.empty()) release(*handles.begin()->first);
        close_file(file);
    }
};

struct Job {
    Descriptor d;
    std::span<u8> storage;
    std::optional<Request> request;
    std::vector<u8> ea;
    struct Packet { UserIo io; Buffer buffers[2]; } packet{};
    u64 native_id = 0;
    ~Job() {
        request.reset();
        if (!storage.empty()) munmap(storage.data(), storage.size());
    }
    void map(int fd) {
        size_t size = size_t(d.input_size) + d.output_size;
        if (!size) return;
        struct stat st;
        require(d.input_size <= max_transfer && d.output_size <= max_transfer &&
                !fstat(fd, &st) && size_t(st.st_size) == size, "invalid console transfer");
        auto p = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        require(p != MAP_FAILED, "cannot map console transfer");
        storage = {static_cast<u8*>(p), size};
    }
    std::span<u8> input() { return storage.first(d.input_size); }
    std::span<u8> output() { return storage.subspan(d.input_size); }
};

struct Console {
    ServerFiles files;
    std::map<u64, ClientFiles> clients;
    std::map<u64, Endpoint> endpoints;
    std::map<u64, Job> jobs;
    // The native FIFO gives each request its own LUID at READ_IO. Keep that
    // namespace separate from the Runtime's monotonic transport IDs.
    std::deque<u64> queued;
    std::map<u64, u64> issued;
    std::set<u64> cancelled;
    std::optional<Request> reader;
    std::vector<u8> read_buffer;
    int ready = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    bool started = false;

    Console(Device& d, u64 pid) : files(d, pid) { require(ready >= 0, "eventfd failed"); }
    ~Console() {
        files.enter();
        if (reader && !reader->complete) reader->cancel();
        eventfd_write(ready, 1);
        ::close(ready);
        // Abort outstanding requests before releasing their mapped storage.
        Request stop(files.server, Cleanup);
        require(stop.dispatch() == st::SUCCESS, "server cleanup failed");
        files.server.flags |= 0x4000; // FO_CLEANUP_COMPLETE
        for (auto& [id, ep] : endpoints) if (ep.file.context) ep.close();
        for (auto& [id, client] : clients) if (client.console) client.detach();
    }

    void detach(ClientFiles& client) {
        for (auto& [id, ep] : endpoints) ep.release(client);
        client.detach();
    }

    NTSTATUS submit(Job& job) {
        auto& d = job.d;
        auto& dev = files.device;
        if (d.function == Function::Connect) {
            auto& client = clients.try_emplace(d.id, d.process, d.object).first->second;
            client.enter();
            client.connection.device = &dev;
            job.ea = server_ea(job.input());
            return job.request.emplace(client.connection, Create).create(dev, u"\\Connect", &files.ref,
                    1, console_access, 7, job.ea);
        }
        if (d.function == Function::Close) {
            auto ep = endpoints.extract(d.object);
            if (!ep) return st::INVALID_HANDLE;
            ep.mapped().close();
            return st::PENDING;
        }
        auto it = clients.find(d.process);
        if (it == clients.end()) return st::INVALID_HANDLE;
        auto& client = it->second;
        client.enter();
        if (d.function == Function::Disconnect) {
            detach(client);
            clients.erase(it);
            return st::PENDING;
        }
        if (d.function == Function::Create) {
            CreateObject params{};
            if (d.input_size < sizeof(params)) return st::INVALID_PARAMETER;
            std::memcpy(&params, job.input().data(), sizeof(params));
            auto extra = job.input().subspan(sizeof(params));
            std::u16string_view name;
            switch (params.type) {
            case ObjectType::CurrentInput: name = u"\\CurrentIn"; break;
            case ObjectType::CurrentOutput: name = u"\\CurrentOut"; break;
            case ObjectType::NewOutput: name = u"\\ScreenBuffer"; break;
            default: return st::NOT_SUPPORTED;
            }
            if (!extra.empty()) {
                if (extra.size() > UINT16_MAX) return st::INVALID_PARAMETER;
                job.ea.resize(9 + extra.size());
                u16 length = extra.size();
                std::memcpy(job.ea.data() + 6, &length, 2);
                std::memcpy(job.ea.data() + 9, extra.data(), length);
            }
            u32 access = params.access & 0xfffffff;
            if (params.access & 0x80000000u) access |= 0x120089;
            if (params.access & 0x40000000u) access |= 0x120116;
            if (params.access & (1u << 29)) access |= 0x1200a0;
            auto& file = endpoints[d.id].file;
            file.device = &dev;
            return job.request.emplace(file, Create).create(dev, name, &client.connection,
                params.type == ObjectType::NewOutput ? 2 : 1, access, params.share, job.ea);
        }
        FileObject* target = nullptr;
        u64 handle = 0;
        if (d.object == input_key) {
            target = &client.input;
            handle = client.in;
        } else if (d.object == output_key) {
            target = &client.output;
            handle = client.out;
        } else if (d.object) {
            auto ep = endpoints.find(d.object);
            if (ep == endpoints.end()) return st::INVALID_HANDLE;
            target = &ep->second.file;
            handle = ep->second.handle(client);
        }
        if (d.function == Function::User) {
            auto& p = job.packet;
            p.io = {handle, 1, d.output_size ? 1u : 0u};
            p.buffers[0] = {d.input_size, 0, reinterpret_cast<u64>(job.input().data())};
            p.buffers[1] = {d.output_size, 0, reinterpret_cast<u64>(job.output().data())};
            return job.request.emplace(client.connection, DeviceControl).control(IssueUserIo, bytes(p), {});
        }
        if (!target) return st::INVALID_HANDLE;
        if (d.function == Function::Read) return job.request.emplace(*target, Read).stream(job.output());
        if (d.function == Function::Write) return job.request.emplace(*target, Write).stream(job.input());
        return st::INVALID_PARAMETER;
    }

    bool finish(u64 id, NTSTATUS status, u64 information) {
        auto& job = jobs.at(id);
        if (job.d.function == Function::Connect) {
            if (ok(status)) {
                auto& client = clients.at(id);
                client.attach();
                // Keep the actual conhost cookies inside the driver. The Runtime
                // needs only stable keys for routing and inheritance.
                Connection result{id, input_key, output_key};
                require(job.output().size() == sizeof(result), "missing Connect result");
                std::memcpy(job.output().data(), &result, sizeof(result));
                information = sizeof(result);
            } else clients.erase(id);
        } else if (job.d.function == Function::Create) {
            if (ok(status)) information = id;
            else endpoints.erase(id);
        }
        jobs.erase(id);
        return send_result(id, status, information);
    }

    bool work() {
        NativeWork work{};
        iovec iov{&work, sizeof(work)};
        msghdr msg{};
        alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
        msg.msg_control = control;
        msg.msg_controllen = CMSG_LEN(sizeof(int));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        if (recvmsg(runtime_fd, &msg, MSG_CMSG_CLOEXEC) != sizeof(work)) return false;
        auto d = work.descriptor;
        if (!d.id) return false;
        if (d.function == Function{}) {
            auto it = jobs.find(d.id);
            if (it != jobs.end()) {
                auto& j = it->second;
                if (j.request && j.request->cancel()) {
                    if (j.native_id) {
                        issued.erase(j.native_id);
                        cancelled.insert(j.native_id);
                    } else std::erase(queued, d.id);
                    jobs.erase(it);
                    return send_result(d.id, st::CANCELLED, 0);
                }
            }
            return true;
        }
        int fd = -1;
        if (auto* c = CMSG_FIRSTHDR(&msg); c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS)
            std::memcpy(&fd, CMSG_DATA(c), sizeof(fd));
        auto& job = jobs[d.id];
        job.d = d;
        job.map(fd);
        if (fd >= 0) ::close(fd);
        bool waiting = reader && !reader->complete;
        auto s = submit(job);
        if (s != st::PENDING) return finish(d.id, s, job.request ? job.request->result.Information : 0);
        queued.push_back(d.id);
        if (waiting && reader->complete) {
            record_read();
            eventfd_write(ready, 1);
        }
        return true;
    }

    void record_read() {
        if (!ok(reader->result.Status)) return;
        Descriptor d;
        require(reader->result.Information >= sizeof(d) && !queued.empty(), "unexpected driver descriptor");
        std::memcpy(&d, read_buffer.data(), sizeof(d));
        auto& job = jobs.at(queued.front());
        require(d.function == job.d.function, "driver request order mismatch");
        job.native_id = d.id;
        issued.emplace(d.id, queued.front());
        queued.pop_front();
    }
    bool read(u32 length) {
        if (length < sizeof(Descriptor)) return reply(st::BUFFER_TOO_SMALL);
        if (!reader) {
            read_buffer.resize(length);
            auto s = reader.emplace(files.server, DeviceControl).control(ReadIo, {}, read_buffer);
            if (s != st::PENDING) record_read();
            if (!started && !send_result(0, st::SUCCESS, 0)) return false;
            started = true;
        }
        if (!reader->complete) return reply(st::PENDING, 0, nullptr, ready);
        eventfd_t value;
        eventfd_read(ready, &value);
        auto result = reader->result;
        if (result.Information > length) return reply(st::BUFFER_TOO_SMALL);
        reader.reset();
        return reply(result.Status, result.Information, read_buffer.data());
    }
    bool command() {
        files.enter();
        NativeCommand c{};
        proto::RecvBuffer data;
        iovec parts[]{{&c, sizeof(c)}, {data.data(), data.size()}};
        msghdr msg{};
        msg.msg_iov = parts;
        msg.msg_iovlen = 2;
        auto n = recvmsg(host_fd, &msg, 0);
        bool write = c.code == WriteOutput || c.code == CompleteIo;
        if (c.length > data.size() || (msg.msg_flags & MSG_TRUNC) ||
            n != ssize_t(sizeof(c) + (write ? c.length : 0))) return false;
        if (c.code == ReadIo) return read(c.length);
        auto it = issued.find(c.id);
        if (it == issued.end()) {
            // A cancelled read may still have one completion in conhost's next READ_IO.
            if (c.code == CompleteIo && cancelled.erase(c.id)) return reply(st::SUCCESS);
            return reply(st::CANCELLED);
        }
        auto id = it->second;
        Transfer transfer{reinterpret_cast<u64>(data.data()), c.length, c.offset};
        Request io(files.server, DeviceControl);
        if (c.code == CompleteIo) {
            Complete packet{c.id, c.status, 0, c.information, transfer};
            auto s = io.control(c.code, bytes(packet), {});
            if (ok(s)) {
                issued.erase(it);
                auto& r = jobs.at(id).request;
                require(!r || r->complete, "COMPLETE_IO left client pending");
                if (!finish(id, r ? r->result.Status : c.status, r ? r->result.Information : c.information)) return false;
            }
            return reply(s);
        }
        if (c.code != WriteOutput && c.code != ReadInput) return false;
        Operation op{c.id, transfer};
        auto s = io.control(c.code, bytes(op), {});
        require(io.result.Information <= c.length, "invalid driver transfer size");
        return reply(s, io.result.Information, write ? nullptr : data.data());
    }
};
} // namespace

void serve_condrv(u64 host_pid) {
    auto* device = kernel().find(u"\\Device\\ConDrv");
    require(device, "ConDrv device missing");
    Console console(*device, host_pid);
    pollfd fds[]{{runtime_fd, POLLIN, 0}, {host_fd, POLLIN, 0}};
    for (;;) {
        int n = poll(fds, 2, -1);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0 || (fds[0].revents && !console.work())) break;
        if (fds[1].revents && !console.command()) {
            // The conhost channel can reach EOF before Runtime sees its pidfd.
            // Keep the work socket open until the dispatcher acknowledges by
            // closing its end, so queued sends cannot race a connection reset.
            if (send_result(0, st::PIPE_DISCONNECTED, 0)) {
                NativeWork discarded;
                while (recv(runtime_fd, &discarded, sizeof(discarded), 0) > 0) {}
            }
            break;
        }
    }
}
} // namespace nt::driver
