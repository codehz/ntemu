// One isolated process per console. Runtime requests contain only captured
// bytes and object identities. All pointers passed to ConDrv are local.
#include "file_io.hpp"
#include "condrv_files.hpp"
#include "protocol.hpp"
#include "wire/native_condrv.hpp"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <deque>
#include <map>
#include <optional>
#include <poll.h>
#include <set>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

namespace nt::driver {
namespace {
using namespace condrv;
using driver_io::Op;
constexpr u64 input_key = UINT64_MAX, output_key = UINT64_MAX - 1;
constexpr int runtime_fd = 3, host_fd = 4;

bool send_result(u64 id, NTSTATUS status, u64 info) {
    return driver_io::send_result(runtime_fd, {id, status, 0, info});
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
    Function expected{};
    std::vector<u8> ea;
    struct Packet { UserIo io; Buffer buffers[2]; } packet{};
    u64 native_id = 0;
    FileIo io;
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
        auto& io = job.io;
        const auto& d = io.work;
        auto& dev = files.device;
        if (d.op == Op::Create && !d.file) {
            job.expected = Function::Connect;
            auto& client = clients.try_emplace(d.id, d.process, d.tid).first->second;
            client.enter();
            job.ea = server_ea(io.buffers.input);
            return io.create(dev, client.connection, u"\\Connect", &files.ref, 1, console_access, 7, job.ea);
        }
        if (d.op == Op::Close && d.file) {
            job.expected = Function::Close;
            auto ep = endpoints.extract(d.file);
            if (!ep) return st::INVALID_HANDLE;
            ep.mapped().close();
            return st::PENDING;
        }
        auto it = clients.find(d.process);
        if (it == clients.end()) return st::INVALID_HANDLE;
        auto& client = it->second;
        client.enter();
        if (d.op == Op::Close) {
            job.expected = Function::Disconnect;
            detach(client);
            clients.erase(it);
            return st::PENDING;
        }
        if (d.op == Op::Create) {
            job.expected = Function::Create;
            CreateObject params{};
            if (d.input_size < sizeof(params)) return st::INVALID_PARAMETER;
            std::memcpy(&params, io.buffers.input.data(), sizeof(params));
            auto extra = io.buffers.input.subspan(sizeof(params));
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
            return io.create(dev, file, name, &client.connection,
                params.type == ObjectType::NewOutput ? 2 : 1, access, params.share, job.ea);
        }
        FileObject* target = nullptr;
        u64 handle = 0;
        if (d.file == input_key) {
            target = &client.input;
            handle = client.in;
        } else if (d.file == output_key) {
            target = &client.output;
            handle = client.out;
        } else if (d.file) {
            auto ep = endpoints.find(d.file);
            if (ep == endpoints.end()) return st::INVALID_HANDLE;
            target = &ep->second.file;
            handle = ep->second.handle(client);
        }
        if (d.op == Op::Control && d.code == IssueUserIo) {
            job.expected = Function::User;
            auto& p = job.packet;
            p.io = {handle, 1, d.output_size ? 1u : 0u};
            p.buffers[0] = {d.input_size, 0, reinterpret_cast<u64>(io.buffers.input.data())};
            p.buffers[1] = {d.output_size, 0, reinterpret_cast<u64>(io.buffers.output.data())};
            return io.dispatch(client.connection, bytes(p), {});
        }
        if (!target) return st::INVALID_HANDLE;
        if (d.op != Op::Read && d.op != Op::Write) return st::INVALID_PARAMETER;
        job.expected = d.op == Op::Read ? Function::Read : Function::Write;
        return io.dispatch(*target);
    }

    bool finish(u64 id, NTSTATUS status, u64 information) {
        auto& job = jobs.at(id);
        if (job.expected == Function::Connect) {
            if (ok(status)) {
                auto& client = clients.at(id);
                client.attach();
                // Keep the actual conhost cookies inside the driver. The Runtime
                // needs only stable keys for routing and inheritance.
                Connection result{id, input_key, output_key};
                require(job.io.buffers.output.size() == sizeof(result), "missing Connect result");
                std::memcpy(job.io.buffers.output.data(), &result, sizeof(result));
                information = sizeof(result);
            } else clients.erase(id);
        } else if (job.expected == Function::Create) {
            if (ok(status)) information = id;
            else endpoints.erase(id);
        }
        bool sent = job.io.finish(runtime_fd, status, information);
        jobs.erase(id);
        return sent;
    }

    bool work() {
        driver_io::Work d{};
        driver_io::Payload payload;
        if (!driver_io::receive_work(runtime_fd, d, payload) || d.op == Op::Stop) return false;
        if (d.op == Op::Cancel) {
            auto it = jobs.find(d.id);
            if (it != jobs.end()) {
                auto& j = it->second;
                if (j.io.cancel()) {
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
        auto [it, inserted] = jobs.try_emplace(d.id);
        if (!inserted) return false;
        auto& job = it->second;
        job.io.work = d;
        if (!job.io.buffers.bind(d, std::move(payload))) return false;
        bool waiting = reader && !reader->complete;
        auto s = submit(job);
        auto& request = job.io.request;
        if (s != st::PENDING) return finish(d.id, s, request ? request->result.Information : 0);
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
        require(d.function == job.expected, "driver request order mismatch");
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
                auto& r = jobs.at(id).io.request;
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
                driver_io::Work discarded;
                while (recv(runtime_fd, &discarded, sizeof(discarded), 0) > 0) {}
            }
            break;
        }
    }
}
} // namespace nt::driver
