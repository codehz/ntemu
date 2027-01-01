#include "server_internal.hpp"
#include "cm_manager.hpp"
#include "key_security.hpp"
#include "restrictions_wire.hpp"
#include "process_start.hpp"
#include <algorithm>

#include <sys/file.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <fcntl.h>
#include <unistd.h>

namespace nt::server {
// One manager reference per successful Begin/OpenTransaction. Key objects and
// queued requests share it even after the last guest transaction handle closes.
struct ServerTransaction final : Object {
    RegistryWorker& worker;
    u64 id;

    ServerTransaction(RegistryWorker& w, u64 id) : Object(ObjType::RegistryTransaction), worker(w), id(id) {}
    ~ServerTransaction() override { worker.release_transaction(id); }
};

namespace {
using cm::Command;

struct ServerKey final : Key {
    RegistryWorker& worker;
    u64 key_id;
    std::shared_ptr<ServerTransaction> transaction;
    u32 view = 0;
    std::u16string token;

    ServerKey(RegistryWorker& w, const RegKeyInfo& info) : worker(w), key_id(info.id) {
        name = info.path;
    }
    ~ServerKey() override {
        if (!token.empty()) worker.cancel(token);
    }
};

bool same_user(int fd) {
    ucred creds{};
    socklen_t size = sizeof(creds);
    return ::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &creds, &size) == 0 && creds.uid == ::geteuid();
}

bool opens_key(Command op) {
    return op == Command::Open || op == Command::Create;
}

bool opens_transaction(Command op) {
    return op == Command::Begin || op == Command::OpenTransaction;
}
bool carries_subject(Command op) {
    // Only these ops capture the effective subject on the client (see
    // rpc_registry.cpp) and run subject access checks in the manager.
    // Other mutations gate on handle rights granted at Open/Create time.
    switch (op) {
    case Command::Open:
    case Command::Create:
    case Command::LoadHive:
    case Command::SetSecurity:
        return true;
    default:
        return false;
    }
}
}  // namespace

bool RegistryWorker::start(const std::string& root, const std::string& dir) {
    ready = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (ready < 0) return false;
    if (!elect(dir)) return false;
    thread = std::thread(&RegistryWorker::run, this, root, dir);
    return true;
}

bool RegistryWorker::elect(const std::string& dir) {
    lock_fd = ::open((dir + "/owner.lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (lock_fd < 0) return false;
    // Use a directory descriptor to stay within sun_path even for long roots.
    int dfd = ::open(dir.c_str(), O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) return false;
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::snprintf(addr.sun_path, sizeof(addr.sun_path), "/proc/self/fd/%d/owner.sock", dfd);
    auto* sa = reinterpret_cast<sockaddr*>(&addr);
    auto deadline = Clock::now() + std::chrono::seconds(10);
    do {
        if (::flock(lock_fd, LOCK_EX | LOCK_NB) == 0) {
            socket_path = dir + "/owner.sock";
            ::unlink(socket_path.c_str());
            listener = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
            bool success = listener >= 0 && !::bind(listener, sa, sizeof(addr)) &&
                           !::chmod(socket_path.c_str(), 0600) && !::listen(listener, 64);
            ::close(dfd);
            return success;
        }
        if (errno != EWOULDBLOCK && errno != EINTR) break;
        int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (fd < 0) break;
        // A connect alone can race idle shutdown. Wait for the owner to count
        // this connection before relying on it to keep the session alive.
        char ack;
        if (!::connect(fd, sa, sizeof(addr)) && same_user(fd) && ::recv(fd, &ack, 1, 0) == 1 && ack == 1) {
            owner = fd;
            ::close(dfd);
            return true;
        }
        ::close(fd);
        ::usleep(2000);
    } while (Clock::now() < deadline);
    ::close(dfd);
    return false;
}

void RegistryWorker::accept_peer(Server& srv) {
    int fd = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
    if (fd < 0) return;
    if (!same_user(fd)) {
        ::close(fd);
        return;
    }
    auto conn = std::make_unique<Conn>();
    conn->fd = fd;
    conn->serial = srv.next_connection++;
    conn->registry_peer = true;
    // Keep the registry owner alive without keeping its local services running.
    srv.ss.conns[fd] = std::move(conn);
    srv.watch_fd(fd);
    char ack = 1;
    if (::send(fd, &ack, 1, MSG_NOSIGNAL) != 1) srv.close_conn(fd);
}

RegistryWorker::~RegistryWorker() {
    if (listener >= 0) ::close(listener);
    if (!socket_path.empty()) ::unlink(socket_path.c_str());
    {
        std::lock_guard guard(mutex);
        stopping = true;
    }
    work.notify_one();
    if (thread.joinable()) thread.join();
    // Drop job pins while the worker is still valid. The manager has already
    // shut down, or the owner will release all references on disconnect.
    done.clear();
    // The manager's destructor has completed its final flush under flock.
    if (owner >= 0) ::close(owner);
    if (ready >= 0) ::close(ready);
    if (lock_fd >= 0) ::close(lock_fd);
}

void RegistryWorker::submit(Job&& job) {
    {
        std::lock_guard guard(mutex);
        pending.push_back(std::move(job));
    }
    work.notify_one();
}

void RegistryWorker::cancel(const std::u16string& token) {
    Job job;
    job.request.op = Command::Unwatch;
    job.request.name = token;
    submit(std::move(job));
}

void RegistryWorker::release_transaction(u64 id) {
    if (stopping) return;
    Job job;
    job.request.op = Command::ReleaseTransaction;
    job.request.transaction = id;
    submit(std::move(job));
}

void RegistryWorker::dispatch(Server& srv, Conn& conn, BufIn& in, int fd) {
    Job job;
    auto& r = job.request;
    auto fail = [&](NTSTATUS status) {
        if (fd >= 0) ::close(fd);
        srv.reply_status(conn, status);
    };
    if (!cm::wire::decode(in, fd, r)) return fail(st::INVALID_PARAMETER);
    const bool finish = r.op == Command::Commit || r.op == Command::Rollback;
    if (opens_transaction(r.op) && (r.transaction || r.key)) return fail(st::INVALID_PARAMETER);
    if ((finish || r.op == Command::ReleaseTransaction) && (!r.transaction || r.key))
        return fail(st::INVALID_HANDLE);
    if (conn.registry_peer) {
        // Only a forwarding server speaks manager IDs, and only for the
        // references returned on this connection (including repeated opens).
        if (r.transaction) {
            auto it = conn.peer_transactions.find(r.transaction);
            if (it == conn.peer_transactions.end()) return fail(st::INVALID_HANDLE);
            if (r.op == Command::ReleaseTransaction) conn.peer_transactions.erase(it);
        }
        if (r.op == Command::Watch) conn.peer_watches.insert(r.name);
        if (r.op == Command::Unwatch && !r.type) conn.peer_watches.erase(r.name);
    } else {
        if (!conn.pid) return fail(st::INVALID_HANDLE);
        // RpcSs and DcomLaunch read metadata while impersonating a caller.
        // Validate the exact live subject and still apply the normal key ACL.
        constexpr u32 read_key = 0x20019, wow_views = 0x300;
        bool delegated = false;
        if (conn.mapper_request && r.op == Command::Open && !(r.access & ~(read_key | wow_views))) {
            u32 cached_groups;
            if (!r.subject.service_account) delegated = srv.filtered_caller(conn, r.subject);
            else if (auto source = srv.registration_client(conn.pid, conn.mapper_request, &cached_groups)) {
                const auto& token = *source->logon;
                delegated = r.subject.service_account == source->account && r.subject.system == token.system_account() &&
                    r.subject.service_sid == token.service_sid && r.subject.extra_sids == token.extra_sids &&
                    (r.subject.groups == token.groups || (cached_groups && r.subject.groups == cached_groups &&
                     !(cached_groups & ~token.groups))) && r.subject.privileges == token.privileges &&
                    r.subject.integrity == token.integrity &&
                    restrictions_wire::sender_matches(&token.restrictions, r.subject.restrictions);
            }
        }
        // A filtered sender must present exactly its logon restrictions on
        // subject-bearing ops; missing or weaker data fails closed instead
        // of silently running unfiltered.
        if (!delegated && carries_subject(r.op)) {
            auto it = srv.ss.procs.find(conn.pid);
            if (it == srv.ss.procs.end() || it->second->exited ||
                (it->second->logon && r.subject.integrity > it->second->logon->integrity) ||
                !restrictions_wire::sender_matches(it->second->logon ? &it->second->logon->restrictions : nullptr,
                                                     r.subject.restrictions))
                return fail(st::ACCESS_DENIED);
        }
        if (!delegated && r.subject.system && !std::ranges::equal(srv.ss.procs.at(conn.pid)->identity, kLocalSystemSid))
            return fail(st::ACCESS_DENIED);
        if (!delegated && r.subject.service_account) {
            auto matches = [&](const ProcState& sender) {
                return sender.logon && (r.subject.system ? sender.account : sender.logon->service_account()) == r.subject.service_account &&
                       sender.logon->service_sid == r.subject.service_sid && sender.logon->extra_sids == r.subject.extra_sids &&
                       !(r.subject.groups & cm::service_groups & ~sender.logon->groups);
            };
            const auto& sender = *srv.ss.procs.at(conn.pid);
            if (!matches(sender)) {
                // KernelBase probes the registry while completing CreateProcessAsUser.
                // DcomLaunch may only read under its own live RunAs child's token.
                bool scm = srv.is_scm(conn);
                if (!scm && (r.op != Command::Open || (r.access & ~(read_key | wow_views)) ||
                             !srv.activation_client(conn.pid, conn.mapper_request))) return fail(st::ACCESS_DENIED);
                if (!std::ranges::any_of(srv.ss.procs, [&](const auto& entry) {
                    const auto& child = *entry.second;
                    if (child.exited || child.draining || child.proc->parent_pid != conn.pid || !matches(child)) return false;
                    if (scm) {
                        auto worker = srv.services.find(entry.first);
                        if (worker == srv.services.end() || worker->second.owner != conn.pid) return false;
                    } else if (child.service_owner != conn.pid) return false;
                    const auto& token = *child.logon;
                    return r.subject.system == token.system_account() && !(r.subject.groups & ~token.groups) &&
                           !(r.subject.privileges & ~token.available_privileges) && r.subject.integrity == token.integrity &&
                           restrictions_wire::sender_matches(&token.restrictions, r.subject.restrictions);
                })) return fail(st::ACCESS_DENIED);
            }
        }
        if (r.op == Command::ReleaseTransaction) return fail(st::INVALID_PARAMETER);
        if (r.op == Command::SetValue) {
            r.options = srv.proxy_worker(conn.pid) ? cm::kInternetMigration : 0;
        }
        if (r.transaction) {
            NTSTATUS status;
            auto obj = srv.lookup_held(conn, r.transaction, ObjType::RegistryTransaction, status);
            if (!obj) return fail(status);
            job.transaction = std::static_pointer_cast<ServerTransaction>(obj);
        }
        if (r.key) {
            NTSTATUS status;
            auto obj = srv.lookup_held(conn, r.key, ObjType::Key, status);
            if (!obj) return fail(status);
            auto& key = static_cast<ServerKey&>(*obj);
            if (key.transaction) {
                if (job.transaction && job.transaction->id != key.transaction->id)
                    return fail(st::INVALID_PARAMETER);
                job.transaction = key.transaction;
            }
            if (opens_key(r.op) && !(r.access & 0x300)) r.access |= key.view;
            if (r.op == Command::Watch || r.op == Command::Unwatch) {
                if (key.token.empty()) {
                    auto token = std::to_string(::getpid()) + ":" + std::to_string(r.key);
                    key.token.assign(token.begin(), token.end());
                }
                r.name = key.token;
                r.access = conn.pid;
            }
            r.key = key.key_id;
        } else if (!opens_key(r.op) && !opens_transaction(r.op) && !finish &&
                   r.op != Command::Flush && r.op != Command::LoadHive && r.op != Command::UnloadHive) {
            return fail(st::INVALID_HANDLE);
        }
        if (job.transaction) r.transaction = job.transaction->id;
    }
    job.client = conn.fd;
    job.serial = conn.serial;
    job.event = fd;
    submit(std::move(job));
}

NTSTATUS RegistryWorker::forward(Job& job) {
    cm::wire::Packet packet;
    if (!cm::wire::encode(packet, job.request, job.request.subject)) return st::NO_MEMORY;
    int send_fd = job.event >= 0 ? job.event : packet.storage;
    if (!proto::send_message(owner, Op::Registry, packet.body.b, send_fd)) return st::UNSUCCESSFUL;
    std::vector<u8> response;
    Op op{};
    int fd = -1;
    if (!proto::recv_message(owner, op, response, fd)) return st::UNSUCCESSFUL;
    return cm::wire::decode(response, fd, job.result);
}

void RegistryWorker::run(const std::string& root, const std::string& dir) {
    std::unique_ptr<cm::Manager> manager;
    NTSTATUS init_status = st::SUCCESS;
    if (owner < 0) {
        manager = std::make_unique<cm::Manager>();
        init_status = manager->init(root, dir);
    }
    for (;;) {
        Job job;
        {
            std::unique_lock guard(mutex);
            work.wait(guard, [&] { return stopping || !pending.empty(); });
            if (pending.empty()) return;
            job = std::move(pending.front());
            pending.pop_front();
        }
        if (!manager) job.status = forward(job);
        else if (!ok(init_status)) job.status = init_status;
        else job.status = manager->execute(job.request, job.result, job.event);
        if (job.event >= 0) ::close(job.event);
        if (job.client < 0) continue;
        {
            std::lock_guard guard(mutex);
            done.push_back(std::move(job));
        }
        while (::eventfd_write(ready, 1) < 0 && errno == EINTR) {}
    }
}

void RegistryWorker::complete(Server& srv) {
    eventfd_t count;
    while (::eventfd_read(ready, &count) < 0 && errno == EINTR) {}
    std::deque<Job> completed;
    {
        std::lock_guard guard(mutex);
        completed.swap(done);
    }
    for (auto& job : completed) {
        auto it = srv.ss.conns.find(job.client);
        const bool opened_tx = ok(job.status) && opens_transaction(job.request.op);
        if (it == srv.ss.conns.end() || it->second->serial != job.serial) {
            if (opened_tx) release_transaction(job.result.object);
            continue;
        }
        auto& conn = *it->second;
        auto& result = job.result;
        if (opened_tx && !conn.registry_peer) {
            auto tx = std::make_shared<ServerTransaction>(*this, result.object);
            result.object = srv.ss.add_object(tx);
            srv.ss.acquire(conn.pid, result.object);
        } else if (ok(job.status) && opens_key(job.request.op) && !conn.registry_peer) {
            auto key = std::make_shared<ServerKey>(*this, result.key);
            key->transaction = std::move(job.transaction);
            key->view = job.request.access & 0x300;
            result.object = srv.ss.add_object(key);
            srv.ss.acquire(conn.pid, result.object);
        }
        cm::wire::Packet packet;
        if (!cm::wire::encode(packet, job.status, result)) {
            if (opened_tx && conn.registry_peer) release_transaction(result.object);
            else if (result.object && !conn.registry_peer) srv.ss.release(conn.pid, result.object);
            srv.reply_status(conn, st::NO_MEMORY);
        } else {
            if (opened_tx && conn.registry_peer) conn.peer_transactions.insert(result.object);
            srv.reply(conn, packet.body, packet.storage);
        }
    }
}
}  // namespace nt::server
