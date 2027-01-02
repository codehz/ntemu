#include "server_internal.hpp"
#include "cm_manager.hpp"
#include "key_security.hpp"
#include "restrictions_wire.hpp"
#include "process_start.hpp"
#include <algorithm>
#include <cstring>
#include <latch>
#include <sys/stat.h>

#include <sys/eventfd.h>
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

NTSTATUS driver_image(const RegValue& value, std::u16string& image) {
    if ((value.type != 1 && value.type != 2) || value.data.empty() || value.data.size() % 2)
        return st::INVALID_PARAMETER;
    std::u16string path(value.data.size() / 2, u'\0');
    std::memcpy(path.data(), value.data.data(), value.data.size());
    if (path.back() == u'\0') path.pop_back();
    if (path.empty() || path.find(u'\0') != path.npos) return st::INVALID_PARAMETER;

    std::replace(path.begin(), path.end(), u'/', u'\\');
    constexpr std::u16string_view root = u"%SYSTEMROOT%";
    if (path.size() > root.size() && path[root.size()] == u'\\' && upcase(path.substr(0, root.size())) == root)
        path.replace(0, root.size(), u"\\SystemRoot");
    else if (path.front() != u'\\' && (path.size() < 2 || path[1] != u':'))
        path.insert(0, u"\\SystemRoot\\");
    if (path.size() > 32767) return st::NAME_TOO_LONG;
    image = std::move(path);
    return st::SUCCESS;
}

NTSTATUS read_driver(cm::Manager& manager, const std::u16string& service, std::u16string& image) {
    cm::Request req;
    req.name = u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\" + service;
    req.subject.system = true;
    req.subject.integrity = 0x4000;
    req.access = 1; // KEY_QUERY_VALUE
    cm::Reply out;
    auto status = manager.execute(req, out);
    if (status != st::SUCCESS) return status;

    req.key = out.key.id;
    req.op = Command::QueryMultiple;
    req.names = {u"Type", u"Start"};
    status = manager.execute(req, out);
    if (status == st::OBJECT_NAME_NOT_FOUND) return st::INVALID_PARAMETER;
    if (status != st::SUCCESS) return status;
    u32 type, start;
    auto dword = [](const RegValue& v, u32& n) {
        if (v.type != 4 || v.data.size() != sizeof(n)) return false;
        std::memcpy(&n, v.data.data(), sizeof(n));
        return true;
    };
    if (!dword(out.values[0], type) || !dword(out.values[1], start)) return st::INVALID_PARAMETER;
    if (type != 1) return st::NOT_SUPPORTED;
    if (start == 4) return 0xC000036B; // STATUS_DRIVER_BLOCKED
    if (start > 3) return st::INVALID_PARAMETER;

    req.op = Command::QueryValue;
    req.name = u"ImagePath";
    out.values.clear();
    status = manager.execute(req, out);
    if (status == st::OBJECT_NAME_NOT_FOUND) {
        image = u"\\SystemRoot\\System32\\drivers\\" + service + u".sys";
        return st::SUCCESS;
    }
    return status == st::SUCCESS ? driver_image(out.values.front(), image) : status;
}
}  // namespace

bool RegistryWorker::start(const std::string& root, const std::string& dir, TraceState& trace) {
    ready = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (ready < 0) return false;
    // Publish the recovered boot sessions before the server accepts trace RPCs.
    std::latch initialized(1);
    thread = std::thread([this, root, dir, &trace, &initialized] {
        cm::Manager manager;
        const auto status = manager.init(root, dir);
        // Older installations have AutoLogger keys but no EventLog consumer.
        struct stat service{};
        if (ok(status) && ::stat((root + "/Windows/System32/wevtsvc.dll").c_str(), &service) == 0 &&
            S_ISREG(service.st_mode))
            load_auto_loggers(manager, trace);
        initialized.count_down();
        run(manager, status);
    });
    initialized.wait();
    return true;
}

RegistryWorker::~RegistryWorker() {
    {
        std::lock_guard guard(mutex);
        stopping = true;
    }
    work.notify_one();
    if (thread.joinable()) thread.join();
    // Drop job pins while the worker is still valid.
    done.clear();
    if (ready >= 0) ::close(ready);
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

void RegistryWorker::driver_service(Conn& conn, std::u16string service) {
    Job job;
    job.client = conn.fd;
    job.serial = conn.serial;
    job.service = std::move(service);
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
    {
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
            if (!matches(sender) && !(r.op == Command::Open && !(r.access & ~(read_key | wow_views)) &&
                                      srv.service_logon_read(conn, r.subject, false))) {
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

void RegistryWorker::run(cm::Manager& manager, NTSTATUS init_status) {
    for (;;) {
        Job job;
        {
            std::unique_lock guard(mutex);
            work.wait(guard, [&] { return stopping || !pending.empty(); });
            if (pending.empty()) return;
            job = std::move(pending.front());
            pending.pop_front();
        }
        if (!ok(init_status)) job.status = init_status;
        else if (!job.service.empty()) job.status = read_driver(manager, job.service, job.image);
        else job.status = manager.execute(job.request, job.result, job.event);
        if (job.event >= 0) ::close(job.event);
        if (job.client < 0) continue;
        bool wake;
        {
            std::lock_guard guard(mutex);
            wake = done.empty();
            done.push_back(std::move(job));
        }
        if (wake) {
            while (::eventfd_write(ready, 1) < 0 && errno == EINTR) {}
        }
    }
}

void RegistryWorker::complete(Server& srv) {
    // Read before swapping so we never consume the next batch's wakeup.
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
        if (!job.service.empty()) {
            srv.driver_configured(conn, std::move(job.service), job.status, std::move(job.image));
            continue;
        }
        auto& result = job.result;
        if (opened_tx) {
            auto tx = std::make_shared<ServerTransaction>(*this, result.object);
            result.object = srv.ss.add_object(tx);
            srv.ss.acquire(conn.pid, result.object);
        } else if (ok(job.status) && (opens_key(job.request.op) ||
                   (job.request.op == Command::LoadHive && job.request.access))) {
            auto key = std::make_shared<ServerKey>(*this, result.key);
            key->transaction = std::move(job.transaction);
            key->view = job.request.access & 0x300;
            result.object = srv.ss.add_object(key);
            srv.ss.acquire(conn.pid, result.object);
        }
        cm::wire::Packet packet;
        if (!cm::wire::encode(packet, job.status, result)) {
            if (result.object) srv.ss.release(conn.pid, result.object);
            srv.reply_status(conn, st::NO_MEMORY);
        } else {
            srv.reply(conn, packet.body, packet.storage);
        }
    }
}
}  // namespace nt::server
