#include <sys/syscall.h>

#include "server_internal.hpp"
#include "restrictions_wire.hpp"
#include "file_security.hpp"

namespace nt::server {

namespace {

static bool requests_read(u32 access) {
    return (access & (0x1u | 0x20u | 0x80000000u | 0x20000000u | 0x10000000u)) != 0;
}
static bool requests_write(u32 access) {
    return (access & (0x2u | 0x4u | 0x40000000u | 0x10000000u)) != 0;
}
static bool requests_delete(u32 access) {
    return (access & (0x10000u | 0x10000000u)) != 0;
}

static bool share_conflict(u32 old_access, u32 old_share, u32 new_access, u32 new_share) {
    constexpr u32 kRead = 1, kWrite = 2, kDelete = 4;
    // Attribute-only opens do not participate in share access accounting.
    if (!requests_read(old_access) && !requests_write(old_access) && !requests_delete(old_access)) return false;
    if (!requests_read(new_access) && !requests_write(new_access) && !requests_delete(new_access)) return false;
    if (requests_read(new_access) && !(old_share & kRead)) return true;
    if (requests_write(new_access) && !(old_share & kWrite)) return true;
    if (requests_delete(new_access) && !(old_share & kDelete)) return true;
    if (requests_read(old_access) && !(new_share & kRead)) return true;
    if (requests_write(old_access) && !(new_share & kWrite)) return true;
    if (requests_delete(old_access) && !(new_share & kDelete)) return true;
    return false;
}

static NTSTATUS fs_errno_status(int e) {
    switch (e) {
    case ENOENT:
        return st::OBJECT_NAME_NOT_FOUND;
    case ENOTDIR:
        return st::OBJECT_PATH_NOT_FOUND;
    case EEXIST:
        return st::OBJECT_NAME_COLLISION;
    case EACCES:
    case EPERM:
        return st::ACCESS_DENIED;
    case EISDIR:
        return st::FILE_IS_A_DIRECTORY;
    case ENOTEMPTY:
        return st::DIRECTORY_NOT_EMPTY;
    case ENOSPC:
        return 0xC000007F;
    case EPIPE:
        return st::PIPE_BROKEN;
    }
    return st::UNSUCCESSFUL;
}

constexpr u32 kFileDeleteOnClose = 0x1000;

NTSTATUS check_group(KernelState& ss, FileId key, u32 access, u32 share) {
    auto git = ss.file_groups.find(key);
    if (git == ss.file_groups.end() || git->second.ids.empty()) return st::SUCCESS;
    if (git->second.delete_pending) return st::DELETE_PENDING;
    for (u64 id : git->second.ids) {
        auto o = ss.find_object(id);
        if (!o || o->type != ObjType::File) continue;
        auto f = std::static_pointer_cast<ServerFile>(o);
        if (share_conflict(f->access, f->share, access, share)) return st::SHARING_VIOLATION;
    }
    return st::SUCCESS;
}

bool matches(const std::string& path, FileId key) {
    struct stat sb{};
    return !::stat(path.c_str(), &sb) && FileId{sb.st_dev, sb.st_ino} == key;
}
} // namespace

struct FileWorker::Job {
    enum Phase { Begin, Probe, Commit, Dispose } phase = Begin;
    bool running = false;
    Op op = Op::ReleaseObject;
    int client = -1;
    u64 serial = 0, pid = 0, id = 0;
    struct Barrier {
        size_t remaining = 0;
        std::function<void()> notify;
    };
    std::shared_ptr<Barrier> barrier;
    std::string host, new_host, remove;
    std::u16string nt_path;
    u32 access = 0, disposition = 0, options = 0, share = 0, info = 0;
    cm::Subject subject{};
    std::vector<u8> supplied;
    bool dir = false, replaces = false, pending = false;
    FileId key{}, dest{};
    int fd = -1;
    NTSTATUS status = st::SUCCESS;

    Job() = default;
    Job(Conn& c, Op op) : op(op), client(c.fd), serial(c.serial), pid(c.pid) {}
    ~Job() {
        if (fd >= 0) ::close(fd);
    }

    Conn* connection(KernelState& ss) const {
        auto it = ss.conns.find(client);
        if (it == ss.conns.end()) return nullptr;
        auto* c = it->second.get();
        if (c->dead || c->serial != serial || c->pid != pid) return nullptr;
        auto p = ss.procs.find(pid);
        return p == ss.procs.end() || p->second->exited ? nullptr : c;
    }

    NTSTATUS prepare_open();
    NTSTATUS prepare_rename();
    void execute();
    void publish(Server&, Conn&);
    void renamed(KernelState&);
};

NTSTATUS FileWorker::Job::prepare_open() {
    NTSTATUS s;
    constexpr u32 kFileDir = 1, kFileNonDir = 0x40;
    constexpr u32 kDispOpen = 1, kDispCreate = 2, kDispOverwrite = 4;
    struct stat sb{};
    bool exists = ::stat(host.c_str(), &sb) == 0;
    if (!exists && errno != ENOENT) return fs_errno_status(errno);
    std::vector<u8> sd;
    auto authorize = [&]() -> NTSTATUS {
        if (sd.empty()) sd = cm::default_file_security();
        u32 granted = 0;
        auto status = cm::access_check(sd, access, granted, subject, cm::file_mapping, cm::subject_sid(subject));
        if (!ok(status)) return status;
        if ((options & kFileDeleteOnClose) && !requests_delete(granted)) return st::ACCESS_DENIED;
        access = granted;
        return st::SUCCESS;
    };
    if (exists) {
        if (disposition == kDispCreate) {
            return st::OBJECT_NAME_COLLISION;
        }
        if (S_ISDIR(sb.st_mode) && (options & kFileNonDir)) {
            return st::FILE_IS_A_DIRECTORY;
        }
        if (!S_ISDIR(sb.st_mode) && (options & kFileDir)) {
            return st::NOT_A_DIRECTORY;
        }
    } else {
        if (disposition == kDispOpen || disposition == kDispOverwrite) {
            return st::OBJECT_NAME_NOT_FOUND;
        }
        std::vector<u8> parent;
        s = disk::parent_security(host, parent, subject);
        if (ok(s)) {
            s = cm::create_file_security(parent, supplied, sd, subject, options & kFileDir);
        }
        if (ok(s)) s = authorize();
        if (!ok(s)) {
            return s;
        }
        if ((options & kFileDir) && ::mkdir(host.c_str(), 0755) != 0) {
            return errno == ENOENT ? st::OBJECT_PATH_NOT_FOUND : fs_errno_status(errno);
        }
    }
    dir = exists ? S_ISDIR(sb.st_mode) : (options & kFileDir) != 0;
    replaces = exists && !dir && (disposition == 0 || disposition == 4 || disposition == 5);
    info = exists ? 1 : 2; // FILE_OPENED / FILE_CREATED
    if (!exists && !dir) {
        fd = ::open(host.c_str(), O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0644);
        if (fd < 0) {
            return fs_errno_status(errno);
        }
    } else if (dir) {
        fd = ::open(host.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd < 0) {
            int error = errno;
            if (!exists) ::rmdir(host.c_str());
            return fs_errno_status(error);
        }
    } else {
        bool want_write =
            (access & (0x2u | 0x4u | 0x40000000u | 0x10000000u | 0x02000000u | 0x10000u | 0x100u)) != 0 || replaces;
        fd = ::open(host.c_str(), (want_write ? O_RDWR : O_RDONLY) | O_CLOEXEC);
        if (fd < 0) {
            return fs_errno_status(errno);
        }
    }
    struct stat fsb{};
    if (::fstat(fd, &fsb) != 0) return fs_errno_status(errno);
    key = {fsb.st_dev, fsb.st_ino};
    NTSTATUS cs;
    if (exists) {
        cs = disk::load(fd, sd, subject);
        if (ok(cs)) cs = authorize();
        // Overwrite and supersede require additional rights, not extra handle grants.
        if (ok(cs) && replaces) {
            u32 ignored;
            cs = cm::access_check(sd, disposition == 0 ? 0x10000 : 2, ignored, subject, cm::file_mapping,
                                  cm::subject_sid(subject));
        }
    } else
        cs = disk::store(fd, sd);

    if (!ok(cs) && !exists) remove = host;
    return cs;
}

NTSTATUS FileWorker::Job::prepare_rename() {
    std::vector<u8> parent;
    auto s = disk::parent_security(new_host, parent, subject);
    u32 granted;
    if (ok(s)) s = cm::access_check(parent, dir ? 4 : 2, granted, subject, cm::file_mapping, cm::subject_sid(subject));
    if (!ok(s)) return s;
    if (!matches(host, key)) return st::OBJECT_NAME_NOT_FOUND;
    struct stat sb{};
    if (replaces) {
        if (!::stat(new_host.c_str(), &sb)) {
            dest = {sb.st_dev, sb.st_ino};
            return disk::check_path(new_host, 0x10000, subject);
        }
        if (errno != ENOENT) return fs_errno_status(errno);
    }
    return st::SUCCESS;
}

// No connection, object or kernel state is touched on this thread.
void FileWorker::Job::execute() {
    if (phase == Dispose) {
        if (!remove.empty() && matches(remove, key)) {
            if (dir)
                ::rmdir(remove.c_str());
            else
                ::unlink(remove.c_str());
        }
        ::close(fd);
        fd = -1;
    } else if (phase == Probe) {
        status = op == Op::OpenFile ? prepare_open() : prepare_rename();
    } else if (op == Op::OpenFile) {
        if (::ftruncate(fd, 0))
            status = fs_errno_status(errno);
        else
            info = disposition == 0 ? 0 : 3;
    } else {
        // Never replace a different entry than the one authorized by the reactor.
        if (!matches(host, key) || (dest != FileId{} && !matches(new_host, dest)))
            status = st::OBJECT_NAME_NOT_FOUND;
        else if (::syscall(SYS_renameat2, AT_FDCWD, host.c_str(), AT_FDCWD, new_host.c_str(),
                           dest == FileId{} ? RENAME_NOREPLACE : 0))
            status = fs_errno_status(errno);
    }
}

void FileWorker::Job::publish(Server& srv, Conn& conn) {
    auto& ss = srv.ss;
    auto sf = std::make_shared<ServerFile>();
    sf->key = key;
    sf->fd = fd;
    fd = -1;
    sf->host_path = host;
    sf->nt_path = nt_path;
    sf->access = access;
    sf->share = share;
    sf->options = options;
    sf->directory = dir;
    auto& grp = ss.file_groups[key];
    grp.host_path = host;
    if (options & kFileDeleteOnClose) grp.delete_pending = true;
    u64 id = ss.add_object(sf);
    grp.ids.insert(id);
    ss.acquire(conn.pid, id);
    BufOut o;
    o.w32(st::SUCCESS);
    o.w64(id);
    o.w32(info);
    o.w32(access);
    o.w8(dir ? 1 : 0);
    o.w8(grp.delete_pending ? 1 : 0);
    srv.reply(conn, o, sf->fd);
}

void FileWorker::Job::renamed(KernelState& ss) {
    auto git = ss.file_groups.find(key);
    if (git != ss.file_groups.end()) {
        if (git->second.host_path == host) git->second.host_path = new_host;
        for (u64 fid : git->second.ids) {
            auto o = ss.find_object(fid);
            if (!o || o->type != ObjType::File) continue;
            auto f = std::static_pointer_cast<ServerFile>(o);
            if (f->host_path == host) {
                f->host_path = new_host;
                f->nt_path = nt_path;
            }
        }
    }
}

FileWorker::FileWorker() = default;
FileWorker::~FileWorker() {
    {
        std::lock_guard lock(mutex);
        stopping = true;
    }
    work.notify_all();
    for (auto& w : workers)
        if (w.joinable()) w.join();
    if (ready >= 0) ::close(ready);
}

bool FileWorker::start() {
    ready = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (ready < 0) return false;
    for (auto& w : workers)
        w = std::thread(&FileWorker::run, this);
    return true;
}

void FileWorker::run() {
    for (;;) {
        Job* job;
        {
            std::unique_lock lock(mutex);
            work.wait(lock, [&] { return stopping || !pending.empty(); });
            if (pending.empty()) return;
            job = pending.front();
            pending.pop_front();
        }
        job->execute();
        bool wake;
        {
            std::lock_guard lock(mutex);
            wake = done.empty();
            done.push_back(job);
        }
        if (wake) {
            while (::eventfd_write(ready, 1) < 0 && errno == EINTR) {}
        }
    }
}

void FileWorker::complete(Server& srv) {
    // Read before draining: a later enqueue either joins this batch or wakes the next.
    eventfd_t count;
    while (::eventfd_read(ready, &count) < 0 && errno == EINTR) {
    }
    {
        std::lock_guard lock(mutex);
        for (auto* j : done)
            j->running = false;
        done.clear();
    }
    // Deferred closes and alias retries also signal ready, even with no completions.
    schedule(srv);
}

void FileWorker::dispatch(Server& srv, Conn& conn, Op op, BufIn& in) {
    auto& j = jobs.emplace_back(conn, op);
    NTSTATUS s = st::SUCCESS;
    if (op == Op::OpenFile) {
        j.host = in.rbytes();
        j.nt_path = in.rstr();
        j.access = in.r32();
        j.disposition = in.r32();
        j.options = in.r32();
        j.share = in.r32();
        in.r32(); // file attributes
        j.subject = {in.r32(), in.r32()};
        j.subject.integrity = in.r32();
        j.subject.service_account = in.r8();
        if (!restrictions_wire::get(in, j.subject.restrictions)) s = st::INVALID_PARAMETER;
        j.subject.default_dacl = restrictions_wire::get_dacl(in);
        if (j.host.empty()) s = st::INVALID_PARAMETER;
        if (in.ok) j.supplied.assign(in.p + in.at, in.p + in.n);
    } else {
        j.id = in.r64();
        if (op == Op::RenameFile) {
            j.new_host = in.rbytes();
            j.nt_path = in.rstr();
            j.replaces = in.r8();
            j.subject = {in.r32(), in.r32()};
            j.subject.integrity = in.r32();
            j.subject.service_account = in.r8();
            if (!restrictions_wire::get(in, j.subject.restrictions)) s = st::INVALID_PARAMETER;
        } else if (op == Op::SetFileDelete)
            j.pending = in.r8();
        auto obj = srv.lookup_held(conn, j.id, ObjType::File, s);
        if (obj) {
            auto f = std::static_pointer_cast<ServerFile>(obj);
            if (op != Op::QueryFile && !requests_delete(f->access)) s = st::ACCESS_DENIED;
            j.dir = f->directory;
            j.key = f->key;
        }
    }
    if (!in.ok || !conn.pid) s = st::INVALID_PARAMETER;
    if (ok(s) && (op == Op::OpenFile || op == Op::RenameFile)) {
        auto pit = srv.ss.procs.find(conn.pid);
        // A resolver may inspect the server image on behalf of the caller.
        // Never extend this to create, overwrite, delete or writable opens.
        constexpr u32 read_image = 0xa0000000u | cm::file_mapping.read | cm::file_mapping.execute;
        bool probe = conn.mapper_request && op == Op::OpenFile && j.disposition == 1 &&
            !(j.access & ~read_image) && !(j.options & kFileDeleteOnClose);
        bool delegated = probe && srv.filtered_caller(conn, j.subject);
        const auto* sender = pit == srv.ss.procs.end() ? nullptr : pit->second.get();
        const auto* primary = sender ? sender->logon.get() : nullptr;
        if (!sender || sender->exited || (!delegated &&
            ((primary && j.subject.integrity > primary->integrity) ||
             !restrictions_wire::sender_matches(primary ? &primary->restrictions : nullptr, j.subject.restrictions))))
            s = st::ACCESS_DENIED;
        else if (auto account = j.subject.service_account; account && !(probe && srv.service_logon_read(conn, j.subject, true))) {
            // Only the account selector crosses the wire. Bind service SIDs
            // and enabled groups to the server's authenticated logon token.
            const auto* principal = sender;
            if (probe && (account == 19 || account == 20) && account != sender->account) {
                // RpcSs reopens the image while the RunAs server registers.
                // Only the pending registrant can supply the service identity.
                if (auto source = srv.registration_client(conn.pid, conn.mapper_request);
                    source && source->account == account && source->logon->groups == j.subject.groups &&
                    source->logon->privileges == j.subject.privileges && source->logon->integrity == j.subject.integrity &&
                    source->logon->restrictions == j.subject.restrictions) principal = source;
            }
            const auto& token = principal->logon;
            if (account == 18) {
                if (!std::ranges::equal(principal->identity, kLocalSystemSid)) s = st::ACCESS_DENIED;
                j.subject.system = true;
            } else if (!token || account != token->service_account()) s = st::ACCESS_DENIED;
            if (token) {
                j.subject.service_sid = token->service_sid;
                j.subject.extra_sids = token->extra_sids;
                j.subject.groups &= ~cm::service_groups | token->groups;
            }
        }
    }
    if (!ok(s)) {
        jobs.pop_back();
        return srv.reply_status(conn, s);
    }
    if (j.id) srv.ss.pin(j.id);
    schedule(srv);
}

void FileWorker::release(Server& srv, Conn& conn, u64 id) {
    auto& j = jobs.emplace_back(conn, Op::ReleaseObject);
    j.id = id;
    j.key = std::static_pointer_cast<ServerFile>(srv.ss.find_object(id))->key;
    // Drop the caller's locks immediately but queue the last reference in order.
    srv.ss.pin(id);
    srv.ss.release(conn.pid, id);
    schedule(srv);
}

bool FileWorker::defer_close(u64 id) {
    if (releasing && releasing->id == id) return false;
    jobs.emplace_back().id = id;
    while (::eventfd_write(ready, 1) < 0 && errno == EINTR) {}
    return true;
}

// Called on the reactor immediately after dropping a process's references.
// Only wait for its own requests and the implicit closes they just queued.
void FileWorker::after_release(u64 pid, std::function<void()> notify) {
    std::shared_ptr<Job::Barrier> barrier;
    for (auto& job : jobs) {
        if (job.barrier || (job.pid != pid && job.pid != 0)) continue;
        if (!barrier) barrier = std::make_shared<Job::Barrier>();
        job.barrier = barrier;
        ++barrier->remaining;
    }
    if (barrier) barrier->notify = std::move(notify);
    else notify();
}

void FileWorker::close_file(ServerFile& f, std::string remove) {
    auto& j = *releasing;
    j.host = f.host_path;
    j.key = f.key;
    j.dir = f.directory;
    j.remove = std::move(remove);
    j.fd = f.fd;
    f.fd = -1;
}

// FIFO for overlapping paths, including both sides of a rename. Probes run
// concurrently elsewhere. Once an inode is known, reserve it across the
// destructive phase as well: hard links must not bypass share checks.
void FileWorker::schedule(Server& srv) {
    auto& ss = srv.ss;
    std::set<std::string_view> paths;
    std::map<FileId, Job*> owners;
    for (auto& j : jobs) {
        if (j.phase == Job::Commit || j.phase == Job::Dispose) {
            owners[j.key] = &j;
            if (j.dest != FileId{}) owners[j.dest] = &j;
        }
    }
    for (auto it = jobs.begin(); it != jobs.end();) {
        auto& j = *it;
        auto defer = [&] {
            paths.insert(j.host);
            if (!j.new_host.empty()) paths.insert(j.new_host);
            if (!j.remove.empty()) paths.insert(j.remove);
            ++it;
        };
        if (j.running) {
            // Probe outputs (including key and remove) are worker-owned.
            paths.insert(j.host);
            if (!j.new_host.empty()) paths.insert(j.new_host);
            if (j.phase == Job::Dispose && !j.remove.empty()) paths.insert(j.remove);
            ++it;
            continue;
        }
        auto busy = [&](FileId key) {
            auto i = owners.find(key);
            return key != FileId{} && i != owners.end() && i->second != &j;
        };
        std::shared_ptr<ServerFile> file;
        if (j.phase == Job::Begin && j.id) {
            file = std::static_pointer_cast<ServerFile>(ss.find_object(j.id));
            j.key = file->key;
            j.host = file->host_path;
        }
        if ((j.phase == Job::Begin &&
             (paths.contains(j.host) || paths.contains(j.new_host) || paths.contains(j.remove))) ||
            busy(j.key) || busy(j.dest)) {
            defer();
            continue;
        }
        auto* conn = j.connection(ss);
        bool submit = false;
        if (j.phase == Job::Begin && conn) {
            if (j.op == Op::OpenFile || j.op == Op::RenameFile) {
                j.phase = Job::Probe;
                submit = true;
            } else if (j.op == Op::SetFileDelete || j.op == Op::QueryFile) {
                auto& g = ss.file_groups.at(j.key);
                if (j.op == Op::SetFileDelete) {
                    g.delete_pending = j.pending;
                    if (j.pending) g.host_path = j.host;
                } else {
                    BufOut o;
                    o.w32(st::SUCCESS);
                    o.w8(g.delete_pending);
                    o.wstr(file->nt_path);
                    srv.reply(*conn, o);
                    conn = nullptr;
                    j.client = -1;
                }
            }
        } else if (j.phase == Job::Probe && ok(j.status)) {
            if (j.op == Op::OpenFile)
                j.status = check_group(ss, j.key, j.access, j.share);
            else if (j.dest != FileId{} && j.dest != j.key)
                j.status = check_group(ss, j.dest, 0x10000, 7);
            if (conn && ok(j.status) && (j.op == Op::RenameFile || j.replaces)) {
                j.phase = Job::Commit;
                submit = true;
            }
        } else if (j.phase == Job::Commit && j.op == Op::RenameFile && ok(j.status)) {
            // The rename already happened, even if the caller disconnected.
            j.renamed(ss);
        }
        if (!submit) {
            if (j.id) {
                releasing = &j;
                ss.unpin(j.id);
                releasing = nullptr;
                j.id = 0;
            }
            if (j.op == Op::OpenFile && j.phase != Job::Dispose && conn && ok(j.status)) {
                j.publish(srv, *conn);
            } else if (j.fd >= 0) {
                if (j.op == Op::OpenFile && ok(j.status) && (j.options & kFileDeleteOnClose)) {
                    auto group = ss.file_groups.find(j.key);
                    if (group == ss.file_groups.end())
                        j.remove = j.host;
                    else {
                        group->second.delete_pending = true;
                        group->second.host_path = j.host;
                    }
                }
                j.phase = Job::Dispose;
                submit = true;
            } else if (conn)
                srv.reply_status(*conn, j.status);
        }
        if (!submit) {
            // An earlier probe may already be waiting on this alias.
            if (owners.erase(j.key) && it != jobs.begin()) {
                while (::eventfd_write(ready, 1) < 0 && errno == EINTR) {}
            }
            if (j.dest != FileId{}) owners.erase(j.dest);
            if (j.barrier && !--j.barrier->remaining) j.barrier->notify();
            it = jobs.erase(it);
            continue;
        }
        if (j.phase != Job::Probe) {
            owners[j.key] = &j;
            if (j.dest != FileId{}) owners[j.dest] = &j;
        }
        defer();
        j.running = true;
        {
            std::lock_guard lock(mutex);
            pending.push_back(&j);
        }
        work.notify_one();
    }
}
} // namespace nt::server
