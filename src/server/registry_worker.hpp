#pragma once
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>

#include "registry_wire.hpp"

namespace nt::server {
struct Conn;
struct Server;

struct ServerTransaction;

struct RegistryWorker {
    int listener = -1, ready = -1;
    ~RegistryWorker();
    bool start(const std::string& root, const std::string& dir);
    void accept_peer(Server&);
    void dispatch(Server&, Conn&, proto::BufIn&, int);
    void complete(Server&);
    void cancel(const std::u16string& token);
    void release_transaction(u64 id);

private:
    struct Job {
        cm::Request request;
        cm::Reply result;
        NTSTATUS status = st::UNSUCCESSFUL;
        int event = -1, client = -1;
        u64 serial = 0;
        std::shared_ptr<ServerTransaction> transaction;
    };
    int lock_fd = -1, owner = -1;
    std::string socket_path;
    std::mutex mutex;
    std::condition_variable work;
    std::deque<Job> pending, done;
    bool stopping = false;
    std::thread thread;

    bool elect(const std::string& dir);
    void run(const std::string& root, const std::string& dir);
    void submit(Job&&);
    NTSTATUS forward(Job&);
};
}  // namespace nt::server
