#pragma once
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>

#include "registry_wire.hpp"

namespace nt::cm { class Manager; }

namespace nt::server {
struct Conn;
struct Server;
struct TraceState;

struct ServerTransaction;

struct RegistryWorker {
    int ready = -1;
    ~RegistryWorker();
    bool start(const std::string& root, const std::string& dir, TraceState& trace);
    void dispatch(Server&, Conn&, proto::BufIn&, int);
    void driver_service(Conn& conn, std::u16string service);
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
        std::u16string service, image;
    };
    std::mutex mutex;
    std::condition_variable work;
    std::deque<Job> pending, done;
    bool stopping = false;
    std::thread thread;

    static void load_auto_loggers(cm::Manager&, TraceState&);
    void run(cm::Manager&, NTSTATUS init_status);
    void submit(Job&&);
};
}  // namespace nt::server
