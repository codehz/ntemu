#pragma once
#include <condition_variable>
#include <deque>
#include <list>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include "protocol.hpp"

namespace nt::server {
struct Conn;
struct Server;
struct ServerFile;

struct FileWorker {
    FileWorker();
    ~FileWorker();
    int ready = -1;
    bool start();
    bool idle() const { return jobs.empty(); }
    void dispatch(Server&, Conn&, proto::Op, proto::BufIn&);
    void release(Server&, Conn&, u64 id);
    bool defer_close(u64 id);
    void close_file(ServerFile&, std::string remove);
    void after_release(u64 pid, std::function<void()> notify);
    void complete(Server&);

private:
    struct Job;
    // Only the reactor owns jobs. Workers borrow a job until they put it in done.
    std::list<Job> jobs;
    Job* releasing = nullptr;
    void schedule(Server&);
    void run();
    std::mutex mutex;
    std::condition_variable work;
    std::deque<Job*> pending, done;
    bool stopping = false;
    std::thread workers[3];
};
}  // namespace nt::server
