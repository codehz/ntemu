#include "font_wire.h"
#include "fs.hpp"

#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <sys/mman.h>
#include <sys/pidfd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

namespace nt {
extern bool is_font_host;

namespace {
// One worker per process. Never reconnect: face IDs held by GDI objects are
// meaningful only for the lifetime of this particular DirectWrite factory.
FontMessage* mailbox;
int channel = -1;
int worker_fd = -1;

pid_t spawn_worker(int socket, int memory) {
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions)) return -1;
    posix_spawnattr_t attr;
    if (posix_spawnattr_init(&attr)) {
        posix_spawn_file_actions_destroy(&actions);
        return -1;
    }
    // First use can be inside a SIGSYS handler: exec preserves blocked signals.
    sigset_t empty;
    sigemptyset(&empty);
    pid_t child = -1;
    char* args[] = {const_cast<char*>("/proc/self/exe"), const_cast<char*>("--font-host"),
                    const_cast<char*>(fs_root().c_str()), nullptr};
    // socketpair was opened before memory, so memory cannot be fd 0 or 1.
    if (!posix_spawnattr_setsigmask(&attr, &empty) &&
        !posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSID) &&
        !posix_spawn_file_actions_adddup2(&actions, socket, 0) &&
        !posix_spawn_file_actions_adddup2(&actions, 0, 1) &&
        !posix_spawn_file_actions_adddup2(&actions, memory, 3) &&
        !posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0) &&
        !posix_spawn_file_actions_addclosefrom_np(&actions, 4)) {
        if (posix_spawn(&child, args[0], &actions, &attr, args, environ)) child = -1;
    }
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&actions);
    return child;
}

// Linux PDEATHSIG tracks the spawning *thread*. Spawn and reap on a dedicated
// thread so the worker survives exit of the first guest thread to use GDI.
struct Launch {
    int socket, memory;
    pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t ready = PTHREAD_COND_INITIALIZER;
    bool done = false;
};

void* supervise(void* arg) {
    auto& launch = *static_cast<Launch*>(arg);
    pid_t child = spawn_worker(launch.socket, launch.memory);
    pthread_mutex_lock(&launch.mutex);
    if (child > 0) {
        worker_fd = pidfd_open(child, 0);
        if (worker_fd < 0) kill(child, SIGKILL);
    }
    launch.done = true;
    pthread_cond_signal(&launch.ready);
    pthread_mutex_unlock(&launch.mutex);
    if (child > 0) {
        while (waitpid(child, nullptr, 0) < 0 && errno == EINTR) {}
    }
    return nullptr;
}

void start() {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair)) return;
    int memory = memfd_create("ntemu-font-mailbox", MFD_CLOEXEC);
    if (memory >= 0 && !ftruncate(memory, sizeof(FontMessage))) {
        void* view = mmap(nullptr, sizeof(FontMessage), PROT_READ | PROT_WRITE, MAP_SHARED, memory, 0);
        if (view != MAP_FAILED) {
            Launch launch{pair[1], memory};
            pthread_t thread;
            if (!pthread_create(&thread, nullptr, supervise, &launch)) {
                pthread_detach(thread);
                pthread_mutex_lock(&launch.mutex);
                while (!launch.done) pthread_cond_wait(&launch.ready, &launch.mutex);
                pthread_mutex_unlock(&launch.mutex);
            }
            pthread_cond_destroy(&launch.ready);
            pthread_mutex_destroy(&launch.mutex);
            if (worker_fd >= 0) {
                mailbox = static_cast<FontMessage*>(view);
                channel = pair[0];
            } else {
                munmap(view, sizeof(FontMessage));
            }
        }
    }
    if (memory >= 0) close(memory);
    close(pair[1]);
    if (channel < 0) close(pair[0]);
}

int exchange() {
    using namespace std::chrono;
    auto deadline = steady_clock::now() + seconds(15);
    unsigned char byte = 1;
    while (send(channel, &byte, 1, MSG_DONTWAIT | MSG_NOSIGNAL) != 1) {
        if (errno != EINTR || steady_clock::now() >= deadline) return -1;
    }
    pollfd socket{channel, POLLIN, 0};
    for (;;) {
        auto remaining = ceil<milliseconds>(deadline - steady_clock::now()).count();
        if (remaining <= 0) return -1;
        int ready = poll(&socket, 1, static_cast<int>(remaining));
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) return -1;
        ssize_t n = recv(channel, &byte, 1, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR) continue;
        return n == 1 && byte <= 1 ? byte : -1;
    }
}
}  // namespace

FontMessage* font_mailbox() {
    if (is_font_host) return nullptr;
    static bool attempted = false;
    if (!attempted) {
        attempted = true;
        start();
    }
    return mailbox;
}

bool font_request(FontOp op) {
    if (!mailbox) return false;
    mailbox->op = op;
    int reply = exchange();
    if (reply >= 0) return reply == 1;
    pidfd_send_signal(worker_fd, SIGKILL, nullptr, 0);
    close(worker_fd);
    close(channel);
    munmap(mailbox, sizeof(FontMessage));
    mailbox = nullptr;
    return false;
}
}  // namespace nt
