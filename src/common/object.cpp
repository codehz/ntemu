#include "object.hpp"

#include <sys/mman.h>
#include <unistd.h>

#include "ntsync.hpp"

namespace nt {

Object::~Object() {
    if (sync_fd >= 0) ::close(sync_fd);
}

Thread::~Thread() {
    if (alert_fd >= 0) ::close(alert_fd);
    if (stop_fd >= 0) ::close(stop_fd);
    if (suspend_gate) ::munmap(suspend_gate, 0x1000);
}

void Thread::close_alerts() {
    std::lock_guard lk(alert_mu);
    exited = true;
    apcs.clear();
    // A concurrent wait may still be using these descriptors. Wake it, and
    // let the thread object's final reference close the descriptors.
    if (alert_fd >= 0) ntsync::event_set(alert_fd);
    if (stop_fd >= 0) ntsync::event_set(stop_fd);
    address_cv.notify_all();
}

const char* type_name(ObjType t) {
    static const char* names[] = {"File", "Directory", "SymbolicLink", "Section", "Event", "Mutant",
                                  "Semaphore", "Timer", "Key", "Process", "Thread", "Token",
                                  "IoCompletion", "Port", "Pipe", "Other", "WaitCompletionPacket", "TpWorkerFactory",
                                  "RegistryTransaction", "Job", "WindowStation", "Desktop", "File", "Driver", "Session", "Device"};
    return names[static_cast<int>(t)];
}

File::~File() {
    if (fd >= 0 && owns_fd) ::close(fd);
    if (local_close_fd >= 0) ::close(local_close_fd);
}

// SCM_RIGHTS preserves the open file description, including its current offset.
i64 File::pos() const {
    return dev == Dev::Disk && !directory ? ::lseek(fd, 0, SEEK_CUR) : 0;
}

bool File::set_pos(i64 p) {
    return dev == Dev::Disk && !directory && ::lseek(fd, p, SEEK_SET) >= 0;
}

bool transferable(const Object& obj) {
    return obj.server_obj && transferable_type(obj.type);
}

}  // namespace nt
