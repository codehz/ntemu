#include "ntsync.hpp"

#include <cerrno>
#include <fcntl.h>
#include <linux/ntsync.h>
#include <sys/ioctl.h>
#include <unistd.h>

namespace nt::ntsync {

namespace {

int ioctl_result(int r) {
    return r < 0 ? -errno : r;
}

int ioctl_status(int r) {
    return r < 0 ? -errno : 0;
}

}  // namespace

int open_device() {
    int fd = ::open("/dev/ntsync", O_RDWR | O_CLOEXEC);
    return fd >= 0 ? fd : -errno;
}

int create_event(int dev, bool manual, bool initial) {
    ntsync_event_args a{};
    a.manual = manual ? 1u : 0u;
    a.signaled = initial ? 1u : 0u;
    return ioctl_result(::ioctl(dev, NTSYNC_IOC_CREATE_EVENT, &a));
}

int create_mutex(int dev, uint32_t owner, uint32_t count) {
    ntsync_mutex_args a{};
    a.owner = owner;
    a.count = count;
    return ioctl_result(::ioctl(dev, NTSYNC_IOC_CREATE_MUTEX, &a));
}

int create_semaphore(int dev, uint32_t count, uint32_t max) {
    ntsync_sem_args a{};
    a.count = count;
    a.max = max;
    return ioctl_result(::ioctl(dev, NTSYNC_IOC_CREATE_SEM, &a));
}

int event_set(int obj, bool* prev) {
    uint32_t v = 0;
    int r = ioctl_status(::ioctl(obj, NTSYNC_IOC_EVENT_SET, &v));
    if (r == 0 && prev) *prev = v != 0;
    return r;
}

int event_reset(int obj, bool* prev) {
    uint32_t v = 0;
    int r = ioctl_status(::ioctl(obj, NTSYNC_IOC_EVENT_RESET, &v));
    if (r == 0 && prev) *prev = v != 0;
    return r;
}

int event_pulse(int obj, bool* prev) {
    uint32_t v = 0;
    int r = ioctl_status(::ioctl(obj, NTSYNC_IOC_EVENT_PULSE, &v));
    if (r == 0 && prev) *prev = v != 0;
    return r;
}

int event_read(int obj, bool& manual, bool& signaled) {
    ntsync_event_args a{};
    int r = ioctl_status(::ioctl(obj, NTSYNC_IOC_EVENT_READ, &a));
    if (r == 0) {
        manual = a.manual != 0;
        signaled = a.signaled != 0;
    }
    return r;
}

int mutex_unlock(int obj, uint32_t owner, uint32_t* prev) {
    ntsync_mutex_args a{};
    a.owner = owner;
    int r = ioctl_status(::ioctl(obj, NTSYNC_IOC_MUTEX_UNLOCK, &a));
    if (r == 0 && prev) *prev = a.count;
    return r;
}

int mutex_kill(int obj, uint32_t owner) {
    uint32_t o = owner;
    return ioctl_status(::ioctl(obj, NTSYNC_IOC_MUTEX_KILL, &o));
}

int mutex_read(int obj, uint32_t& owner, uint32_t& count) {
    ntsync_mutex_args a{};
    int r = ioctl_status(::ioctl(obj, NTSYNC_IOC_MUTEX_READ, &a));
    owner = a.owner;
    count = a.count;
    return r;
}

int semaphore_release(int obj, uint32_t count, uint32_t* prev) {
    uint32_t c = count;
    int r = ioctl_status(::ioctl(obj, NTSYNC_IOC_SEM_RELEASE, &c));
    if (r == 0 && prev) *prev = c;
    return r;
}

int semaphore_read(int obj, uint32_t& count, uint32_t& max) {
    ntsync_sem_args a{};
    int r = ioctl_status(::ioctl(obj, NTSYNC_IOC_SEM_READ, &a));
    if (r == 0) {
        count = a.count;
        max = a.max;
    }
    return r;
}

namespace {

int wait_common(int dev, unsigned long request, const int* objs, uint32_t count, uint32_t owner,
                uint64_t timeout_ns, uint32_t* index, int alert) {
    ntsync_wait_args a{};
    a.timeout = timeout_ns;
    a.objs = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(objs));
    a.count = count;
    a.owner = owner;
    a.flags = 0;
    a.alert = alert;
    a.pad = 0;
    int r = ioctl_status(::ioctl(dev, request, &a));
    if (index) *index = a.index;
    return r;
}

}  // namespace

int wait_any(int dev, const int* objs, uint32_t count, uint32_t owner, uint64_t timeout_ns, uint32_t* index, int alert) {
    return wait_common(dev, NTSYNC_IOC_WAIT_ANY, objs, count, owner, timeout_ns, index, alert);
}

int wait_all(int dev, const int* objs, uint32_t count, uint32_t owner, uint64_t timeout_ns, uint32_t* index, int alert) {
    return wait_common(dev, NTSYNC_IOC_WAIT_ALL, objs, count, owner, timeout_ns, index, alert);
}

}  // namespace nt::ntsync
