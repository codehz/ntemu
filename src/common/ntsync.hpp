// Thin wrappers around the Linux ntsync ioctl interface. Every waitable NT object is a
// ntsync file descriptor; waits run on the shared /dev/ntsync device descriptor.
#pragma once
#include <cstdint>

namespace nt::ntsync {

// Returns a device fd or a negative errno.
int open_device();

// All create calls return an object fd or a negative errno.
int create_event(int dev, bool manual, bool initial);
int create_mutex(int dev, uint32_t owner, uint32_t count);
int create_semaphore(int dev, uint32_t count, uint32_t max);

// Other calls return 0 on success or a negative errno.
int event_set(int obj, bool* prev = nullptr);
int event_reset(int obj, bool* prev = nullptr);
int event_pulse(int obj, bool* prev = nullptr);
int event_read(int obj, bool& manual, bool& signaled);

int mutex_unlock(int obj, uint32_t owner, uint32_t* prev = nullptr);
int mutex_kill(int obj, uint32_t owner);
// Returns -EOWNERDEAD for an abandoned mutex; owner and count are still filled.
int mutex_read(int obj, uint32_t& owner, uint32_t& count);

int semaphore_release(int obj, uint32_t count, uint32_t* prev = nullptr);
int semaphore_read(int obj, uint32_t& count, uint32_t& max);

// timeout_ns is absolute CLOCK_MONOTONIC nanoseconds, or UINT64_MAX for infinite.
// Returns 0 on success, -EOWNERDEAD if an acquired mutex was abandoned, or a
// negative errno. index is filled on success and for -EOWNERDEAD.
// A nonzero alert event can interrupt either wait, returning index == count.
int wait_any(int dev, const int* objs, uint32_t count, uint32_t owner, uint64_t timeout_ns, uint32_t* index, int alert = 0);
int wait_all(int dev, const int* objs, uint32_t count, uint32_t owner, uint64_t timeout_ns, uint32_t* index, int alert = 0);

}  // namespace nt::ntsync
