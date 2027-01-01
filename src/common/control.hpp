#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace nt::control {

inline constexpr char socket_name[] = "control.sock";

enum class Op : uint32_t { Status, Shutdown, Launch, Ps, Ready, Exit, Error };

struct Packet {
    Op op = Op::Error;
    uint32_t status = 0;
    uint64_t boot = 0, pid = 0;
    // Required runtime identity for profile requests; empty for direct instance access.
    std::string profile;
    std::string data;
    // Owned until destruction or replacement. Set an entry to -1 to take it.
    std::vector<int> fds;

    Packet() = default;
    ~Packet();
    Packet(const Packet&) = delete;
    Packet& operator=(const Packet&) = delete;
    Packet(Packet&&) noexcept = default;
    Packet& operator=(Packet&& other) noexcept;
};

// Sending borrows descriptors. Both operations honor O_NONBLOCK; the server
// can also pass MSG_DONTWAIT for a single receive on a blocking socket.
bool send(int sock, Op op, uint32_t status = 0, uint64_t boot = 0, uint64_t pid = 0,
          std::string_view data = {}, std::span<const int> fds = {}, std::string_view profile = {});
bool receive(int sock, Packet& out);
bool receive(int sock, Packet& out, int flags);

int connect_instance(const std::string& directory);
// Borrows dirfd. The caller removes stale socket nodes before binding.
int listen_instance(int dirfd);

}  // namespace nt::control
