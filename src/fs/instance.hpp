#pragma once
#include <string>
#include <sys/un.h>

namespace nt {

struct InstancePaths {
    std::string root;      // Private C: snapshot, also the server handshake identity.
    std::string registry;  // Snapshots, journal and ownership lock outside C:.
    std::string directory;
    bool provisioning = false;
};

// Only launchers select storage. Exec'd helpers inherit the resolved paths.
bool prepare_instance(InstancePaths& paths, const std::string& installation,
                      const std::string& instance);

inline constexpr char server_socket[] = "server.sock";
sockaddr_un instance_address(int directory_fd);

// Called only during first use, before the private snapshot is published.
void provision_administrator(const std::string& source, const std::string& stage);

inline bool under_path(const std::string& path, const std::string& base) {
    return !base.empty() && path.starts_with(base) && (path.size() == base.size() || path[base.size()] == '/');
}

}  // namespace nt
