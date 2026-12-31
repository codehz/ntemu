#pragma once
#include <string>

namespace nt {

struct InstancePaths {
    std::string root;      // Private C: snapshot, also the server handshake identity.
    std::string registry;  // Owner socket, lock, snapshots and journal outside C:.
    std::string socket;
};

// Only launchers select storage. Exec'd helpers inherit the resolved paths.
bool prepare_instance(InstancePaths& paths, const std::string& installation,
                      const std::string& instance, const std::string& socket);

// Run setup in an unpublished snapshot; never reuse an existing destination.
using InstanceSetup = void (*)(const std::string& source, const std::string& stage);
bool create_instance(const std::string& installation, const std::string& instance, InstanceSetup setup);

inline bool under_path(const std::string& path, const std::string& base) {
    return !base.empty() && path.starts_with(base) && (path.size() == base.size() || path[base.size()] == '/');
}

}  // namespace nt
