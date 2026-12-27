#pragma once
#include <memory>
#include "cm_rpc.hpp"

namespace nt::cm {

class Manager {
public:
    Manager();
    ~Manager();
    NTSTATUS init(const std::string& root);
    NTSTATUS execute(const Request& request, Reply& reply, int event_fd = -1);

private:
    struct State;
    std::unique_ptr<State> state_;
};

}  // namespace nt::cm
