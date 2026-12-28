#pragma once

#include <memory>
#include <vector>

#include "object.hpp"

namespace nt {

struct KsecDevice : File {
    std::vector<std::shared_ptr<Event>> notifications;
};

}  // namespace nt
