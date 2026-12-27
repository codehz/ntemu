#pragma once
#include "tree.hpp"

namespace nt::cm {

class HiveIO {
public:
    // Caller publishes the batch only on success. Save returns an image in values[0].data.
    static NTSTATUS prepare(Tree&, const Request&, Batch&, Reply&);

private:
    static NTSTATUS save(Tree&, u64, std::vector<u8>&);
};

}  // namespace nt::cm
