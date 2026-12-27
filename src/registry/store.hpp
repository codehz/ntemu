#pragma once

#include <functional>
#include <span>
#include <string>
#include <vector>

#include "nt.hpp"

namespace nt::cm {

class Store {
    using Bytes = std::span<const u8>;
    using Restore = std::function<NTSTATUS(Bytes, bool)>;
    using Match = std::function<bool(Bytes)>;

public:
    Store() = default;
    Store(const Store&) = delete;
    Store& operator=(const Store&) = delete;
    ~Store();

    NTSTATUS open(const std::string& state_directory, Bytes baseline_identity, const Restore& restore,
                  const Match& match = {});
    NTSTATUS append(Bytes batch);
    NTSTATUS flush();
    NTSTATUS checkpoint(Bytes snapshot);
    bool needs_checkpoint() const { return journal_bytes_ >= 4 * 1024 * 1024; }

private:
    static constexpr auto file = "registry.log";
    int dir_ = -1, fd_ = -1;
    std::vector<u8> identity_;
    u64 generation_ = 0, journal_bytes_ = 0;
    bool failed_ = false;

    void release();
    NTSTATUS recover(const Restore& restore, const Match& match);
    NTSTATUS publish(u64 generation, Bytes snapshot);
    static bool record(int fd, u64 generation, u64 index, Bytes payload);
};

}  // namespace nt::cm
