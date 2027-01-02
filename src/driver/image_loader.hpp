#pragma once

#include <memory>
#include <string_view>

#include "nt.hpp"

namespace nt::driver {

// Single-threaded host. Keep the image alive through the last driver callback.
class Image {
public:
    Image();
    ~Image();
    Image(const Image&) = delete;
    Image& operator=(const Image&) = delete;

    // Maps but does not call the PE entry. Resolve ntoskrnl names or #decimal
    // ordinals to Windows ABI addresses; zero binds a fatal call target.
    void load(const char* path, u64 (*resolve)(std::string_view));
    u64 base() const;
    u32 size() const;
    u64 entry() const;
    bool executable(u64 address) const;

private:
    struct Mapping;
    std::unique_ptr<Mapping> mapping_;
};

}  // namespace nt::driver
