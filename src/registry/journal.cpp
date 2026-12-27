#include "store.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <cstring>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace nt::cm {
namespace {

using Bytes = std::span<const u8>;

// Version 1, little endian. Authenticate the length separately so a flipped
// length cannot turn a damaged middle record into an apparently torn tail.
constexpr u64 magic = 0x31474f4c4745524eULL;
struct Header {
    u64 signature, generation, index, length;
    u32 payload_crc, header_crc;
};
static_assert(sizeof(Header) == 40 && std::endian::native == std::endian::little);

u32 crc(Bytes data) {
    static constexpr auto table = [] {
        std::array<u32, 256> t{};
        for (u32 i = 0; i < t.size(); ++i) {
            u32 v = i;
            for (int j = 0; j < 8; ++j) v = (v >> 1) ^ ((v & 1) ? 0xedb88320u : 0u);
            t[i] = v;
        }
        return t;
    }();
    u32 v = ~0u;
    for (u8 b : data) v = (v >> 8) ^ table[(v ^ b) & 255];
    return ~v;
}

Bytes bytes(const Header& h) {
    return {reinterpret_cast<const u8*>(&h), sizeof(h)};
}

bool write_all(int fd, Bytes data) {
    while (!data.empty()) {
        auto n = write(fd, data.data(), data.size());
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        data = data.subspan(n);
    }
    return true;
}

}  // namespace

bool Store::record(int fd, u64 generation, u64 index, Bytes payload) {
    Header h{magic, generation, index, payload.size(), crc(payload), 0};
    h.header_crc = crc(bytes(h).first(sizeof(h) - sizeof(u32)));
    return write_all(fd, bytes(h)) && write_all(fd, payload);
}

NTSTATUS Store::append(Bytes batch) {
    if (fd_ < 0 || failed_) return st::REGISTRY_IO_FAILED;
    if (!record(fd_, generation_, journal_bytes_ + 2, batch)) {
        failed_ = true;  // Never append beyond a possible short write.
        return st::REGISTRY_IO_FAILED;
    }
    journal_bytes_ += sizeof(Header) + batch.size();
    return st::SUCCESS;
}

NTSTATUS Store::recover(const Restore& restore, const Match& match) {
    struct stat s{};
    if (fstat(fd_, &s)) return st::REGISTRY_IO_FAILED;
    if (s.st_size < static_cast<off_t>(sizeof(Header))) return st::REGISTRY_CORRUPT;
    size_t size = s.st_size;
    void* data = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd_, 0);
    if (data == MAP_FAILED) return st::REGISTRY_IO_FAILED;
    struct Mapping {
        void* data;
        size_t size;
        ~Mapping() { munmap(data, size); }
    } mapping{data, size};

    Bytes rest(static_cast<const u8*>(data), size);
    u64 index = 0;
    journal_bytes_ = 0;
    while (rest.size() >= sizeof(Header)) {
        Header h;
        std::memcpy(&h, rest.data(), sizeof(h));
        if (h.signature != magic || h.index != index ||
            h.header_crc != crc(rest.first(sizeof(h) - sizeof(u32))) ||
            (index && h.generation != generation_)) return st::REGISTRY_CORRUPT;
        if (h.length > rest.size() - sizeof(h)) break;
        Bytes payload = rest.subspan(sizeof(h), h.length);
        if (crc(payload) != h.payload_crc) return st::REGISTRY_CORRUPT;
        if (!index) {
            if (!std::ranges::equal(payload, identity_) && !(match && match(payload)))
                return st::REGISTRY_CORRUPT;
            generation_ = h.generation;
            index = generation_ ? 1 : 2;
        } else {
            auto status = restore(payload, index == 1);
            if (status != st::SUCCESS) return status;
            if (index != 1) journal_bytes_ += sizeof(h) + h.length;
            index = 2 + journal_bytes_;
        }
        rest = rest.subspan(sizeof(h) + h.length);
    }
    if (index < 2) return st::REGISTRY_CORRUPT;  // Missing identity or committed snapshot.
    if (!rest.empty() && (ftruncate(fd_, size - rest.size()) || fsync(fd_)))
        return st::REGISTRY_IO_FAILED;
    return st::SUCCESS;
}

}  // namespace nt::cm
