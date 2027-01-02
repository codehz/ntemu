#include "wire/driver_io.hpp"
#include <cerrno>
#include <fcntl.h>
#include <locale.h>
#include <wctype.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif

namespace nt::driver_io {
size_t dos_prefix(std::u16string_view path) {
    auto starts = [](std::u16string_view s, std::u16string_view prefix) {
        if (s.size() < prefix.size()) return false;
        for (size_t i = 0; i < prefix.size(); ++i) {
            char16_t ch = s[i];
            if (ch >= u'a' && ch <= u'z') ch -= u'a' - u'A';
            if (ch != prefix[i]) return false;
        }
        return true;
    };
    for (std::u16string_view dos : {u"\\??\\", u"\\\\.\\", u"\\\\?\\", u"\\DOSDEVICES\\", u"\\GLOBAL??\\"}) {
        if (starts(path, dos)) return dos.size() + (starts(path.substr(dos.size()), u"GLOBAL\\") ? 7 : 0);
    }
    return 0;
}

std::u16string normalize_name(std::u16string path) {
    if (auto n = dos_prefix(path); n && (n != 4 || !path.starts_with(u"\\??\\")))
        path.replace(0, n, u"\\??\\");
    return path;
}

std::u16string name_key(std::u16string path) {
    path = normalize_name(std::move(path));
    static locale_t unicode = newlocale(LC_CTYPE_MASK, "C.UTF-8", nullptr);
    if (!unicode) return upcase(std::move(path));
    for (auto& ch : path) ch = towupper_l(ch, unicode);
    return path;
}

bool valid_name(std::u16string_view path) {
    if (path.empty() || path.front() != u'\\' || path.back() == u'\\') return false;
    for (size_t i = 0; i < path.size(); ++i) {
        auto ch = path[i];
        if (!ch || (ch == u'\\' && i && path[i - 1] == ch)) return false;
        if (ch >= 0xd800 && ch <= 0xdfff) {
            if (ch >= 0xdc00 || ++i == path.size() || path[i] < 0xdc00 || path[i] > 0xdfff) return false;
        }
    }
    return true;
}

namespace {
constexpr int seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK;

Progress send_packet(int socket, int flags, const void* header, size_t size,
                     std::span<const u8> a, std::span<const u8> b, int fd) {
    iovec parts[]{{const_cast<void*>(header), size}, {const_cast<u8*>(a.data()), a.size()},
                  {const_cast<u8*>(b.data()), b.size()}};
    msghdr msg{};
    msg.msg_iov = parts;
    msg.msg_iovlen = 3;
    alignas(cmsghdr) char rights[CMSG_SPACE(sizeof(fd))]{};
    if (fd >= 0) {
        msg.msg_control = rights;
        msg.msg_controllen = sizeof(rights);
        auto c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(fd));
        std::memcpy(CMSG_DATA(c), &fd, sizeof(fd));
    }
    ssize_t n;
    do n = ::sendmsg(socket, &msg, flags | MSG_NOSIGNAL); while (n < 0 && errno == EINTR);
    if (n < 0 && errno == EAGAIN) return Progress::Retry;
    return n == ssize_t(size + a.size() + b.size()) ? Progress::Done : Progress::Failed;
}

// Single consumer. Peek only the record length, then receive inline bytes
// directly into their final allocation. Never block the Runtime epoll thread.
Progress receive_packet(int socket, void* header, size_t size, Payload& payload) {
    ssize_t n;
    do n = ::recv(socket, nullptr, 0, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT); while (n < 0 && errno == EINTR);
    if (n < 0 && errno == EAGAIN) return Progress::Retry;
    if (n < ssize_t(size) || size_t(n) > size + InlineLimit) return Progress::Failed;
    payload.bytes.resize(n - size);
    iovec parts[]{{header, size}, {payload.bytes.data(), payload.bytes.size()}};
    alignas(cmsghdr) char rights[CMSG_SPACE(sizeof(int))]{};
    msghdr msg{};
    msg.msg_iov = parts;
    msg.msg_iovlen = 2;
    msg.msg_control = rights;
    msg.msg_controllen = CMSG_LEN(sizeof(int));
    ssize_t got;
    do got = ::recvmsg(socket, &msg, MSG_CMSG_CLOEXEC | MSG_DONTWAIT); while (got < 0 && errno == EINTR);
    if (got < 0) return Progress::Failed;
    if (auto c = CMSG_FIRSTHDR(&msg)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS || c->cmsg_len != CMSG_LEN(sizeof(int)))
            return Progress::Failed;
        std::memcpy(&payload.fd.value, CMSG_DATA(c), sizeof(int));
    }
    return got == n && !(msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ? Progress::Done : Progress::Failed;
}
} // namespace

bool Payload::valid(size_t size) const {
    if (size <= InlineLimit) return fd.value < 0 && size == bytes.size();
    if (!bytes.empty() || fd.value < 0) return false;
    int flags = ::fcntl(fd.value, F_GET_SEALS);
    struct stat file;
    return flags >= 0 && (flags & seals) == seals && !::fstat(fd.value, &file) && file.st_size == off_t(size);
}

bool capture(std::vector<u8>& packet, Fd& data, std::span<const u8> input, std::span<const u8> output) {
    if (input.size() + output.size() <= InlineLimit) {
        packet.reserve(packet.size() + input.size() + output.size());
        for (auto bytes : {input, output})
            if (!bytes.empty()) packet.insert(packet.end(), bytes.begin(), bytes.end());
        return true;
    }
    data.value = ::memfd_create("ntemu-driver", MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL);
    if (data.value < 0) return false;
    off_t offset = 0;
    for (auto bytes : {input, output}) {
        if (!bytes.empty() && ::pwrite(data.value, bytes.data(), bytes.size(), offset) != ssize_t(bytes.size()))
            return false;
        offset += bytes.size();
    }
    return !::fcntl(data.value, F_ADD_SEALS, seals | F_SEAL_SEAL);
}

Progress send_work(int socket, const Work& work, std::span<const u8> in, std::span<const u8> out, int fd) {
    return send_packet(socket, MSG_DONTWAIT, &work, sizeof(work), in, out, fd);
}

bool receive_work(int socket, Work& work, Payload& payload) {
    if (receive_packet(socket, &work, sizeof(work), payload) != Progress::Done ||
        work.input_size > MaxTransfer || work.output_size > MaxTransfer || work.op > Op::Attach) return false;
    if (work.op == Op::Attach)
        return !work.id && work.process && work.device && !work.file && !work.tid && !work.code &&
               !work.input_size && !work.output_size && payload.bytes.empty() && payload.fd.value >= 0;
    if ((work.op == Op::Stop) != !work.id) return false;
    if (work.op <= Op::Cancel && (work.input_size || work.output_size)) return false;
    return payload.valid(work.input_size + work.output_size);
}

bool send_result(int socket, Result result, std::span<const u8> output, int fd) {
    return send_packet(socket, 0, &result, sizeof(result), output, {}, fd) == Progress::Done;
}

Progress receive_result(int socket, Completion& completion) {
    auto& r = completion.result;
    auto progress = receive_packet(socket, &r, sizeof(r), completion.output);
    if (progress != Progress::Done) return progress;
    if (r.status == st::PENDING || r.output_size > MaxTransfer || (!r.id && r.output_size > InlineLimit) ||
        !completion.output.valid(r.output_size)) return Progress::Failed;
    return Progress::Done;
}

Buffers::~Buffers() {
    if (!mapping_.empty()) ::munmap(mapping_.data(), mapping_.size());
    if (result_.value >= 0 && !output.empty()) ::munmap(output.data(), output.size());
}

bool Buffers::bind(const Work& work, Payload&& payload) {
    const auto ni = work.input_size, no = work.output_size;
    if (payload.fd.value < 0) {
        bytes_ = std::move(payload.bytes);
        input = std::span(bytes_).first(ni);
        output = std::span(bytes_).subspan(ni);
        return true;
    }
    // Keep the caller's sealed snapshot immutable. Small outputs can use
    // private COW pages, even if they overlap the input's last page.
    size_t mapped = ni + (no <= InlineLimit ? no : 0);
    if (mapped) {
        auto p = ::mmap(nullptr, mapped, PROT_READ | PROT_WRITE, MAP_PRIVATE, payload.fd.value, 0);
        if (p == MAP_FAILED) return false;
        mapping_ = {static_cast<u8*>(p), mapped};
        input = mapping_.first(ni);
    }
    if (no <= InlineLimit) {
        output = mapping_.subspan(ni);
        return true;
    }
    // Seed disjoint writes once, straight into the final client result.
    result_.value = ::memfd_create("driver-output", MFD_ALLOW_SEALING | MFD_CLOEXEC);
    if (result_.value < 0 || ::ftruncate(result_.value, no)) return false;
    auto p = ::mmap(nullptr, no, PROT_READ | PROT_WRITE, MAP_SHARED, result_.value, 0);
    if (p == MAP_FAILED) return false;
    output = {static_cast<u8*>(p), no};
    return ::pread(payload.fd.value, p, no, ni) == no;
}

bool Buffers::finish(int socket, u64 id, NTSTATUS status, u64 information) {
    Result r{id, status, static_cast<u32>(output.size()), information};
    if (result_.value < 0) return send_result(socket, r, output);
    if (::munmap(output.data(), output.size())) return false;
    output = {};
    if (::fcntl(result_.value, F_ADD_SEALS, seals | F_SEAL_SEAL)) return false;
    return send_result(socket, r, {}, result_.value);
}
} // namespace nt::driver_io
