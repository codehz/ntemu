#include "dir_notify.hpp"
#include "fs.hpp"
#include <sys/inotify.h>
#include <unistd.h>
#include <algorithm>
#include <fcntl.h>
#include <cstring>
#include <filesystem>

namespace nt {
DirectoryWatch::DirectoryWatch(int directory, u32 filter, bool tree, bool retain)
    : filter(filter), tree(tree), root("/proc/self/fd/" + std::to_string(directory) + "/") {
    if (retain) {
        retained = ::fcntl(directory, F_DUPFD_CLOEXEC, 0);
        if (retained < 0) return;
        root = "/proc/self/fd/" + std::to_string(retained) + "/";
    }
    fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (fd >= 0 && !add("")) {
        ::close(fd);
        fd = -1;
    }
}

DirectoryWatch::~DirectoryWatch() {
    if (fd >= 0) ::close(fd);
    if (retained >= 0) ::close(retained);
}

bool DirectoryWatch::add(const std::string& prefix) {
    u32 mask = IN_ONLYDIR | IN_DELETE_SELF | IN_CREATE | IN_DELETE | IN_MOVE;
    if (filter & (4 | 0x100)) mask |= IN_ATTRIB;
    if (filter & (8 | 16)) mask |= IN_MODIFY;
    if (filter & 32) mask |= IN_ACCESS;
    auto install = [&](const std::string& path) {
        int wd = inotify_add_watch(fd, path.c_str(), mask);
        if (wd < 0) return false;
        paths[wd] = path.substr(root.size());
        return true;
    };
    if (!install(root + prefix)) return false;
    if (!tree) return true;
    namespace fs = std::filesystem;
    std::error_code ec;
    for (fs::recursive_directory_iterator it(root + prefix, ec), end; !ec && it != end; it.increment(ec)) {
        if (fs::is_directory(it->symlink_status(ec)) && !install(it->path().string() + "/")) return false;
    }
    return !ec;
}

// Drain the queued tail when a rename straddles the read buffer. Never wait
// for a partner: a move out of the watched subtree has no MOVED_TO.
NTSTATUS DirectoryWatch::collect(u64 buffer, u32 size, u32 cls, u32& used) {
    std::lock_guard lock(mu);
    alignas(inotify_event) char raw[16384];
    ssize_t count;
    do count = ::read(fd, raw, sizeof(raw)); while (count < 0 && errno == EINTR);
    if (count < 0) return errno == EAGAIN ? st::PENDING : errno_status(errno);
    auto* out = reinterpret_cast<u8*>(buffer);
    u32 last = 0;
    bool lost = false;
    auto emit = [&](u32 action, const std::string& path, bool directory) {
        if (lost) return;
        auto name = host_filename(path);
        std::replace(name.begin(), name.end(), u'/', u'\\');
        u32 header = cls == 2 ? 84 : 12;
        u32 bytes = name.size() * 2;
        u32 pos = align_up(used, 4);
        if (pos > size || header + bytes > size - pos) {
            lost = true;
            return;
        }
        auto put = [&](u32 at, auto value) { std::memcpy(out + at, &value, sizeof(value)); };
        if (used) put(last, pos - last);
        std::memset(out + pos, 0, header);
        put(pos + 4, action);
        if (cls == 2) {
            struct stat sb {};
            put(pos + 56, directory ? 0x10u : 0x80u);
            if (!::lstat((root + path).c_str(), &sb)) {
                auto info = basic_with_statx(sb, nullptr);
                std::memcpy(out + pos + 8, &info, 32);
                put(pos + 40, sb.st_blocks * 512);
                put(pos + 48, sb.st_size);
                put(pos + 56, info.FileAttributes);
                put(pos + 64, sb.st_ino);
            }
            auto parent = path.substr(0, path.rfind('/') + 1);
            if (!::stat((root + parent).c_str(), &sb)) put(pos + 72, sb.st_ino);
        }
        put(pos + header - 4, bytes);
        std::memcpy(out + pos + header, name.data(), bytes);
        last = pos;
        used = pos + header + bytes;
    };
    struct Move { std::string path; bool directory; };
    std::map<u32, Move> moves;
    unsigned batches = 0;
    for (ssize_t at = 0; at < count;) {
        auto& e = *reinterpret_cast<inotify_event*>(raw + at);
        at += sizeof(e) + e.len;
        if (e.mask & IN_Q_OVERFLOW) lost = true;
        auto it = paths.find(e.wd);
        if (it == paths.end()) continue;
        if (e.mask & IN_IGNORED) {
            if (it->second.empty()) lost = true;
            paths.erase(it);
            continue;
        }
        if (!e.len) continue;
        // A detached directory still emits events until its watch is removed.
        if (std::any_of(moves.begin(), moves.end(), [&](const auto& pair) {
                const auto& m = pair.second;
                return m.directory && it->second.starts_with(m.path) && it->second.size() > m.path.size() &&
                       it->second[m.path.size()] == '/';
            })) continue;
        bool dir = e.mask & IN_ISDIR;
        auto path = it->second + e.name;
        bool names = filter & (dir ? 2 : 1);
        if (e.mask & IN_MOVED_FROM) {
            moves.emplace(e.cookie, Move{path, dir});
        } else if (e.mask & (IN_MOVED_TO | IN_CREATE)) {
            auto old = moves.extract(e.cookie);
            if (dir && tree) {
                if (old) {
                    auto from = old.mapped().path + "/";
                    for (auto& [wd, prefix] : paths)
                        if (prefix.starts_with(from)) prefix.replace(0, from.size(), path + "/");
                } else if (!add(path + "/")) lost = true;
            }
            if (names && old) {
                emit(4, old.mapped().path, dir);
                emit(5, path, dir);
            } else if (names) emit(1, path, dir);
            else if (filter & 64) emit(3, path, dir);
        } else if (e.mask & IN_DELETE) {
            if (names) emit(2, path, dir);
        } else if (e.mask & (IN_ACCESS | IN_MODIFY | IN_ATTRIB)) emit(3, path, dir);
        if (at == count && !moves.empty() && ++batches < 8) {
            do count = ::read(fd, raw, sizeof(raw)); while (count < 0 && errno == EINTR);
            if (count < 0 && errno != EAGAIN) lost = true;
            at = 0;
        }
    }
    for (auto& [cookie, move] : moves) {
        if (move.directory && tree) {
            auto from = move.path + "/";
            std::erase_if(paths, [&](const auto& entry) {
                if (!entry.second.starts_with(from)) return false;
                inotify_rm_watch(fd, entry.first);
                return true;
            });
        }
        if (filter & (move.directory ? 2 : 1)) emit(2, move.path, move.directory);
    }
    if (lost) {
        used = 0;
        return st::NOTIFY_ENUM_DIR;
    }
    return used ? st::SUCCESS : st::PENDING;
}
}  // namespace nt
