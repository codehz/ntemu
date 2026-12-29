#pragma once
#include "display.hpp"
#include "fs.hpp"
#include <charconv>
#include <vector>

namespace nt::messages {
inline bool regular_file(const std::string& path) {
    struct stat sb{};
    return !lstat(path.c_str(), &sb) && S_ISREG(sb.st_mode);
}

inline std::u16string drag_uris(const std::u16string& folder, const std::vector<std::u16string>& files) {
    constexpr char hex[] = "0123456789ABCDEF";
    std::string text;
    for (auto& name : files) {
        ResolvedPath item;
        if (!ok(resolve_nt_path(dos_to_nt(folder + u"\\" + name), item)) || !regular_file(item.host)) return {};
        text += "file://";
        for (unsigned char c : item.host) {
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                c == '/' || c == '-' || c == '_' || c == '.' || c == '~') text += c;
            else {
                text += '%';
                text += hex[c >> 4];
                text += hex[c & 15];
            }
        }
        text += "\r\n";
        if (text.size() > drag_limit) return {};
    }
    return widen(text);
}

// Reject the entire selection on ambiguous Windows names or a non-local URI.
inline std::vector<std::u16string> drag_paths(std::string_view text) {
    std::vector<std::u16string> files;
    while (!text.empty()) {
        auto line = text.substr(0, text.find('\n'));
        text.remove_prefix(line.size() + (line.size() < text.size()));
        if (line.ends_with('\r')) line.remove_suffix(1);
        if (line.empty() || line.front() == '#') continue;
        if (!line.starts_with("file://")) return {};
        line.remove_prefix(7);
        if (line.starts_with("localhost/")) line.remove_prefix(9);
        if (!line.starts_with('/') || line.find_first_of("?#") != line.npos) return {};
        std::string path;
        while (!line.empty()) {
            unsigned char c = line.front();
            line.remove_prefix(1);
            if (c == '%') {
                if (line.size() < 2) return {};
                auto end = line.data() + 2;
                auto r = std::from_chars(line.data(), end, c, 16);
                if (r.ec != std::errc{} || r.ptr != end || c == '/') return {};
                line.remove_prefix(2);
            }
            if (c < 32 || c == '\\' || c == ':' || c == '"' || c == '*' || c == '?' || c == '<' || c == '>' || c == '|') return {};
            path += c;
        }
        if (path.ends_with('.') || path.ends_with(' ') || path.ends_with('/')) return {};
        auto dos = host_to_dos(path);
        ResolvedPath item;
        if (dos.size() >= 260 || files.size() >= 256 || !ok(resolve_nt_path(dos_to_nt(dos), item)) ||
            item.host != path || !regular_file(path)) return {};
        files.push_back(std::move(dos));
    }
    return files;
}
} // namespace nt::messages
