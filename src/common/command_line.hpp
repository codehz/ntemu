#pragma once

#include <string>
#include <vector>

namespace nt {

inline std::u16string command_line(const std::vector<std::u16string>& argv) {
    std::u16string line;
    for (const auto& arg : argv) {
        if (!line.empty()) line += u' ';
        if (!arg.empty() && arg.find_first_of(u" \t\"") == std::u16string::npos) {
            line += arg;
            continue;
        }
        line += u'"';
        // Double backslashes before literal quotes and the closing quote.
        std::size_t slashes = 0;
        for (char16_t c : arg) {
            if (c == u'\\') {
                ++slashes;
                continue;
            }
            line.append(c == u'"' ? slashes * 2 + 1 : slashes, u'\\');
            slashes = 0;
            line += c;
        }
        line.append(slashes * 2, u'\\');
        line += u'"';
    }
    return line;
}

}  // namespace nt
