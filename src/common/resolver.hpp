#pragma once
#include <arpa/inet.h>
#include <fstream>
#include <sstream>
#include <string>

namespace nt {
// Project the global resolv.conf list into each volatile TCP/IP interface key.
inline std::u16string name_servers() {
    std::ifstream config("/etc/resolv.conf");
    std::u16string result;
    std::string line, directive, address;
    unsigned count = 0;
    while (count < 3 && std::getline(config, line)) {
        std::istringstream fields(line.substr(0, line.find_first_of("#;")));
        if (!(fields >> directive >> address) || directive != "nameserver" || address.find('\0') != address.npos)
            continue;
        int family = address.find(':') == address.npos ? AF_INET : AF_INET6;
        in6_addr binary{};
        if (inet_pton(family, address.c_str(), &binary) != 1) continue;
        if (count++) result += u' ';
        result.append(address.begin(), address.end());
    }
    return result;
}
} // namespace nt
