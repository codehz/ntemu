#pragma once
#include <arpa/inet.h>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace nt {
// Both the volatile TCP/IP registry settings and DNS client RPC use the
// system resolver list. Linux resolv.conf is global, not per-interface.
struct NameServer {
    int family;
    in6_addr address;
    std::string text;
};

inline std::vector<NameServer> name_servers() {
    std::ifstream config("/etc/resolv.conf");
    std::vector<NameServer> result;
    std::string line, directive, address;
    while (result.size() < 3 && std::getline(config, line)) {
        std::istringstream fields(line.substr(0, line.find_first_of("#;")));
        if (!(fields >> directive >> address) || directive != "nameserver" || address.find('\0') != address.npos)
            continue;
        int family = address.find(':') == address.npos ? AF_INET : AF_INET6;
        in6_addr binary{};
        if (inet_pton(family, address.c_str(), &binary) == 1) result.push_back({family, binary, address});
    }
    return result;
}
} // namespace nt
