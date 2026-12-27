#pragma once
#include "nt.hpp"
#include <string_view>
#include <vector>

namespace nt {
struct ProxyConfig {
    std::string http, https, all, bypass;
};
struct ScopedProxyConfig {
    const ProxyConfig* previous;
    bool previous_registry;
    explicit ScopedProxyConfig(const ProxyConfig* config, bool registry);
    ~ScopedProxyConfig();
};
struct ProxySettings {
    std::string server, bypass;
    bool automatic = false;
};
struct ProxyEndpoint {
    std::u16string host; // empty for DIRECT
    u32 port = 0;
};
struct ProxyDecision {
    u32 error = 0;
    std::vector<ProxyEndpoint> candidates;
};
const ProxyConfig& proxy_config();
const ProxySettings& proxy_settings();
bool guest_proxy_configured();
std::string desktop_proxies(std::string_view url);
ProxyDecision pac_decision(std::u16string_view result);
ProxyDecision host_decision(const std::u16string& target);
} // namespace nt
