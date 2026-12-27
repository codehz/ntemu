#include "proxy.hpp"
#include <arpa/inet.h>
#include <charconv>
#include <cstdlib>
#include <cstring>

namespace nt {
namespace {
using Text = std::string_view;
constexpr u32 not_supported = 50, invalid_url = 12005, bad_script = 12166, detection_failed = 12180;

std::string lower(Text text) {
    std::string result(text);
    for (char& c : result) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return result;
}

Text trim(Text s) {
    constexpr Text spaces = " \t\r\n";
    auto start = s.find_first_not_of(spaces);
    return start == Text::npos ? Text{} : s.substr(start, s.find_last_not_of(spaces) - start + 1);
}

Text next(Text& list, char delimiter) {
    auto end = list.find(delimiter);
    auto token = list.substr(0, end);
    list.remove_prefix(end == Text::npos ? list.size() : end + 1);
    return trim(token);
}

std::string environment(const char* name, const char* uppercase) {
    auto value = std::getenv(name);
    if (!value && uppercase) value = std::getenv(uppercase);
    if (!value) return {};
    auto raw = trim(value);
    if (raw.find_first_of("\r\n") != Text::npos) return {};
    // Never copy proxy credentials into the PEB or Internet Settings.
    auto at = raw.rfind('@');
    if (at == Text::npos) return std::string(raw);
    auto scheme = raw.find("://");
    return std::string(raw.substr(0, scheme < at ? scheme + 3 : 0)) + std::string(raw.substr(at + 1));
}

bool number(Text s, u32& value) {
    auto end = s.data() + s.size();
    auto result = std::from_chars(s.data(), end, value);
    return result.ec == std::errc{} && result.ptr == end;
}

struct Authority {
    Text host;
    u32 port = 0;
};

bool authority(Text address, Authority& out) {
    if (address.empty() || address.find_first_of(" \t\r\n/@\\?#;=,") != Text::npos || address.find('\0') != Text::npos)
        return false;
    auto colon = address.find(':');
    if (address.starts_with('[')) {
        auto end = address.find(']');
        if (end == Text::npos) return false;
        in6_addr ip;
        if (inet_pton(AF_INET6, std::string(address.substr(1, end - 1)).c_str(), &ip) != 1) return false;
        colon = end + 1 == address.size() ? Text::npos : end + 1;
    }
    out.host = address.substr(0, colon);
    return !out.host.empty() && (colon == Text::npos || (address[colon] == ':' &&
        number(address.substr(colon + 1), out.port) && out.port && out.port <= 65535));
}

bool http_proxy(Text uri, Authority& proxy) {
    auto scheme = uri.find("://");
    if (scheme != Text::npos) {
        if (lower(uri.substr(0, scheme)) != "http") return false;
        uri.remove_prefix(scheme + 3);
    }
    if (uri.ends_with('/')) uri.remove_suffix(1);
    proxy.port = 80;
    return authority(uri, proxy);
}

Text unbracket(Text host) {
    return host.starts_with('[') && host.ends_with(']') ? host.substr(1, host.size() - 2) : host;
}

bool network(Text host, Text rule, u32 bits) {
    int family = rule.find(':') == Text::npos ? AF_INET : AF_INET6;
    u8 a[16], b[16];
    if (bits > (family == AF_INET ? 32u : 128u) ||
        inet_pton(family, std::string(host).c_str(), a) != 1 ||
        inet_pton(family, std::string(rule).c_str(), b) != 1) return false;
    auto bytes = bits / 8, remain = bits % 8;
    return !std::memcmp(a, b, bytes) && (!remain || !((a[bytes] ^ b[bytes]) >> (8 - remain)));
}

bool bypassed(Authority target, Text list) {
    Text host = unbracket(target.host);
    if (host.ends_with('.')) host.remove_suffix(1);
    while (!list.empty()) {
        auto rule = next(list, ',');
        auto slash = rule.find('/');
        if (slash != Text::npos) {
            u32 bits;
            if (number(rule.substr(slash + 1), bits) && network(host, unbracket(rule.substr(0, slash)), bits)) return true;
            continue;
        }
        if (rule.find(':') != rule.rfind(':') && !rule.starts_with('[')) {
            if (network(host, rule, 128)) return true;
            continue;
        }
        Authority match;
        if (!authority(rule, match) || (match.port && match.port != target.port)) continue;
        rule = unbracket(match.host);
        if (rule == "*") return true;
        if (rule.find(':') != Text::npos) {
            if (network(host, rule, 128)) return true;
            continue;
        }
        bool wildcard = rule.starts_with("*.");
        if (wildcard) rule.remove_prefix(1);
        if (rule.starts_with('.')) rule.remove_prefix(1);
        if (rule.ends_with('.')) rule.remove_suffix(1);
        if (rule.empty()) continue;
        if (!wildcard && host == rule) return true;
        if (host.size() > rule.size() && host.ends_with(rule) && host[host.size() - rule.size() - 1] == '.') return true;
    }
    return false;
}

ProxySettings windows_settings(const ProxyConfig& cfg) {
    ProxySettings result;
    auto add = [&](Text protocol, const std::string& value) {
        if (value.empty()) return;
        Authority proxy;
        if (!http_proxy(value, proxy)) {
            result.automatic = true;
            return;
        }
        if (!result.server.empty()) result.server += ';';
        result.server += protocol;
        result.server += proxy.host;
        result.server += ':' + std::to_string(proxy.port);
    };
    const auto& http = cfg.http.empty() ? cfg.all : cfg.http;
    const auto& https = cfg.https.empty() ? cfg.all : cfg.https;
    if (http == https) add("", http);
    else {
        add("http=", http);
        add("https=", https);
    }
    if (result.server.empty()) {
        auto resolver = std::getenv("GIO_USE_PROXY_RESOLVER");
        result.automatic |= resolver ? Text(resolver) != "dummy" : std::getenv("DBUS_SESSION_BUS_ADDRESS") != nullptr;
        return result;
    }
    Text rules = cfg.bypass;
    auto append = [&](Text rule) {
        if (!result.bypass.empty()) result.bypass += ';';
        result.bypass += rule;
    };
    while (!rules.empty()) {
        auto rule = next(rules, ',');
        if (rule.empty()) continue;
        if (rule.starts_with('.')) rule.remove_prefix(1);
        Authority parsed;
        if (!authority(rule, parsed)) {
            if (network(rule, rule, 128)) append("[" + std::string(rule) + "]");
            else result.automatic = true; // CIDR cannot be represented in ProxyOverride.
            continue;
        }
        append(rule);
        in_addr ip;
        if (!rule.starts_with('[') && !rule.starts_with('*') && inet_pton(AF_INET, std::string(parsed.host).c_str(), &ip) != 1)
            append("*." + std::string(rule));
    }
    return result;
}
} // namespace

static thread_local const ProxyConfig* override_config;
static thread_local bool registry_override;
ScopedProxyConfig::ScopedProxyConfig(const ProxyConfig* config, bool registry)
    : previous(override_config), previous_registry(registry_override) {
    registry_override = registry;
    override_config = config;
}
ScopedProxyConfig::~ScopedProxyConfig() {
    override_config = previous;
    registry_override = previous_registry;
}

const ProxyConfig& proxy_config() {
    if (override_config) return *override_config;
    static const ProxyConfig config{
        environment("http_proxy", std::getenv("REQUEST_METHOD") ? nullptr : "HTTP_PROXY"),
        environment("https_proxy", "HTTPS_PROXY"), environment("all_proxy", "ALL_PROXY"),
        lower(environment("no_proxy", "NO_PROXY"))};
    return config;
}

const ProxySettings& proxy_settings() {
    static const ProxySettings settings = windows_settings(proxy_config());
    return settings;
}

ProxyDecision pac_decision(std::u16string_view result) {
    auto text = narrow(std::u16string(result));
    Text list = text;
    ProxyDecision decision;
    while (!list.empty()) {
        auto token = next(list, ';');
        auto split = token.find_first_of(" \t");
        auto keyword = lower(token.substr(0, split));
        if (keyword == "direct" && split == Text::npos) decision.candidates.emplace_back();
        else if (keyword == "proxy" && split != Text::npos) {
            Authority proxy{{}, 80};
            if (authority(trim(token.substr(split)), proxy))
                decision.candidates.push_back({widen(std::string(proxy.host)), proxy.port});
        }
    }
    if (decision.candidates.empty()) decision.error = bad_script;
    return decision;
}

ProxyDecision host_decision(const std::u16string& target) {
    auto url = narrow(target);
    Text text = url;
    auto scheme = text.find("://");
    if (scheme == Text::npos) return {invalid_url, {}};
    auto protocol = lower(text.substr(0, scheme));
    if (protocol != "http" && protocol != "https") return {not_supported, {}};
    text.remove_prefix(scheme + 3);
    auto address = lower(text.substr(0, text.find_first_of("/?#")));
    Authority destination{{}, protocol == "https" ? 443u : 80u};
    if (!authority(address, destination)) return {invalid_url, {}};
    if (override_config ? registry_override : guest_proxy_configured()) return {detection_failed, {}};
    const auto& cfg = proxy_config();
    if (bypassed(destination, cfg.bypass)) return {0, {{}}};
    Text selected = protocol == "https" ? cfg.https : cfg.http;
    if (selected.empty()) selected = cfg.all;
    std::string desktop;
    if (selected.empty()) {
        desktop = desktop_proxies(url);
        if (desktop.empty()) return {0, {{}}}; // no system proxy
        if (desktop == "error") return {12178, {}}; // proxy service failed
        selected = desktop;
    }
    ProxyDecision decision;
    while (!selected.empty()) {
        auto token = next(selected, '\n');
        if (token == "direct://") decision.candidates.emplace_back();
        else {
            Authority proxy;
            if (http_proxy(token, proxy)) decision.candidates.push_back({widen(std::string(proxy.host)), proxy.port});
        }
    }
    if (decision.candidates.empty()) decision.error = not_supported;
    return decision;
}
} // namespace nt
