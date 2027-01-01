#include "profile.hpp"

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <set>
#include <stdexcept>
#include <string_view>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

namespace nt {
namespace {
using Text = std::string_view;
using std::runtime_error;

void validate_name(Text name) {
    constexpr Text alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    if (name.empty() || name.size() > 64 || alnum.find(name.front()) == Text::npos ||
        name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != Text::npos)
        throw runtime_error("invalid profile name: expected [A-Za-z0-9][A-Za-z0-9_-]{0,63}");
}

std::filesystem::path base_dir(const char* key) {
    const char* value = std::getenv(key);
    if (!value || *value != '/') throw runtime_error(std::string(key) + " must be an absolute path");
    return value;
}

std::filesystem::path config_home() {
    const char* value = std::getenv("XDG_CONFIG_HOME");
    if (value && *value == '/') return value;
    return base_dir("HOME") / ".config";
}

Text trim(Text text) {
    auto first = text.find_first_not_of(" \t");
    if (first == Text::npos) return {};
    return text.substr(first, text.find_last_not_of(" \t") - first + 1);
}

Text uncomment(Text text) {
    return trim(text.substr(0, text.find('#')));
}

std::string quoted(Text text) {
    if (!text.starts_with('"') && !text.starts_with('\'')) throw runtime_error("expected quoted string");
    const char quote = text.front();
    std::string result;
    for (size_t i = 1; i < text.size(); ++i) {
        if (text[i] == quote) {
            if (!uncomment(text.substr(i + 1)).empty()) throw runtime_error("unexpected text after string");
            return result;
        }
        if (quote == '"' && text[i] == '\\') {
            if (++i == text.size() || (text[i] != '"' && text[i] != '\\'))
                throw runtime_error("unsupported string escape");
        }
        result += text[i];
    }
    throw runtime_error("unterminated string");
}

std::string integer(Text text, unsigned min, unsigned max) {
    text = uncomment(text);
    unsigned value;
    if (text.empty() || (text.size() > 1 && text.front() == '0')) throw runtime_error("invalid integer");
    auto end = text.data() + text.size();
    auto parsed = std::from_chars(text.data(), end, value);
    if (parsed.ec != std::errc{} || parsed.ptr != end || value < min || value > max)
        throw runtime_error("expected integer in " + std::to_string(min) + ".." + std::to_string(max));
    return std::string(text);
}

bool one_of(Text value, std::initializer_list<Text> choices) {
    return std::find(choices.begin(), choices.end(), value) != choices.end();
}

void setting(std::map<std::string, std::string>& env, const std::string& key, Text raw) {
    if (key == "display.headless_dpi") env["NTEMU_HEADLESS_DPI"] = integer(raw, 96, 480);
    else if (key == "diagnostics.log_level") env["NTEMU_LOG"] = integer(raw, 0, 3);
    else if (key == "display.host_drag") {
        auto flag = uncomment(raw);
        if (!one_of(flag, {"true", "false"})) throw runtime_error("expected boolean");
        env["NTEMU_HOST_DRAG"] = flag == "true" ? "1" : "0";
    } else {
        auto value = quoted(raw);
        if (key == "display.backend" && one_of(value, {"auto", "headless", "x11", "wayland"}))
            env["NTEMU_DISPLAY"] = value;
        else if (key == "display.clipboard" && one_of(value, {"disabled", "bidirectional"})) {
            const char* enabled = value == "bidirectional" ? "1" : "0";
            env["NTEMU_X11_CLIPBOARD"] = enabled;
            env["NTEMU_WAYLAND_CLIPBOARD"] = enabled;
        } else if (key == "desktop.theme" && one_of(value, {"classic", "aero"}))
            env["NTEMU_THEME"] = value == "aero" ? "1" : "0";
        else if (key == "desktop.frame" && one_of(value, {"basic", "composited"}))
            env["NTEMU_FRAME"] = value;
        else if (key == "desktop.color_mode" && one_of(value, {"light", "dark", "high-contrast"}))
            env["NTEMU_COLOR_MODE"] = value;
        else if (key == "console.terminal" && !value.empty())
            env["NTEMU_TERMINAL"] = value;
        else if (key == "network.proxy") {
            if (value == "desktop") return; // Use GIO after clearing host overrides.
            if (value == "direct") {
                env["GIO_USE_PROXY_RESOLVER"] = "dummy";
                env["no_proxy"] = "*";
            } else if (value.starts_with("http://") && value.size() > 7) {
                env["http_proxy"] = value;
                env["https_proxy"] = value;
            } else throw runtime_error("expected desktop, direct or an HTTP proxy URL");
        } else if (key == "network.trust") {
            if (value == "system") return;
            if (!value.starts_with('/')) throw runtime_error("expected system or an absolute CA bundle path");
            env["SSL_CERT_FILE"] = value;
        } else throw runtime_error("unknown setting or unsupported value");
    }
}
} // namespace

std::string Profile::endpoint(const std::string& name) {
    validate_name(name);
    auto path = (base_dir("XDG_RUNTIME_DIR") / "ntemu" / (name + ".sock")).string();
    if (path.size() >= sizeof(sockaddr_un::sun_path)) throw runtime_error("profile socket path too long");
    return path;
}

Profile Profile::load(const std::string& name) {
    validate_name(name);
    auto path = (config_home() / "ntemu" / "profiles" / (name + ".toml")).string();
    std::ifstream file(path);
    if (!file) throw runtime_error("cannot open profile: " + path);

    Profile profile;
    std::set<std::string> tables, keys;
    std::string table, line, key;
    size_t number = 0;
    try {
        while (std::getline(file, line)) {
            ++number;
            key.clear();
            if (line.ends_with('\r')) line.pop_back();
            for (unsigned char c : line)
                if ((c < 32 && c != '\t') || c == 127) throw runtime_error("invalid control character");
            Text text = trim(line);
            if (text.empty() || text.starts_with('#')) continue;
            if (text.starts_with('[')) {
                text = uncomment(text);
                if (!text.ends_with(']')) throw runtime_error("invalid table header");
                table = trim(text.substr(1, text.size() - 2));
                if (!one_of(table, {"instance", "display", "desktop", "network", "console", "diagnostics"}))
                    throw runtime_error("unknown table: " + table);
                if (!tables.insert(table).second) throw runtime_error("duplicate table: " + table);
                continue;
            }
            auto eq = text.find('=');
            if (table.empty() || eq == Text::npos) throw runtime_error("expected key = value in a table");
            key = table + "." + std::string(trim(text.substr(0, eq)));
            if (!keys.insert(key).second) throw runtime_error("duplicate key");
            auto raw = trim(text.substr(eq + 1));
            if (key == "instance.directory") {
                profile.directory = quoted(raw);
                if (!profile.directory.starts_with('/')) throw runtime_error("expected absolute path");
            } else setting(profile.environment, key, raw);
        }
    } catch (const runtime_error& error) {
        throw runtime_error(path + ":" + std::to_string(number) + ": " + (key.empty() ? "" : key + ": ") + error.what());
    }
    if (file.bad()) throw runtime_error("cannot read profile: " + path);
    if (profile.directory.empty()) throw runtime_error(path + ": missing instance.directory");
    return profile;
}

void Profile::apply() const {
    // unsetenv may shift environ, so collect names before modifying it.
    std::vector<std::string> remove;
    for (auto p = environ; p && *p; ++p) {
        Text entry = *p;
        auto key = entry.substr(0, entry.find('='));
        if (key.starts_with("NTEMU_") || one_of(key, {"http_proxy", "https_proxy", "all_proxy", "no_proxy",
                "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "GIO_USE_PROXY_RESOLVER",
                "SSL_CERT_FILE", "SSL_CERT_DIR"}))
            remove.emplace_back(key);
    }
    for (const auto& key : remove)
        if (::unsetenv(key.c_str())) throw runtime_error("cannot clear " + key);
    for (const auto& [key, value] : environment)
        if (::setenv(key.c_str(), value.c_str(), 1)) throw runtime_error("cannot set " + key);
}

} // namespace nt
