#pragma once

#include <map>
#include <string>

namespace nt {

// $XDG_CONFIG_HOME/ntemu/profiles/<name>.toml (default: ~/.config).
// Restricted TOML: one [table] or bare key = value per line, # comments,
// single-line literal or basic strings (only \\" and \\\\ escapes), unsigned
// decimal digits and booleans. No dotted keys, arrays or inline tables.
// Unknown keys, duplicate keys/tables and unsupported values are errors.
class Profile {
public:
    std::string directory; // Required absolute [instance] directory.

    static Profile load(const std::string& name);
    static std::string endpoint(const std::string& name);

    // Call at startup before threads or cached runtime settings. Replaces
    // all NTEMU_* settings and the host proxy / certificate overrides.
    void apply() const;

private:
    Profile() = default;
    std::map<std::string, std::string> environment;
};

} // namespace nt
