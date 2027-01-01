#include "launch_spec.hpp"

#include <charconv>
#include <string_view>
#include <utility>
#include <vector>

#include "command_line.hpp"
#include "fs.hpp"

namespace nt::server {
namespace {

std::u16string launch_image(const std::string& program) {
    // The CLI resolves host files relative to its own working directory.
    if (program.front() == '/') return host_to_dos(program);
    auto name = widen(program);
    if (name.starts_with(u'\\') || (name.size() > 2 && name[1] == u':')) return name;

    auto system = u"\\??\\C:\\Windows\\System32\\" + name;
    ResolvedPath path;
    if (ok(resolve_nt_path(system, path)) && path.exists) return host_to_dos(path.host);
    if (ok(resolve_nt_path(u"\\??\\C:\\Windows\\" + name, path)) && path.exists)
        return host_to_dos(path.host);
    return system;
}

}  // namespace

bool parse_launch(const control::Packet& packet, LaunchSpec& out) {
    if (packet.op != control::Op::Launch || packet.status > 1 ||
        (packet.fds.size() != 3 && packet.fds.size() != 4)) return false;
    std::string_view data = packet.data;
    if (!data.ends_with('\0')) return false;
    // log, cwd, overrides..., empty separator, program, arguments...
    auto field = [&]() {
        auto value = data.substr(0, data.find('\0'));
        if (!data.empty()) data.remove_prefix(value.size() + 1);
        return value;
    };

    LaunchSpec spec;
    auto log = field();
    auto end = log.data() + log.size();
    auto [ptr, ec] = std::from_chars(log.data(), end, spec.log);
    if (ec != std::errc{} || ptr != end || spec.log < 0 || spec.log > 3) return false;
    auto cwd = field();
    if (cwd.empty()) return false;

    auto env = data;
    while (true) {
        if (data.empty()) return false;
        auto entry = field();
        if (entry.empty()) break;
        auto equal = entry.find('=');
        if (equal == 0 || equal == entry.npos) return false;
    }
    spec.overrides.assign(env.data(), env.size() - data.size() - 1);
    auto program = field();
    if (program.empty()) return false;
    spec.cwd = widen(std::string(cwd));
    spec.image = launch_image(std::string(program));
    std::vector<std::u16string> args;
    args.emplace_back(spec.image, spec.image.starts_with(u"\\??\\") ? 4 : 0);
    while (!data.empty()) args.push_back(widen(std::string(field())));
    spec.cmdline = command_line(args);
    out = std::move(spec);
    return true;
}

}  // namespace nt::server
