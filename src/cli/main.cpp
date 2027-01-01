#include "private_runtime.hpp"
#include "control.hpp"
#include "profile.hpp"
#include "terminal.hpp"
#include <sys/socket.h>
#include <sys/un.h>
#include <cstring>
#include <exception>

#include <fcntl.h>
#include <unistd.h>

#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace nt {
namespace {

using control::Op;
using control::Packet;
using Args = std::span<char* const>;
constexpr int failure = 70;

struct LaunchOptions {
    std::string_view cwd = "C:\\";
    std::vector<std::string_view> env;
    int log = 0;
    const char* trace = nullptr;
    bool detach = false;
    Args command;
};

int usage(FILE* out) {
    std::fputs("usage: ntemu exec [--instance DIR | --profile NAME] [--detach] [OPTIONS] PROGRAM [ARG...]\n"
               "       ntemu run [--instance DIR | --ephemeral] [--root DIR] [OPTIONS] PROGRAM [ARG...]\n"
               "       ntemu instance create --instance DIR --root DIR\n"
               "       ntemu {shutdown|status|ps} [--instance DIR | --profile NAME]\n"
               "OPTIONS: [--cwd WINDOWS_PATH] [--env KEY=VALUE]... [--log N] [--trace FILE] [--]\n", out);
    return out == stdout ? 0 : failure;
}

struct PrivateOptions { std::string root; bool ephemeral = false; };

bool parse_options(Args args, std::string& instance, std::string& profile, LaunchOptions* launch,
                   PrivateOptions* owned) {
    while (!args.empty()) {
        std::string_view option = args.front();
        if (!option.starts_with('-')) break;
        args = args.subspan(1);
        if (option == "--") break;
        if (launch && option == "--detach") {
            launch->detach = true;
            continue;
        }
        if (owned && launch && option == "--ephemeral") {
            owned->ephemeral = true;
            continue;
        }
        if (args.empty() || !*args.front()) return false;
        std::string_view value = args.front();
        args = args.subspan(1);
        if (option == "--instance" && instance.empty()) {
            instance = value;
        } else if (owned && option == "--root") {
            owned->root = value;
        } else if (option == "--profile" && profile.empty()) {
            profile = value;
        } else if (launch && option == "--trace") {
            launch->trace = value.data();
        } else if (launch && option == "--cwd") {
            launch->cwd = value;
        } else if (launch && option == "--env") {
            auto equal = value.find('=');
            if (equal == 0 || equal == value.npos) return false;
            launch->env.push_back(value);
        } else if (launch && option == "--log") {
            auto end = value.data() + value.size();
            auto [ptr, ec] = std::from_chars(value.data(), end, launch->log);
            if (ec != std::errc{} || ptr != end || launch->log < 0 || launch->log > 3) return false;
        } else {
            return false;
        }
    }
    if (!launch) return args.empty();
    if (args.empty() || !*args.front()) return false;
    launch->command = args;
    return true;
}

std::string launch_data(const LaunchOptions& options) {
    std::string data;
    auto field = [&](std::string_view value) {
        data.append(value);
        data.push_back('\0');
    };
    field(std::to_string(options.log));
    field(options.cwd);
    for (auto entry : options.env) field(entry);
    field("");

    const char* program = options.command.front();
    char* resolved = ::realpath(program, nullptr);
    field(resolved ? resolved : program);
    std::free(resolved);
    for (const char* arg : options.command.subspan(1)) field(arg);
    return data;
}

bool receive_reply(int sock, Op expected, Packet& reply) {
    if (!control::receive(sock, reply)) {
        std::perror("ntemu: receive control reply");
        return false;
    }
    if (reply.op == Op::Error) {
        if (reply.data.empty()) {
            std::fputs("ntemu: request failed\n", stderr);
        } else {
            std::fwrite(reply.data.data(), 1, reply.data.size(), stderr);
            if (reply.data.back() != '\n') std::fputc('\n', stderr);
        }
        return false;
    }
    if (reply.op != expected || !reply.fds.empty()) {
        std::fputs("ntemu: unexpected control reply\n", stderr);
        return false;
    }
    return true;
}

int launch(int sock, const LaunchOptions& options, std::string_view profile, bool& completed) {
    auto data = launch_data(options);
    int fds[] = {STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO};
    if (options.detach) {
        int fd = ::open("/dev/null", O_RDWR | O_CLOEXEC);
        if (fd < 0) {
            std::perror("ntemu: /dev/null");
            return failure;
        }
        for (int& stream : fds) stream = fd;
    }
    Terminal terminal;
    if (!options.detach && !terminal.prepare(fds)) {
        std::perror("ntemu: terminal");
        return failure;
    }
    std::vector<int> streams(fds, fds + 3);
    if (options.trace) {
        int trace = ::open(options.trace, O_WRONLY | O_TRUNC | O_CREAT | O_CLOEXEC, 0600);
        if (trace < 0) { std::perror("ntemu: trace"); return failure; }
        streams.push_back(trace);
    }
    bool sent = control::send(sock, Op::Launch, options.detach ? 1 : 0, 0, 0, data, streams, profile);
    if (options.trace) ::close(streams.back());
    terminal.release_slave();
    if (!sent) std::perror("ntemu: send launch request");
    if (options.detach) ::close(fds[0]);
    if (!sent) return failure;

    Packet reply;
    if (!terminal.wait(sock) || !receive_reply(sock, Op::Ready, reply)) return failure;
    if (options.detach) return 0;
    if (!terminal.wait(sock) || !receive_reply(sock, Op::Exit, reply)) return failure;
    completed = true;
    return static_cast<int>(reply.status & 0xff);
}

int manage(int sock, Op op, std::string_view profile) {
    if (!control::send(sock, op, 0, 0, 0, {}, {}, profile)) {
        std::perror("ntemu: send control request");
        return failure;
    }
    Packet reply;
    if (!receive_reply(sock, Op::Ready, reply)) return failure;
    if (std::fwrite(reply.data.data(), 1, reply.data.size(), stdout) != reply.data.size() ||
        std::fflush(stdout) != 0) {
        std::perror("ntemu: stdout");
        return failure;
    }
    return 0;
}

int cli(Args args) {
    if (args.empty()) return usage(stderr);
    std::string_view command = args.front();
    Op op;
    bool create = command == "instance" && args.size() > 1 && std::string_view(args[1]) == "create";
    bool owned = command == "run" || create;
    if (create) { args = args.subspan(1); op = Op::Status; }
    else if (command == "exec" || command == "run") op = Op::Launch;
    else if (command == "shutdown") op = Op::Shutdown;
    else if (command == "status") op = Op::Status;
    else if (command == "ps") op = Op::Ps;
    else if (command == "--help" || command == "-h") return usage(stdout);
    else return usage(stderr);

    std::string instance, profile;
    LaunchOptions options;
    PrivateOptions boot;
    PrivateRuntime runtime;
    if (!parse_options(args.subspan(1), instance, profile, op == Op::Launch ? &options : nullptr, owned ? &boot : nullptr) ||
        (!instance.empty() && !profile.empty()) || (owned && (!profile.empty() || options.detach)) ||
        (boot.ephemeral && !instance.empty())) return usage(stderr);
    if (create) return runtime.start(instance, boot.root, false, true) < 0 ? failure : 0;
    if (!owned && instance.empty()) {
        if (profile.empty()) profile = "default";
        instance = Profile::load(profile).directory;
    }

    // Check before connecting: a closed stream could otherwise become the control socket.
    if (op == Op::Launch && !options.detach) {
        for (int fd = STDIN_FILENO; fd <= STDERR_FILENO; ++fd) {
            if (::fcntl(fd, F_GETFD) < 0) {
                std::perror("ntemu: standard stream");
                return failure;
            }
        }
    }
    int sock = owned ? runtime.start(instance, boot.root, boot.ephemeral, false) : control::connect_instance(instance);
    if (owned && sock < 0) return failure;
    // Management probes must never start an offline runtime.
    if (sock < 0 && !profile.empty() && op == Op::Launch && std::getenv("XDG_RUNTIME_DIR")) {
        auto path = Profile::endpoint(profile);
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
        sock = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (sock >= 0 && ::connect(sock, reinterpret_cast<sockaddr*>(&address), sizeof(address))) {
            std::perror("ntemu: activate profile");
            ::close(sock);
            return failure;
        }
    }
    if (sock < 0) {
        std::perror("ntemu: connect to instance");
        return failure;
    }
    bool completed = false;
    int result = op == Op::Launch ? launch(sock, options, profile, completed) : manage(sock, op, profile);
    ::close(sock);
    if (owned && !runtime.finish(!completed)) return failure;
    return result;
}

}  // namespace
}  // namespace nt

int main(int argc, char** argv) try {
    return nt::cli({argv + 1, static_cast<std::size_t>(argc - 1)});
} catch (const std::exception& error) {
    std::fprintf(stderr, "ntemu: %s\n", error.what());
    return 70;
}
