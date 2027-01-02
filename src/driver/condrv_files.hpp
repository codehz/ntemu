#pragma once
#include "kernel.hpp"
#include "abi/condrv.hpp"
#include <vector>

namespace nt::driver {
template<class T> std::span<u8> bytes(T& value) {
    return {reinterpret_cast<u8*>(&value), sizeof(value)};
}
inline constexpr u32 console_access = 0x12019f;

// One driver file namespace per console. The runtime owns the real input
// event; ConDrv references its local identity through the server handle table.
struct ServerFiles {
    Kernel::Process host;
    FileObject server{}, ref{};
    u64 event{};
    Device& device;
    void enter() { kernel().thread = {&host, host.pid}; }
    ServerFiles(Device& d, u64 pid) : host{pid}, device(d) {
        enter();
        require(open_file(d, server, u"\\Server", nullptr, 2, console_access, 7) == st::SUCCESS && server.context,
                "server open failed");
        require(open_file(d, ref, u"\\Reference", &server, 1, console_access, 7) == st::SUCCESS && ref.context,
                "relative open failed");
        auto handle = add_event(&event, 0x100000);
        Request set(server, DeviceControl);
        require(set.control(condrv::SetServerInformation, bytes(handle), {}) == st::SUCCESS,
                "server registration failed");
        remove_handle(handle);
    }
    ~ServerFiles() {
        enter();
        if (ref.device) close_file(ref);
        close_file(server);
        forget_process(host);
    }
};

struct ClientFiles {
    Kernel::Process process;
    u64 tid;
    FileObject connection{}, input{}, output{};
    u64 console = 0, in = 0, out = 0;
    ClientFiles(u64 pid, u64 tid) : process{pid}, tid(tid) {}
    ~ClientFiles() { forget_process(process); }
    void enter() { kernel().thread = {&process, tid}; }
    void attach() {
        enter();
        auto& d = *connection.device;
        console = add_file(connection, console_access);
        set_console_handle(console);
        require(open_file(d, input, u"\\Input", &connection, 1, console_access, 7) == st::SUCCESS &&
                open_file(d, output, u"\\Output", &connection, 1, console_access, 7) == st::SUCCESS,
                "console stream open failed");
        in = add_file(input, console_access);
        out = add_file(output, console_access);
        u64 pid = 0;
        Request get(connection, DeviceControl);
        require(get.control(condrv::GetServerPid, {}, bytes(pid)) == st::SUCCESS && pid,
                "server PID not available after Connect");
    }
    void detach() {
        enter();
        remove_handle(in);
        remove_handle(out);
        close_file(input);
        close_file(output);
        set_console_handle(0);
        remove_handle(console);
        close_file(connection);
    }
};

inline std::vector<u8> server_ea(std::span<const u8> input) {
    require(input.size() == 0x53c, "invalid server EA");
    std::vector<u8> ea(15 + input.size());
    std::memcpy(ea.data() + 5, "\x06\x3c\x05server", 10);
    std::memcpy(ea.data() + 15, input.data(), input.size());
    return ea;
}
} // namespace nt::driver
