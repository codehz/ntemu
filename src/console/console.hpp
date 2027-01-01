// Windows console subsystem: \Device\ConDrv objects and a console host process.
#pragma once
#include <memory>
#include <string>
#include <vector>

#include "object.hpp"

namespace nt {

struct Call;

enum class ConKind : u8 { None, Reference, Connect, Input, Output, Server, CurrentIn, CurrentOut };

void console_bind_kernelbase(u64 base);
void console_watch_shutdown(int fd);
bool console_attached();
std::string console_socket();
void console_attach(const std::string& sock);
void console_detach();
void console_close_connection(File& file);
void console_shutdown_process();

std::string console_alloc_socket_path();
bool console_spawn_host(const std::string& sock, bool tty, bool new_terminal, std::string& err);
bool console_wait_host(const std::string& sock, int timeout_ms);

std::shared_ptr<File> console_make_file(ConKind kind, const std::string& sock, int fd = -1);
bool console_is_condrv_path(const std::u16string& nt_path);
bool console_is_con_device(const std::u16string& nt_path);

// \Device\ConDrv open and I/O. handled is set when the path belongs to the console namespace.
NTSTATUS console_open(u64 attrs, const std::u16string& path, u32 access, u32 options, u32 disposition,
                      u64 ea, u32 ea_len, std::shared_ptr<File>& out, bool& handled);
NTSTATUS console_ioctl(File& f, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64& info);
NTSTATUS console_read(File& f, u64 buf, u32 len, u64& done);
NTSTATUS console_write(File& f, u64 buf, u32 len, u64& done);

int run_console_host(const char* sock_path, const char* mode, int verbose);

}  // namespace nt
