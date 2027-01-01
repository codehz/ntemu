#pragma once
#include "ipc.hpp"
#include <memory>

namespace nt {
struct Port;
struct SectionImage;

// LPC connection views: validate a PORT_VIEW section, map a staged section
// for the handshake, and record the local port's two bases. On the client,
// client_base is ClientView->ViewBase and server_base is ViewRemoteBase.
// On the server, client_base is the mapped client section and server_base
// is the mapped server section.
NTSTATUS ipc_capture_lpc_view(u64 handle, u64& server_obj, u64& size);
NTSTATUS ipc_map_lpc_view(u64 handle, u64 size, u64& base, std::shared_ptr<SectionImage>& image, bool close_source);
NTSTATUS ipc_take_client_view(u64 listener_port_id, u32 message_id, u64& handle, u64& size);
NTSTATUS ipc_take_server_view(u64 port_id, u64& handle, u64& size);
void ipc_record_connection_view(u64 port_id, u64 client_base, std::shared_ptr<SectionImage> client_image, bool client_owned,
                               u64 server_base, std::shared_ptr<SectionImage> server_image, bool server_owned, u64 size, u64 remote = 0);
bool ipc_connection_view(u64 port_id, u64& client_base, u64& server_base, u64& size);
struct AsyncSend {
    bool released = false;
    u64 context_id = 0;
};
NTSTATUS ipc_capture(Port* port, u64 attrs, Ipc& io, AsyncSend* async = nullptr);
NTSTATUS ipc_deliver(u64 port_id, u64 attrs, Ipc& io, u64 message = 0);
void ipc_cleanup(u64 port_id);
}  // namespace nt
