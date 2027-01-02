#include "ipc_attributes.hpp"

#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <map>
#include <mutex>

#include "image.hpp"
#include "log.hpp"
#include "kernel_client.hpp"
#include "syscall.hpp"
#include "vm.hpp"

namespace nt {
namespace {
constexpr u32 kWorkOnBehalf = 0x02000000;
constexpr u32 kSecurity = 0x80000000, kView = 0x40000000, kContext = 0x20000000, kHandle = 0x10000000;
struct Header { u32 allocated, valid; };
struct DataView { u32 flags, pad; u64 section, base, size; };
struct MessageContext { u64 port, message; u32 sequence, id, callback, pad; };
struct HandleAttr { u32 flags, pad; u64 handle; u32 type, access; };
static_assert(sizeof(DataView) == 32 && sizeof(MessageContext) == 32 && sizeof(HandleAttr) == 24);

struct Attributes {
    Header* header = nullptr;
    DataView* view = nullptr;
    MessageContext* context = nullptr;
    HandleAttr* handle = nullptr;
    u32 valid = 0;

    NTSTATUS parse(u64 p, bool send) {
        if (!p) return st::SUCCESS;
        auto& vm = AddressSpace::get();
        if (!vm.readable(p, sizeof(Header))) return st::ACCESS_VIOLATION;
        header = gp<Header>(p);
        auto [allocated, mask] = *header;
        if (send) LOG_TRACE("[alpc] allocated=%08x mask=%08x", allocated, mask);
        if (send && (mask & ~allocated)) return st::INVALID_PARAMETER;
        if (send && (mask & ~(kSecurity | kView | kContext | kHandle | kWorkOnBehalf))) return st::NOT_SUPPORTED;
        valid = send ? mask : 0;
        // AlpcGetMessageAttribute walks allocated slots, not just valid ones.
        u64 next = p + sizeof(Header);
        if (allocated & kSecurity) next += 24;
        if (allocated & kView) {
            view = gp<DataView>(next);
            next += sizeof(DataView);
        }
        if (allocated & kContext) {
            context = gp<MessageContext>(next);
            next += sizeof(MessageContext);
        }
        if (allocated & kHandle) {
            handle = gp<HandleAttr>(next);
            next += sizeof(HandleAttr);
        }
        // Work-on-behalf is an accounting hint only, never the caller identity.
        if (allocated & 0x08000000) next += 8; // token slot (reserved)
        if (allocated & 0x04000000) next += 8; // direct event
        if (allocated & kWorkOnBehalf) next += 8;
        if (!(send ? vm.readable(p, next - p) : vm.writable(p, next - p))) return st::ACCESS_VIOLATION;
        return st::SUCCESS;
    }
};

struct Section {
    std::shared_ptr<SectionImage> image;
    u64 size;
};
struct View : Section { u64 handle; u32 message_id; };
struct PendingView { u64 handle, size; };
struct ConnectionView {
    u64 client_base = 0, server_base = 0, size = 0;
    u64 remote = 0;
    bool client_owned = false, server_owned = false;
    std::shared_ptr<SectionImage> client_image, server_image;
};
struct ReceivedHandle {
    u64 slot;
    std::weak_ptr<Object> object;
};
struct Resources {
    std::map<u32, ReceivedHandle> handles;
    std::map<u64, Section> sections;
    std::map<u64, View> views;
    std::map<u64, std::vector<u8>> reserves;
    u64 next_reserve = 0;
};
std::mutex resource_mu;
std::map<u64, Resources> resources;
std::map<u64, std::map<u32, PendingView>> pending_client_views;
std::map<u64, PendingView> pending_server_views;
std::map<u64, ConnectionView> connection_views;

void close_handle(u64 h) {
    if (!h) return;
    u64 id = 0;
    if (ok(handles().close(h, id)) && id) client().release_object(id);
}

// A guest may also have called NtClose directly and reused this slot.
void close_section(u64 h, const Section& section) {
    if (handles().get(h) == section.image) close_handle(h);
}

NTSTATUS port_id(u64 h, u64& id) {
    NTSTATUS status;
    auto port = ref_as<Port>(h, ObjType::Port, status);
    if (!port) return status;
    id = port->server_obj;
    return id ? st::SUCCESS : st::INVALID_HANDLE;
}

NTSTATUS create_section(u64 source, u64 size, Section& section) {
    if (source) {
        HandleEntry entry;
        if (!handles().entry(source, entry)) return st::INVALID_HANDLE;
        if (entry.obj->type != ObjType::Section) return st::OBJECT_TYPE_MISMATCH;
        auto image = std::static_pointer_cast<SectionImage>(entry.obj);
        if (!image->server_obj || image->image || !(image->prot & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)))
            return st::INVALID_PARAMETER;
        if ((entry.access & 6) != 6 && !(entry.access & 0x10000000)) return st::ACCESS_DENIED;
        if (!size) size = image->size;
        if (!size || size > image->size) return st::INVALID_VIEW_SIZE;
        section = {image, size};
        return client().acquire_object(image->server_obj);
    }
    if (!size || size > AddressSpace::get().limit()) return st::INVALID_VIEW_SIZE;
    size = align_up(size, kPage);
    auto image = std::make_shared<SectionImage>();
    image->fd = memfd_create("alpc", MFD_CLOEXEC);
    image->owns_fd = true;
    if (image->fd < 0 || ftruncate(image->fd, size)) return st::NO_MEMORY;
    image->size = size;
    image->attrs = SEC_COMMIT;
    image->prot = PAGE_READWRITE;
    auto info = client().create_section({}, false, 0, true, image->attrs, image->prot, size, {}, {}, image->fd);
    if (!ok(info.status)) return info.status;
    image->server_obj = info.objid;
    section = {image, size};
    return st::SUCCESS;
}

// Called under resource_mu. The VM retains the backing fd independently of the handle.
NTSTATUS map_view(u64 port, const Section& section, DataView& view, u32 message_id = 0) {
    const auto& image = section.image;
    if (!view.size) view.size = section.size;
    if (!view.size || view.size > section.size || view.size > image->size || image->image)
        return st::INVALID_VIEW_SIZE;
    u64 base = 0;
    auto status = AddressSpace::get().map_view(base, view.size, MEM_MAPPED, PAGE_READWRITE,
                                               image->fd, 0, true, image);
    if (!ok(status)) return status;
    view.base = base;
    resources[port].views[base] = View{{image, view.size}, view.section, message_id};
    return st::SUCCESS;
}
}  // namespace
void ipc_cleanup(u64 port_id) {
    Resources released;
    ConnectionView connection;
    std::vector<u64> pending;
    bool has_connection = false;
    {
        std::lock_guard lock(resource_mu);
        auto it = resources.find(port_id);
        if (it != resources.end()) {
            released = std::move(it->second);
            resources.erase(it);
        }
        if (auto it = pending_client_views.find(port_id); it != pending_client_views.end())
            for (auto& [id, view] : it->second) pending.push_back(view.handle);
        if (auto it = pending_server_views.find(port_id); it != pending_server_views.end())
            pending.push_back(it->second.handle);
        pending_client_views.erase(port_id);
        pending_server_views.erase(port_id);
        auto cv = connection_views.find(port_id);
        if (cv != connection_views.end()) {
            connection = std::move(cv->second);
            connection_views.erase(cv);
            has_connection = true;
        }
    }
    for (auto handle : pending) close_handle(handle);
    for (auto& [handle, section] : released.sections) close_section(handle, section);
    auto& vm = AddressSpace::get();
    for (auto& [base, view] : released.views)
        if (vm.section_at(base) == view.image) vm.unmap_view(base);
    if (has_connection) {
        if (connection.client_owned && connection.client_base && vm.section_at(connection.client_base) == connection.client_image)
            vm.unmap_view(connection.client_base);
        if (connection.server_owned && connection.server_base && vm.section_at(connection.server_base) == connection.server_image)
            vm.unmap_view(connection.server_base);
    }
}

NTSTATUS ipc_capture_lpc_view(u64 handle, u64& server_obj, u64& size) {
    HandleEntry entry;
    if (!handles().entry(handle, entry)) return st::INVALID_HANDLE;
    if (entry.obj->type != ObjType::Section) return st::OBJECT_TYPE_MISMATCH;
    auto image = std::static_pointer_cast<SectionImage>(entry.obj);
    if (!image->server_obj || image->image || !(image->prot & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)))
        return st::INVALID_PARAMETER;
    if ((entry.access & 6) != 6 && !(entry.access & 0x10000000)) return st::ACCESS_DENIED;
    if (!size) size = image->size;
    if (!size || size > image->size) return st::INVALID_VIEW_SIZE;
    server_obj = image->server_obj;
    return st::SUCCESS;
}

NTSTATUS ipc_map_lpc_view(u64 handle, u64 size, u64& base, std::shared_ptr<SectionImage>& image, bool close_source) {
    NTSTATUS status;
    image = ref_as<SectionImage>(handle, ObjType::Section, status);
    if (close_source) close_handle(handle);
    if (!image || image->image) return status ? status : st::INVALID_PARAMETER;
    if (!image->server_obj || !(image->prot & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE))) return st::INVALID_PARAMETER;
    if (!size || size > image->size) return st::INVALID_VIEW_SIZE;
    base = 0;
    status = AddressSpace::get().map_view(base, size, MEM_MAPPED, PAGE_READWRITE, image->fd, 0, true, image, 0);
    if (!ok(status)) return status;
    return st::SUCCESS;
}

NTSTATUS ipc_take_client_view(u64 listener_port_id, u32 message_id, u64& handle, u64& size) {
    std::lock_guard lock(resource_mu);
    auto it = pending_client_views.find(listener_port_id);
    if (it == pending_client_views.end()) return st::INVALID_HANDLE;
    auto found = it->second.find(message_id);
    if (found == it->second.end()) return st::INVALID_HANDLE;
    handle = found->second.handle;
    size = found->second.size;
    it->second.erase(found);
    if (it->second.empty()) pending_client_views.erase(it);
    return st::SUCCESS;
}

NTSTATUS ipc_take_server_view(u64 port_id, u64& handle, u64& size) {
    std::lock_guard lock(resource_mu);
    auto it = pending_server_views.find(port_id);
    if (it == pending_server_views.end()) return st::INVALID_HANDLE;
    handle = it->second.handle;
    size = it->second.size;
    pending_server_views.erase(it);
    return st::SUCCESS;
}

void ipc_record_connection_view(u64 port_id, u64 client_base, std::shared_ptr<SectionImage> client_image, bool client_owned,
                               u64 server_base, std::shared_ptr<SectionImage> server_image, bool server_owned, u64 size, u64 remote) {
    if (!client_base && !server_base) return;
    std::lock_guard lock(resource_mu);
    connection_views[port_id] = {client_base, server_base, size, remote, client_owned, server_owned, std::move(client_image), std::move(server_image)};
}

bool ipc_connection_view(u64 port_id, u64& client_base, u64& server_base, u64& size) {
    std::lock_guard lock(resource_mu);
    auto it = connection_views.find(port_id);
    if (it == connection_views.end()) return false;
    client_base = it->second.client_base;
    server_base = it->second.remote;
    size = it->second.size;
    return true;
}
NTSYS(NtAlpcCreateResourceReserve) {
    u64 port;
    auto status = port_id(c.arg(0), port);
    if (!ok(status)) return status;
    auto size = c.arg(2);
    if (c.arg32(1) || !size || size > 0xffff) return st::INVALID_PARAMETER;
    if (!AddressSpace::get().writable(c.arg(3), 8)) return st::ACCESS_VIOLATION;
    std::lock_guard lock(resource_mu);
    auto& r = resources[port];
    if (r.reserves.size() >= 64) return st::INSUFFICIENT_RESOURCES;
    auto id = ++r.next_reserve;
    r.reserves.try_emplace(id, size);
    *gp<u64>(c.arg(3)) = id;
    return st::SUCCESS;
}

NTSYS(NtAlpcDeleteResourceReserve) {
    u64 port;
    auto status = port_id(c.arg(0), port);
    if (!ok(status)) return status;
    if (c.arg32(1)) return st::INVALID_PARAMETER;
    std::lock_guard lock(resource_mu);
    auto it = resources.find(port);
    if (it == resources.end() || !it->second.reserves.erase(c.arg(2))) return st::INVALID_HANDLE;
    return st::SUCCESS;
}

NTSYS(NtAlpcCreatePortSection) {
    u64 port;
    auto status = port_id(c.arg(0), port);
    if (!ok(status)) return status;
    if (c.arg32(1) & ~0x40000u) return st::INVALID_PARAMETER;
    auto& vm = AddressSpace::get();
    u64 out = c.arg(4), actual = c.arg(5);
    if (!vm.writable(out, 8) || !vm.writable(actual, 8)) return st::ACCESS_VIOLATION;
    Section section{};
    status = create_section(c.arg(2), c.arg(3), section);
    if (!ok(status)) return status;
    u64 handle = handles().insert(section.image, 6, 0);
    std::lock_guard lock(resource_mu);
    resources[port].sections[handle] = section;
    *gp<u64>(out) = handle;
    *gp<u64>(actual) = section.size;
    return st::SUCCESS;
}

NTSYS(NtAlpcDeletePortSection) {
    u64 port, h = c.arg(2);
    auto status = port_id(c.arg(0), port);
    if (!ok(status)) return status;
    if (c.arg32(1)) return st::INVALID_PARAMETER;
    auto image = handles().get(h);
    {
        std::lock_guard lock(resource_mu);
        auto it = resources.find(port);
        if (it == resources.end()) return st::INVALID_HANDLE;
        auto section = it->second.sections.find(h);
        if (section == it->second.sections.end() || section->second.image != image) return st::INVALID_HANDLE;
        it->second.sections.erase(section);
    }
    close_handle(h);
    return st::SUCCESS;
}

NTSYS(NtAlpcCreateSectionView) {
    u64 port, p = c.arg(2);
    auto status = port_id(c.arg(0), port);
    if (!ok(status)) return status;
    if (c.arg32(1)) return st::INVALID_PARAMETER;
    if (!AddressSpace::get().writable(p, sizeof(DataView))) return st::ACCESS_VIOLATION;
    auto view = *gp<DataView>(p);
    auto image = handles().get(view.section);
    std::lock_guard lock(resource_mu);
    auto it = resources.find(port);
    if (it == resources.end()) return st::INVALID_HANDLE;
    auto section = it->second.sections.find(view.section);
    if (section == it->second.sections.end() || section->second.image != image) return st::INVALID_HANDLE;
    status = map_view(port, section->second, view);
    if (ok(status)) *gp<DataView>(p) = view;
    return status;
}

NTSYS(NtAlpcDeleteSectionView) {
    u64 port, base = c.arg(2);
    auto status = port_id(c.arg(0), port);
    if (!ok(status)) return status;
    if (c.arg32(1)) return st::INVALID_PARAMETER;
    std::lock_guard lock(resource_mu);
    auto it = resources.find(port);
    if (it == resources.end()) return st::INVALID_PARAMETER;
    auto view = it->second.views.find(base);
    if (view == it->second.views.end()) return st::INVALID_PARAMETER;
    auto& vm = AddressSpace::get();
    bool mapped = vm.section_at(base) == view->second.image;
    it->second.views.erase(view);
    return mapped ? vm.unmap_view(base) : st::INVALID_PARAMETER;
}

NTSTATUS ipc_capture(Port* port, u64 attrs, Ipc& io, AsyncSend* async) {
    Attributes a;
    auto status = a.parse(attrs, true);
    if (!ok(status)) return status;
    u64 port_id = port ? port->server_obj : 0;
    LOG_TRACE("[alpc] send mask=%08x", a.valid);
    // RPCRT4 returns a consumed LPC_REPLY with empty attributes. Its
    // transaction was retired on delivery; this is not another request.
    if (async && a.header && !a.valid && io.data[offsetof(PortMessage, type)] == 2) {
        u32 id;
        std::memcpy(&id, io.data.data() + offsetof(PortMessage, id), sizeof(id));
        if (!id) return st::INVALID_PARAMETER;
        async->released = true;
        return st::SUCCESS;
    }
    bool dynamic = !(a.valid & kSecurity);
    if (a.valid & kSecurity) {
        if (!port) return st::INVALID_HANDLE;
        auto id = *gp<u64>(attrs + sizeof(Header) + 16);
        if (id == u64(-2)) {
            // Inline security context: RPCRT4 supplies a fresh QoS on a
            // reused association instead of retaining a port context handle.
            auto qos = *gp<u64>(attrs + sizeof(Header) + 8);
            if (!AddressSpace::get().readable(qos, 12)) return st::ACCESS_VIOLATION;
            auto level = *gp<u32>(qos + 4);
            if (*gp<u32>(qos) != 12 || level > 3) return st::INVALID_PARAMETER;
            io.security_level = level;
            dynamic = level == 2;
        } else {
            std::lock_guard lock(port->security_lock);
            auto it = port->security_levels.find(id);
            if (it == port->security_levels.end()) return st::INVALID_HANDLE;
            io.security_level = it->second;
        }
        LOG_TRACE("[alpc] association=%llu endpoint=%s level=%u", (unsigned long long)port_id,
                  narrow(port->name).c_str(), io.security_level);
    }
    if (dynamic && io.action == IpcAction::Request) {
        if (auto token = thread_ref()->impersonation.load()) {
            io.context = token->alpc_request;
            if (token->alpc_context && token->level >= 2) io.impersonation = *token->alpc_context;
            if (!io.context && token->level >= 2) {
                std::lock_guard lock(token->mu);
                if (token->logon_reference && !token->state.restrictions.filtered)
                    io.context = *token->logon_reference | (1ull << 63);
            }
            // Unknown impersonation must not look like a primary-only sender.
            if (!io.context) io.context = UINT64_MAX;
        }
    }
    if (port && (a.valid & kContext)) {
        if (reinterpret_cast<u64>(a.context) % alignof(MessageContext)) return st::DATATYPE_MISALIGNMENT;
        if (async && io.action == IpcAction::Request) {
            // Capture the output slot once, before submitting to the broker.
            async->context_id = reinterpret_cast<u64>(a.context) + offsetof(MessageContext, id);
            if (!AddressSpace::get().writable(async->context_id, sizeof(u32))) return st::ACCESS_VIOLATION;
        }
        io.msg_context = a.context->message;
    }
    if (a.valid & kHandle) {
        auto handle = *a.handle;
        if (handle.flags & ~0x30000u) return st::NOT_SUPPORTED;
        if (!handle.handle) return st::INVALID_HANDLE;
        io.handle = handle.handle & ~3ull;
        io.access = (handle.flags & 0x10000) ? 0 : handle.access;
    }
    if (a.valid & kView) {
        auto view = *a.view;
        auto image = handles().get(view.section);
        std::lock_guard lock(resource_mu);
        auto it = resources.find(port_id);
        if (it == resources.end()) return st::INVALID_HANDLE;
        auto& sections = it->second.sections;
        auto& views = it->second.views;
        // RPCRT4 acknowledges a received view using the original message ID,
        // without queuing another request to the peer.
        if (async && a.valid == kView && view.flags == 0x10000 && !view.section && !view.base && !view.size) {
            u32 id;
            std::memcpy(&id, io.data.data() + offsetof(PortMessage, id), sizeof(id));
            if (!id) return st::INVALID_PARAMETER;
            auto found = std::find_if(views.begin(), views.end(), [id](const auto& entry) {
                return entry.second.message_id == id;
            });
            if (found == views.end()) return st::INVALID_HANDLE;
            auto& vm = AddressSpace::get();
            auto base = found->first;
            if (vm.section_at(base) != found->second.image) return st::INVALID_PARAMETER;
            views.erase(found);
            async->released = true;
            return vm.unmap_view(base);
        }
        auto mapped = views.find(view.base);
        if (mapped == views.end() || !sections.contains(view.section) || mapped->second.handle != view.section ||
            mapped->second.image != image || AddressSpace::get().section_at(view.base) != image)
            return st::INVALID_HANDLE;
        if (!view.size || view.size > mapped->second.size) return st::INVALID_VIEW_SIZE;
        io.view = image->server_obj;
        io.size = view.size;
    }
    return st::SUCCESS;
}

// Win11 RPCRT4 enumerates the received handles with AlpcMessageHandleInformation.
// Report the actual duplicated object, not a type or access mask supplied by the sender.
NTSYS(NtAlpcQueryInformationMessage) {
    if (c.arg32(2) != 3) return st::NOT_IMPLEMENTED;
    struct HandleInfo { u32 index, flags, handle, type, access; };
    auto& vm = AddressSpace::get();
    if (c.arg(5)) {
        if (!vm.writable(c.arg(5), sizeof(u32))) return st::ACCESS_VIOLATION;
        *gp<u32>(c.arg(5)) = sizeof(HandleInfo);
    }
    if (c.arg32(4) < sizeof(HandleInfo)) return st::INFO_LENGTH_MISMATCH;
    if (!vm.readable(c.arg(1), sizeof(PortMessage)) || !vm.writable(c.arg(3), sizeof(HandleInfo)))
        return st::ACCESS_VIOLATION;
    auto info = gp<HandleInfo>(c.arg(3));
    if (info->index) return st::INVALID_PARAMETER;
    u64 port;
    auto status = port_id(c.arg(0), port);
    if (!ok(status)) return status;
    ReceivedHandle received;
    {
        std::lock_guard lock(resource_mu);
        auto it = resources.find(port);
        if (it == resources.end()) return st::NOT_FOUND;
        auto found = it->second.handles.find(gp<PortMessage>(c.arg(1))->id);
        if (found == it->second.handles.end()) return st::NOT_FOUND;
        received = found->second;
    }
    HandleEntry entry;
    if (!handles().entry(received.slot, entry) || entry.obj != received.object.lock()) return st::INVALID_HANDLE;
    u32 type;
    switch (entry.obj->type) {
        case ObjType::File: case ObjType::Pipe: type = 1; break;
        case ObjType::Semaphore: type = 0x08; break;
        case ObjType::Event: type = 0x10; break;
        case ObjType::Process: type = 0x20; break;
        case ObjType::Mutant: type = 0x40; break;
        case ObjType::Section: type = 0x80; break;
        case ObjType::Key: type = 0x100; break;
        case ObjType::Token: type = 0x200; break;
        case ObjType::Job: type = 0x800; break;
        default: return st::NOT_SUPPORTED;
    }
    *info = {0, 0, static_cast<u32>(received.slot), type, entry.access};
    return st::SUCCESS;
}

NTSTATUS ipc_deliver(u64 port_id, u64 attrs, Ipc& io, u64 message) {
    Attributes a;
    auto status = a.parse(attrs, false);
    if (ok(status) && a.header) a.header->valid = 0;
    if (ok(status) && a.view && io.view) {
        NTSTATUS lookup;
        auto image = ref_as<SectionImage>(io.view, ObjType::Section, lookup);
        if (!image) status = lookup;
        else {
            DataView view{0, 0, 0, 0, io.size};
            std::lock_guard lock(resource_mu);
            status = map_view(port_id, {image, io.size}, view, io.id);
            if (ok(status)) {
                *a.view = view;
                a.valid |= kView;
            }
        }
    }
    if (io.client_view) {
        std::lock_guard lock(resource_mu);
        pending_client_views[port_id][io.id] = {io.client_view, io.client_view_size};
    }
    if (io.server_view) {
        std::lock_guard lock(resource_mu);
        pending_server_views[port_id] = {io.server_view, io.server_view_size};
    }
    close_handle(io.view);
    io.view = 0;
    if (ok(status) && a.handle && io.handle) {
        auto object = handles().get(io.handle);
        if (!object) {
            close_handle(io.handle);
            status = st::INVALID_HANDLE;
        } else {
            std::lock_guard lock(resource_mu);
            auto& received = resources[port_id].handles;
            std::erase_if(received, [](const auto& item) { return item.second.object.expired(); });
            received[io.id] = {io.handle, object};
            // The receive-side union at +0x10 is the handle count.
            *a.handle = {0, 0, io.handle, 1, io.access};
            a.valid |= kHandle;
        }
    } else close_handle(io.handle);
    io.handle = 0;
    if (!ok(status)) return status;
    if (a.context) {
        *a.context = {io.context, message, 0, io.id, 0, 0};
        a.valid |= kContext;
    }
    if (a.header) a.header->valid = a.valid;
    return st::SUCCESS;
}
}  // namespace nt
