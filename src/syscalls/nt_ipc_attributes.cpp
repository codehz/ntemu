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

    NTSTATUS parse(u64 p, bool send, bool local = false) {
        if (!p) return st::SUCCESS;
        auto& vm = AddressSpace::get();
        if (!vm.readable(p, sizeof(Header))) return st::ACCESS_VIOLATION;
        header = gp<Header>(p);
        auto [allocated, mask] = *header;
        if (send) LOG_TRACE("[alpc] allocated=%08x mask=%08x", allocated, mask);
        if (send && (mask & ~allocated)) return st::INVALID_PARAMETER;
        if (send && (mask & ~(local ? kSecurity | kContext : kSecurity | kView | kContext | kHandle | kWorkOnBehalf))) return st::NOT_SUPPORTED;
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
struct Resources {
    std::map<u64, Section> sections;
    std::map<u64, View> views;
    std::map<u64, std::vector<u8>> reserves;
    u64 next_reserve = 0;
};
std::mutex resource_mu;
std::map<u64, Resources> resources;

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
    {
        std::lock_guard lock(resource_mu);
        auto it = resources.find(port_id);
        if (it == resources.end()) return;
        released = std::move(it->second);
        resources.erase(it);
    }
    auto& vm = AddressSpace::get();
    for (auto& [base, view] : released.views)
        if (vm.section_at(base) == view.image) vm.unmap_view(base);
    for (auto& [h, section] : released.sections) close_section(h, section);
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

NTSTATUS ipc_capture(Port* port, u64 attrs, Ipc& io, bool* released) {
    Attributes a;
    auto status = a.parse(attrs, true);
    if (!ok(status)) return status;
    u64 port_id = port ? port->server_obj : 0;
    LOG_TRACE("[alpc] send mask=%08x", a.valid);
    if (a.valid & kSecurity) {
        if (!port) return st::INVALID_HANDLE;
        auto id = *gp<u64>(attrs + sizeof(Header) + 16);
        std::lock_guard lock(port->security_lock);
        auto it = port->security_levels.find(id);
        if (it == port->security_levels.end()) return st::INVALID_HANDLE;
        LOG_TRACE("[alpc] association=%llu endpoint=%s level=%u", (unsigned long long)port_id,
                  narrow(port->name).c_str(), it->second);
        io.security_level = it->second;
    }
    if (port && (a.valid & kContext)) io.msg_context = a.context->message;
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
        if (released && a.valid == kView && view.flags == 0x10000 && !view.section && !view.base && !view.size) {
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
            *released = true;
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

NTSTATUS ipc_context(u64 attrs, u64& message, u64& security) {
    Attributes a;
    auto status = a.parse(attrs, true, true);
    if (ok(status) && (a.valid & kSecurity)) security = *gp<u64>(attrs + sizeof(Header) + 16);
    if (ok(status) && (a.valid & kContext)) message = a.context->message;
    return status;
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
    close_handle(io.view);
    io.view = 0;
    if (ok(status) && a.handle && io.handle) {
        *a.handle = {0, 0, io.handle, 0, io.access};
        a.valid |= kHandle;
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
