#include "message_internal.hpp"
#include "image.hpp"
#include "vm.hpp"
#include "log.hpp"
#include "drop_paths.hpp"
#include <algorithm>

namespace nt::messages {
namespace {
// Host data exchange only. The guest owns DoDragDrop, capture, hit testing
// and the result of every drop between guest windows.
using Release = u32 (__attribute__((ms_abi)) *)(void*);

struct Drop {
    struct Format { u64 type, device; u32 aspect, index, medium, pad; };
    struct Medium { u64 type, data, owner; };
    using Parse = void* (__attribute__((ms_abi)) *)(const char16_t*);
    using Last = void* (__attribute__((ms_abi)) *)(void*);
    using Free = void (__attribute__((ms_abi)) *)(void*);
    using Create = i32 (__attribute__((ms_abi)) *)(void*, u32, void**, void*, const u32*, void*);
    using Query = u32 (__attribute__((ms_abi)) *)(u64, u32, char16_t*, u32);
    using Alloc = void* (__attribute__((ms_abi)) *)(u32, u64);
    Alloc alloc;
    using Property = void*** (__attribute__((ms_abi)) *)(u64, const char16_t*);
    Property property;
    using Send = u64 (__attribute__((ms_abi)) *)(u64, u32, u64, u64);
    Send send;
    u64 hwnd, point;
    void*** data;
    Parse parse;
    Last last;
    Free free, release;
    Create create;
    Query query;
    u32 count;
    char16_t folder[260], path[520];
    void* absolute[256];
    void* children[256];
    char16_t names[256][260];
};

__attribute__((ms_abi, no_stack_protector))
i32 shell_data(Drop* d) {
    auto parent = d->parse(d->folder);
    if (!parent) return 0x80070003;
    unsigned length = 0;
    while (d->folder[length]) { d->path[length] = d->folder[length]; ++length; }
    d->path[length++] = u'\\';
    u32 count = 0;
    for (; count < d->count; ++count) {
        unsigned i = 0;
        do d->path[length+i] = d->names[count][i]; while (d->names[count][i++]);
        auto item = d->parse(d->path);
        if (!item) break;
        d->absolute[count] = item;
        d->children[count] = d->last(item);
    }
    const u32 iid[] = {0x10e, 0, 0xc0, 0x46000000}; // IID_IDataObject
    i32 status = count == d->count ? d->create(parent, count, d->children, nullptr, iid, &d->data) : -1;
    while (count) d->free(d->absolute[--count]);
    d->free(parent);
    return status;
}

__attribute__((ms_abi, no_stack_protector))
u64 export_files(Drop* d, u32, u64, u64) {
    // Ask the dialog's active Shell view for its selection. Never
    // reconstruct paths from list labels, directory scans or hidden extensions.
    using ActiveView = i32 (__attribute__((ms_abi)) *)(void*, void*);
    using ItemObject = i32 (__attribute__((ms_abi)) *)(void*, u32, const u32*, void*);
    using GetData = i32 (__attribute__((ms_abi)) *)(void*, Drop::Format*, Drop::Medium*);
    auto browser = reinterpret_cast<void***>(d->send(d->hwnd, 0x407, 0, 0)); // CWM_GETISHELLBROWSER, borrowed
    if (!browser) return 0;
    void*** view = nullptr;
    if (reinterpret_cast<ActiveView>((*browser)[15])(browser, &view) < 0 || !view) return 0;
    const u32 iid[] = {0x10e, 0, 0xc0, 0x46000000}; // IID_IDataObject
    auto hr = reinterpret_cast<ItemObject>((*view)[15])(view, 1, iid, &d->data); // SVGIO_SELECTION
    reinterpret_cast<Release>((*view)[2])(view);
    if (hr < 0 || !d->data) return 0;
    Drop::Format format{15, 0, 1, UINT32_MAX, 1, 0}; // CF_HDROP
    Drop::Medium medium{};
    hr = reinterpret_cast<GetData>((*d->data)[3])(d->data, &format, &medium);
    if (hr >= 0) {
        auto count = d->query(medium.data, UINT32_MAX, nullptr, 0);
        if (count <= 256) {
            for (u32 i = 0; i < count; ++i) {
                auto size = d->query(medium.data, i, nullptr, 0);
                if (!size || size >= 260 || d->query(medium.data, i, d->names[i], 260) != size) break;
                ++d->count;
            }
            if (d->count != count) d->count = 0;
        }
        d->release(&medium);
    }
    reinterpret_cast<Release>((*d->data)[2])(d->data);
    return d->count;
}

Drop* allocate_drop(bool exporting) {
    auto& vm = AddressSpace::get();
    u64 ptr = 0, bytes = sizeof(Drop);
    if (!ok(vm.allocate(ptr, bytes, 0x3000, 4))) return 0;
    auto& d = *gp<Drop>(ptr);
    for (auto& module : vm.sections()) {
        if (!module->image || vm.section_at(module->mapped_base) != module) continue;
        auto path = upcase(module->nt_path);
        auto base = module->mapped_base;
        if (path.ends_with(u"\\SYSTEM32\\SHELL32.DLL")) {
            d.parse = reinterpret_cast<Drop::Parse>(pe_export(base, "ILCreateFromPathW"));
            d.last = reinterpret_cast<Drop::Last>(pe_export(base, "ILFindLastID"));
            d.free = reinterpret_cast<Drop::Free>(pe_export(base, "ILFree"));
            d.create = reinterpret_cast<Drop::Create>(pe_export(base, "SHCreateDataObject"));
            d.query = reinterpret_cast<Drop::Query>(pe_export(base, "DragQueryFileW"));
        } else if (path.ends_with(u"\\SYSTEM32\\OLE32.DLL")) {
            d.release = reinterpret_cast<Drop::Free>(pe_export(base, "ReleaseStgMedium"));
        } else if (path.ends_with(u"\\SYSTEM32\\USER32.DLL")) {
            d.send = reinterpret_cast<Drop::Send>(pe_export(base, "SendMessageW"));
            d.property = reinterpret_cast<Drop::Property>(pe_export(base, "GetPropW"));
        } else if (path.ends_with(u"\\SYSTEM32\\KERNEL32.DLL")) {
            d.alloc = reinterpret_cast<Drop::Alloc>(pe_export(base, "GlobalAlloc"));
        }
    }
    bool ready = exporting ? d.send && d.query : d.parse && d.last && d.free && d.create && d.property && d.alloc;
    if (!ready || !d.release) {
        bytes = 0;
        vm.free(ptr, bytes, 0x8000);
        return 0;
    }
    return &d;
}

// Supply Unicode DROPFILES without assuming a common Shell parent.
__attribute__((ms_abi, no_stack_protector))
static u64 import_files(Drop* d, u32, u64, u64) {
    const u32 iid[] = {0x10e, 0, 0xc0, 0x46000000};
    i32 hr = d->folder[0] ? shell_data(d) : d->create(nullptr, 0, nullptr, nullptr, iid, &d->data);
    if (hr < 0) return u32(hr);
    using SetData = i32 (__attribute__((ms_abi)) *)(void*, Drop::Format*, Drop::Medium*, int);
    Drop::Format format{15, 0, 1, UINT32_MAX, 1, 0};
    if (!d->folder[0]) {
        auto header = static_cast<u32*>(d->alloc(0x40, 22 + d->count * sizeof(d->names[0])));
        if (!header) {
            reinterpret_cast<Release>((*d->data)[2])(d->data);
            return 0x8007000e;
        }
        header[0] = 20;
        header[4] = 1;
        auto out = reinterpret_cast<char16_t*>(header + 5);
        for (u32 i = 0; i < d->count; ++i) {
            auto name = d->names[i];
            do *out++ = *name; while (*name++);
        }
        Drop::Medium medium{1, reinterpret_cast<u64>(header), 0};
        hr = reinterpret_cast<SetData>((*d->data)[7])(d->data, &format, &medium, 1);
        if (hr < 0) d->release(&medium);
    }
    if (hr >= 0) {
        char16_t property[] = u"OleDropTargetInterface";
        auto target = d->property(d->hwnd, property);
        if (target) {
            using Transfer = i32 (__attribute__((ms_abi)) *)(void*, void*, u32, u64, u32*);
            using Over = i32 (__attribute__((ms_abi)) *)(void*, u32, u64, u32*);
            using Leave = i32 (__attribute__((ms_abi)) *)(void*);
            reinterpret_cast<Release>((*target)[1])(target);
            u32 effect = 1;
            hr = reinterpret_cast<Transfer>((*target)[3])(target, d->data, 1, d->point, &effect);
            if (hr >= 0) {
                effect = 1;
                hr = reinterpret_cast<Over>((*target)[4])(target, 1, d->point, &effect);
                if (hr >= 0 && (effect & 1)) {
                    effect = 1;
                    hr = reinterpret_cast<Transfer>((*target)[6])(target, d->data, 0, d->point, &effect);
                } else {
                    reinterpret_cast<Leave>((*target)[5])(target);
                    if (hr >= 0) hr = 0x80004004;
                }
            }
            reinterpret_cast<Release>((*target)[2])(target);
        } else hr = 0x80004002;
    }
    reinterpret_cast<Release>((*d->data)[2])(d->data);
    return u32(hr);
}
} // namespace

u64 receive_drop(Call& c, const PostedMessage& msg, WindowCompletion done) {
    WindowRequest req{WindowOp::TakeHostDrop};
    req.window.hwnd = msg.hwnd;
    req.value = msg.cookie;
    auto offer = client().window(req);
    if (!host_drag_enabled() || offer.window.title.empty()) return done(c, 0);
    auto paths = drag_paths(narrow(offer.window.title));
    if (paths.empty()) return done(c, 0);
    auto d = allocate_drop(false);
    if (!d) return done(c, 0);
    auto parent = paths.front().substr(0, paths.front().rfind(u'\\'));
    bool shared = !parent.empty() && std::all_of(paths.begin(), paths.end(), [&](const auto& path) {
        return path.rfind(u'\\') == parent.size() && path.starts_with(parent);
    });
    if (shared) std::copy(parent.begin(), parent.end(), d->folder);
    for (auto& path : paths)
        std::copy(path.begin() + (shared ? parent.size() + 1 : 0), path.end(), d->names[d->count++]);
    d->hwnd = msg.hwnd;
    d->point = u32(msg.x) | (u64(u32(msg.y)) << 32);
    auto entry = lookup(msg.hwnd).window;
    entry.hwnd = reinterpret_cast<u64>(d);
    entry.proc = reinterpret_cast<u64>(import_files);
    return call_window_proc(c, entry, 0, 0, 0, [ptr = entry.hwnd, done](Call& next, u64 result) {
        LOG_TRACE("[shell] host drop status %x", u32(result));
        u64 base = ptr, bytes = 0;
        AddressSpace::get().free(base, bytes, 0x8000);
        return done(next, result);
    });
}

u64 offer_host_drag(Call& c, u64 capture, u64 origin, u64 previous) {
    // OLE took the real button-down origin, so the source can start a
    // compositor drag even when the pointer leaves every Windows window.
    auto begin = [capture, origin](std::u16string uris = {}) {
        WindowRequest request{WindowOp::Input};
        request.index = 3;
        request.flags = 3;
        request.window.hwnd = origin;
        request.value = capture;
        request.name = std::move(uris);
        client().window(request);
    };
    if (!host_drag_enabled()) return previous;
    auto list = lookup(origin).window;
    auto view = lookup(list.parent).window;
    auto dialog = lookup(view.parent).window;
    // DirectUI reparents the view into the browser's control host after
    // creation. Follow only same-thread child links, never popup owners.
    if (list.class_name == u"DirectUIHWND") {
        for (unsigned i = 0; i < 8 && dialog.atom != 0x8002 && dialog.tid == t_self->tid &&
                             (dialog.style & 0x40000000) && dialog.parent; ++i)
            dialog = lookup(dialog.parent).window;
    }
    if (list.tid != t_self->tid || (list.class_name != u"SysListView32" && list.class_name != u"DirectUIHWND") ||
        view.tid != t_self->tid || view.class_name != u"SHELLDLL_DefView" ||
        dialog.tid != t_self->tid || dialog.atom != 0x8002) {
        begin();
        return previous;
    }
    auto d = allocate_drop(true);
    if (!d) {
        begin();
        return previous;
    }
    d->hwnd = dialog.hwnd;
    auto ptr = reinterpret_cast<u64>(d);
    dialog.hwnd = ptr;
    dialog.proc = reinterpret_cast<u64>(export_files);
    return call_window_proc(c, dialog, 0, 0, 0, [ptr, begin, previous](Call&, u64 count) {
        LOG_TRACE("[shell] drag selection %u", u32(count));
        auto& vm = AddressSpace::get();
        std::vector<std::u16string> files;
        if (count && count <= 256 && vm.readable(ptr, sizeof(Drop))) {
            for (u32 i = 0; i < count; ++i) {
                auto& name = gp<Drop>(ptr)->names[i];
                auto end = std::find(name, name + 260, 0);
                if (end == name || end == name + 260) break;
                files.emplace_back(name, end);
            }
        }
        u64 base = ptr, size = 0;
        vm.free(base, size, 0x8000);
        begin(!count || files.size() != count ? std::u16string() : drag_uris(files));
        return previous;
    });
}
} // namespace nt::messages
