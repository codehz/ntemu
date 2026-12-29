#include "message_internal.hpp"
#include "image.hpp"
#include "vm.hpp"
#include "log.hpp"
#include <algorithm>

namespace nt::messages {
namespace {
// Only the STDOBJREF crosses the desktop boundary. Build a local OBJREF
// stream in guest memory and let COMBASE resolve the exporter and proxy.
struct Reference {
    u32 signature, kind, iid[4];
    u64 standard[5];
    u32 bindings;
};
static_assert(offsetof(Reference, bindings) == 64);

struct Drop {
    using Parse = void* (__attribute__((ms_abi)) *)(const char16_t*);
    using Last = void* (__attribute__((ms_abi)) *)(void*);
    using Free = void (__attribute__((ms_abi)) *)(void*);
    using Create = i32 (__attribute__((ms_abi)) *)(void*, u32, void**, void*, const u32*, void*);
    using Query = u32 (__attribute__((ms_abi)) *)(u64, u32, char16_t*, u32);
    using Copy = int (__attribute__((ms_abi)) *)(const char16_t*, const char16_t*, int);
    using Move = int (__attribute__((ms_abi)) *)(const char16_t*, const char16_t*);
    using Stream = void*** (__attribute__((ms_abi)) *)(const void*, u32);
    using Unmarshal = i32 (__attribute__((ms_abi)) *)(void*, const u32*, void*);
    Stream stream;
    Unmarshal unmarshal;
    Reference reference;
    u64 point, hwnd;
    Parse parse;
    Last last;
    Free free, release;
    Create create;
    Query query;
    Copy copy;
    Move move;
    u32 count, prefix;
    char16_t folder[1024], destination[1284], path[1284];
    void* absolute[256];
    void* children[256];
    char16_t names[256][260];
};

__attribute__((ms_abi, no_stack_protector))
u64 deliver(Drop* d, u32 copy, u64, u64) {
    struct Format { u64 type, device; u32 aspect, index, medium, pad; };
    struct Medium { u64 type, data, owner; };
    using GetData = i32 (__attribute__((ms_abi)) *)(void*, Format*, Medium*);
    using Release = u32 (__attribute__((ms_abi)) *)(void*);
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
    void*** data = nullptr;
    i32 status = count == d->count ? d->create(parent, count, d->children, nullptr, iid, &data) : -1;
    if (status >= 0 && d->reference.signature) {
        // Windows 11 registers the OLE drag window wrapper (IID 160).
        // Its STA owns IDropTarget and retains IDataObject until leave/drop.
        using Drag = i32 (__attribute__((ms_abi)) *)(void*, u64, u64, void*, u32, u32, u64, u32*, u32, void*);
        auto stream = d->stream(&d->reference, 68);
        void*** target = nullptr;
        status = stream ? d->unmarshal(stream, d->reference.iid, &target) : i32(0x8007000e);
        if (stream) reinterpret_cast<Release>((*stream)[2])(stream);
        if (status >= 0) {
            u32 keys = copy ? 8 : 0, allowed = copy ? 1 : 3, effect = allowed;
            auto drag = reinterpret_cast<Drag>((*target)[3]);
            status = drag(target, 0, d->hwnd, nullptr, 1, keys | 1, d->point, &effect, 0, data);
            if (status >= 0) {
                effect = allowed;
                status = drag(target, 0, d->hwnd, nullptr, 2, keys | 1, d->point, &effect, 0, nullptr);
                if (status >= 0 && (effect & allowed)) {
                    effect = allowed;
                    status = drag(target, 0, d->hwnd, nullptr, 4, keys, d->point, &effect, 0, nullptr);
                } else {
                    drag(target, 0, d->hwnd, nullptr, 3, keys, d->point, &effect, 0, nullptr);
                    if (status >= 0) status = 0x40101;
                }
            }
            reinterpret_cast<Release>((*target)[2])(target);
        }
        reinterpret_cast<Release>((*data)[2])(data);
    } else if (status >= 0) {
        Format format{15, 0, 1, UINT32_MAX, 1, 0}; // CF_HDROP, DVASPECT_CONTENT, TYMED_HGLOBAL
        Medium medium{};
        status = reinterpret_cast<GetData>((*data)[3])(data, &format, &medium);
        if (status >= 0) {
            if (d->query(medium.data, UINT32_MAX, nullptr, 0) != count) status = -2;
            for (u32 i = 0; status >= 0 && i < count; ++i) {
                auto n = d->query(medium.data, i, d->path, 1284);
                if (!n || n >= 1283) { status = -3; break; }
                auto end = n;
                while (n && d->path[n-1] != u'\\') --n;
                if (!n || end == n || end-n >= 260) { status = -4; break; }
                for (u32 j = n; j <= end; ++j) d->destination[d->prefix+j-n] = d->path[j];
                // Both operations fail on collision. Never replace an existing file.
                if (!(copy ? d->copy(d->path, d->destination, 1) : d->move(d->path, d->destination))) status = -5;
            }
            d->release(&medium);
        }
        reinterpret_cast<Release>((*data)[2])(data);
    }
    while (count) d->free(d->absolute[--count]);
    d->free(parent);
    return u32(status);
}
} // namespace

u64 drop_files(Call& c, const WindowInfo& list, const std::u16string& source,
               const std::vector<std::u16string>& files, i32 x, i32 y, bool copy) {
    WindowRequest hit{WindowOp::Input};
    hit.index = 3;
    hit.flags = 2;
    hit.window.dpi = list.dpi;
    hit.window.x = x;
    hit.window.y = y;
    WindowRequest target{WindowOp::GetDropFolder};
    target.window.hwnd = client().window(hit).value;
    if (!target.window.hwnd || target.window.hwnd == list.hwnd) return 0;
    auto result = client().window(target);
    auto& folder = result.window.title;
    bool native = folder.empty() && result.handles.size() == 5;
    if ((!native && folder.empty()) || folder == source || source.empty() || folder.size() >= 1024 || source.size() >= 1024 ||
        files.empty() || files.size() > 256) return 0;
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
        } else if (native && path.ends_with(u"\\SYSTEM32\\COMBASE.DLL")) {
            d.unmarshal = reinterpret_cast<Drop::Unmarshal>(pe_export(base, "CoUnmarshalInterface"));
        } else if (native && path.ends_with(u"\\SYSTEM32\\SHLWAPI.DLL")) {
            d.stream = reinterpret_cast<Drop::Stream>(pe_export(base, "SHCreateMemStream"));
        } else if (path.ends_with(u"\\SYSTEM32\\KERNEL32.DLL")) {
            d.copy = reinterpret_cast<Drop::Copy>(pe_export(base, "CopyFileW"));
            d.move = reinterpret_cast<Drop::Move>(pe_export(base, "MoveFileW"));
        }
    }
    if (!d.parse || !d.last || !d.free || !d.create ||
        (native ? (!d.stream || !d.unmarshal) : (!d.query || !d.release || !d.copy || !d.move))) {
        bytes = 0;
        vm.free(ptr, bytes, 0x8000);
        return 0;
    }
    std::copy(source.begin(), source.end(), d.folder);
    if (native) {
        d.reference = {0x574f454d, 1, {0x160, 0, 0xc0, 0x46000000}, {}, 0};
        d.hwnd = result.value;
        std::copy(result.handles.begin(), result.handles.end(), d.reference.standard);
        d.point = u32(x) | (u64(u32(y)) << 32);
    }
    std::copy(folder.begin(), folder.end(), d.destination);
    d.prefix = folder.size();
    d.destination[d.prefix++] = u'\\';
    for (auto& name : files) std::copy(name.begin(), name.end(), d.names[d.count++]);
    auto entry = list;
    entry.hwnd = ptr;
    entry.proc = reinterpret_cast<u64>(deliver);
    return call_window_proc(c, entry, copy, 0, 0, [ptr](Call&, u64 result) {
        LOG_TRACE("[shell] OLE file drop status %x", u32(result));
        u64 base = ptr, size = 0;
        AddressSpace::get().free(base, size, 0x8000);
        return u64(0);
    });
}
} // namespace nt::messages
