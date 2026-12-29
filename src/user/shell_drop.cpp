#include "message_internal.hpp"
#include "image.hpp"
#include "vm.hpp"
#include "log.hpp"
#include <algorithm>

namespace nt::messages {
namespace {
struct Reference {
    u32 signature, kind, iid[4];
    u64 standard[5];
    u32 bindings;
};
static_assert(offsetof(Reference, bindings) == 64);

using Release = u32 (__attribute__((ms_abi)) *)(void*);
using DragMessage = i32 (__attribute__((ms_abi)) *)(void*, u64, u64, void*, u32, u32, u64, u32*, u32, void*);
struct Source {
    void** methods;
    u32 refs, keys, effect, feedback;
    using Stream = void*** (__attribute__((ms_abi)) *)(const void*, u32);
    using Unmarshal = i32 (__attribute__((ms_abi)) *)(void*, const u32*, void*);
    Stream stream;
    Unmarshal unmarshal;
    Reference reference;
    u64 point, hover, current;
    void*** proxy;
    void*** data;
    u32 accepted;
    bool cancelled;
    bool folder;
};

__attribute__((ms_abi, no_stack_protector))
u32 retain(Source* s) { return ++s->refs; }

__attribute__((ms_abi, no_stack_protector))
u32 release(Source* s) { return --s->refs; }

__attribute__((ms_abi, no_stack_protector))
u32 query(Source* s, const u32* iid, void** out) {
    *out = nullptr;
    if ((iid[0] && iid[0] != 0x121) || iid[1] || iid[2] != 0xc0 || iid[3] != 0x46000000)
        return 0x80004002;
    retain(s);
    *out = s;
    return 0;
}

// The desktop broker supplies a Windows OLE window wrapper (IID 160).
// Only the source STA calls it; the server never runs a guest callback.
__attribute__((ms_abi, no_stack_protector))
i32 notify(Source* s, u32 op) {
    auto drag = reinterpret_cast<DragMessage>((*s->proxy)[3]);
    u32 effect = 3;
    auto hr = drag(s->proxy, 0, s->current, nullptr, op, s->keys, s->point, &effect, 0, op == 1 ? s->data : nullptr);
    s->accepted = hr < 0 ? 0 : effect & 3;
    if (op == 1 || op == 2) s->feedback |= s->accepted;
    return hr;
}

__attribute__((ms_abi, no_stack_protector))
void detach(Source* s, bool drop) {
    if (!s->proxy) return;
    bool commit = drop && s->accepted;
    notify(s, commit ? 4 : 3);
    if (commit) s->effect = s->accepted;
    reinterpret_cast<Release>((*s->proxy)[2])(s->proxy);
    s->proxy = nullptr;
    s->accepted = 0;
}

__attribute__((ms_abi, no_stack_protector))
u32 continue_drag(Source* s, int escape, u32 keys) {
    s->keys = keys;
    if (escape || s->cancelled || (keys & 2)) return 0x40101;
    if (s->current != s->hover) {
        detach(s, false);
        s->current = s->hover;
        if (s->current) {
            auto stream = s->stream(&s->reference, 68);
            if (stream) {
                auto hr = s->unmarshal(stream, s->reference.iid, &s->proxy);
                reinterpret_cast<Release>((*stream)[2])(stream);
                if (hr >= 0 && notify(s, 1) < 0) {
                    reinterpret_cast<Release>((*s->proxy)[2])(s->proxy);
                    s->proxy = nullptr;
                }
            }
        }
    }
    if (s->proxy) notify(s, 2);
    return keys & 1 ? 0 : 0x40100;
}

__attribute__((ms_abi, no_stack_protector))
u32 feedback(Source* s, u32 effect) {
    s->feedback |= effect | s->accepted;
    return 0x40102; // DRAGDROP_S_USEDEFAULTCURSORS
}

struct Drop {
    using Parse = void* (__attribute__((ms_abi)) *)(const char16_t*);
    using Last = void* (__attribute__((ms_abi)) *)(void*);
    using Free = void (__attribute__((ms_abi)) *)(void*);
    using Create = i32 (__attribute__((ms_abi)) *)(void*, u32, void**, void*, const u32*, void*);
    using Query = u32 (__attribute__((ms_abi)) *)(u64, u32, char16_t*, u32);
    using Copy = int (__attribute__((ms_abi)) *)(const char16_t*, const char16_t*, int);
    using Move = int (__attribute__((ms_abi)) *)(const char16_t*, const char16_t*);
    using Drag = i32 (__attribute__((ms_abi)) *)(void*, Source*, u32, u32*);
    Drag drag;
    Source source;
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
thread_local Drop* active_drag;
thread_local u32 drag_dpi;
thread_local u32 last_cursor;
thread_local u64 drag_list;

__attribute__((ms_abi, no_stack_protector))
u64 deliver(Drop* d, u32, u64, u64) {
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
    if (status >= 0) {
        void* methods[]{reinterpret_cast<void*>(query), reinterpret_cast<void*>(retain),
                        reinterpret_cast<void*>(release), reinterpret_cast<void*>(continue_drag),
                        reinterpret_cast<void*>(feedback)};
        d->source.methods = methods;
        d->source.refs = 1;
        d->source.data = data;
        status = d->drag(data, &d->source, 3, &d->source.effect);
        if (d->source.cancelled) status = 0x40101;
        detach(&d->source, status == 0x40100 && !d->source.effect && d->source.current == d->source.hover);
    }
    while (count) d->free(d->absolute[--count]);
    d->free(parent);
    return u32(status);
}

__attribute__((ms_abi, no_stack_protector))
u64 finish(Drop* d, u32, u64, u64) {
    auto data = d->source.data;
    bool copy = d->source.keys & 8;
    i32 status = 0;
    struct Format { u64 type, device; u32 aspect, index, medium, pad; };
    struct Medium { u64 type, data, owner; };
    using GetData = i32 (__attribute__((ms_abi)) *)(void*, Format*, Medium*);
    if (d->prefix) {
        Format format{15, 0, 1, UINT32_MAX, 1, 0}; // CF_HDROP, DVASPECT_CONTENT, TYMED_HGLOBAL
        Medium medium{};
        status = reinterpret_cast<GetData>((*data)[3])(data, &format, &medium);
        if (status >= 0) {
            if (d->query(medium.data, UINT32_MAX, nullptr, 0) != d->count) status = -2;
            for (u32 i = 0; status >= 0 && i < d->count; ++i) {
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
    }
    reinterpret_cast<Release>((*data)[2])(data);
    return u32(status);
}
} // namespace

void update_drag_cursor() {
    if (!active_drag) return;
    auto& s = active_drag->source;
    u32 effect = s.folder ? 3 : s.accepted;
    if (effect == 3) effect = s.keys & 8 ? 1 : 2;
    if (effect == last_cursor) return;
    WindowRequest request{WindowOp::Input};
    request.index = 3;
    request.flags = 3;
    request.window.hwnd = drag_list;
    request.value = effect;
    if (client().window(request).value) {
        LOG_TRACE("[shell] drag cursor %u", effect);
        last_cursor = effect;
    }
}

void drag_motion(const PostedMessage& msg) {
    if (!active_drag) return;
    if (msg.message == 0x100) {
        active_drag->source.cancelled = true;
        return;
    }
    WindowRequest hit{WindowOp::Input};
    hit.index = 3;
    hit.flags = 2;
    hit.window.dpi = drag_dpi;
    hit.window.x = msg.x;
    hit.window.y = msg.y;
    WindowRequest target{WindowOp::GetDropFolder};
    if (msg.cookie != UINT64_MAX)
        target.window.hwnd = msg.cookie ? msg.cookie : client().window(hit).value;
    auto result = client().window(target);
    auto& d = *active_drag;
    auto& s = d.source;
    s.point = u32(msg.x) | (u64(u32(msg.y)) << 32);
    auto& folder = result.window.title;
    s.folder = !folder.empty() && folder.size() < 1024 && folder != d.folder;
    u64 hover = folder.empty() && result.handles.size() == 5 ? result.value : 0;
    if (s.hover != hover) {
        LOG_TRACE("[shell] OLE hover %lx -> %lx at %d,%d", s.hover, hover, msg.x, msg.y);
        s.hover = hover;
        if (hover) std::copy(result.handles.begin(), result.handles.end(), s.reference.standard);
    }
    if (msg.message == 0x202 && s.folder) {
        std::copy(folder.begin(), folder.end(), d.destination);
        d.prefix = folder.size();
        d.destination[d.prefix++] = u'\\';
    }
}

u64 drop_files(Call& c, const WindowInfo& list, const std::u16string& source,
               const std::vector<std::u16string>& files) {
    if (source.empty() || source.size() >= 1024 || files.empty() || files.size() > 256) return 0;
    if (active_drag) return 0;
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
            d.drag = reinterpret_cast<Drop::Drag>(pe_export(base, "DoDragDrop"));
        } else if (path.ends_with(u"\\SYSTEM32\\COMBASE.DLL")) {
            d.source.unmarshal = reinterpret_cast<Source::Unmarshal>(pe_export(base, "CoUnmarshalInterface"));
        } else if (path.ends_with(u"\\SYSTEM32\\SHLWAPI.DLL")) {
            d.source.stream = reinterpret_cast<Source::Stream>(pe_export(base, "SHCreateMemStream"));
        } else if (path.ends_with(u"\\SYSTEM32\\KERNEL32.DLL")) {
            d.copy = reinterpret_cast<Drop::Copy>(pe_export(base, "CopyFileW"));
            d.move = reinterpret_cast<Drop::Move>(pe_export(base, "MoveFileW"));
        }
    }
    if (!d.parse || !d.last || !d.free || !d.create || !d.drag || !d.query || !d.release || !d.copy || !d.move ||
        !d.source.stream || !d.source.unmarshal) {
        bytes = 0;
        vm.free(ptr, bytes, 0x8000);
        return 0;
    }
    std::copy(source.begin(), source.end(), d.folder);
    for (auto& name : files) std::copy(name.begin(), name.end(), d.names[d.count++]);
    auto entry = list;
    entry.hwnd = ptr;
    entry.proc = reinterpret_cast<u64>(deliver);
    d.source.reference = {0x574f454d, 1, {0x160, 0, 0xc0, 0x46000000}, {}, 0};
    drag_dpi = list.dpi;
    drag_list = list.hwnd;
    last_cursor = UINT32_MAX;
    active_drag = &d;
    return call_window_proc(c, entry, 0, 0, 0, [ptr, entry](Call& next, u64 result) mutable -> u64 {
        active_drag = nullptr;
        auto& d = *gp<Drop>(ptr);
        LOG_TRACE("[shell] DoDragDrop %x effect %x feedback %x", u32(result), d.source.effect, d.source.feedback);
        auto cleanup = [ptr](Call&, u64) -> u64 {
            u64 base = ptr, size = 0;
            AddressSpace::get().free(base, size, 0x8000);
            return 0;
        };
        if (!d.source.data) return cleanup(next, result);
        if (u32(result) != 0x40100 || d.source.effect) d.prefix = 0;
        entry.proc = reinterpret_cast<u64>(finish);
        return call_window_proc(next, entry, 0, 0, 0, cleanup);
    });
}
} // namespace nt::messages
