#include "message_internal.hpp"
#include "shell_view.hpp"
#include <cstring>
#include "cm_rpc.hpp"
#include <atomic>
#include <mutex>
#include "dir_notify.hpp"

namespace nt::messages {
namespace {
// ComDlgLegacy restores the view mode and icon size, but initializes the
// list with auto arrange on and snap to grid off. Reconcile the two bits
// after the dialog's initial show/layout has finished resetting the list.
constexpr u32 auto_arrange = 1, snap_to_grid = 4;
constexpr u32 command_arrange = 0x7071, command_grid = 0x7074;

// Windows.Storage enumerates on a pool thread. Only associate a batch
// when a single dialog is initializing; never mix concurrent pickers.
std::mutex enumeration_lock;
std::atomic<unsigned> enumerating;
std::vector<IconFile> enumeration;
std::shared_ptr<DirectoryWatch> directory_watch;

void restore(u64 dialog, FolderFlags& folder) {
    auto flags = folder.flags;
    WindowRequest req{};
    req.op = WindowOp::Find;
    req.window.parent = dialog;
    req.window.class_name = u"SHELLDLL_DefView";
    auto view = client().window(req).value;
    if (!view) return;
    req.window.parent = view;
    req.window.class_name = u"SysListView32";
    auto list = lookup(client().window(req).value);
    if (list.error || list.window.tid != t_self->tid) return;
    attach_icons(list.window.hwnd, folder);
    if (!folder.found || (list.window.style & 3)) return;
    if (!(flags & auto_arrange)) post(t_self->tid, 0x111, command_arrange, 0, view);
    if (flags & snap_to_grid) post(t_self->tid, 0x111, command_grid, 0, view);
}
} // namespace

thread_local FolderFlags initializing_folder;

bool collecting_files() { return enumerating == 1; }

void collect_files(std::vector<IconFile>& batch, bool restart, int fd) {
    std::lock_guard lock(enumeration_lock);
    if (enumerating != 1) return;
    if (restart) {
        enumeration = std::move(batch);
        directory_watch = std::make_shared<DirectoryWatch>(fd, 3, false, true);
    } else for (auto& file : batch) {
        if (enumeration.size() >= 4096) break;
        enumeration.push_back(std::move(file));
    }
}

bool legacy_folder(const std::u16string& key) {
    auto path = upcase(key);
    // Shell also reads AggregateResults after the folder-type GUID. Its
    // flags describe search results, not the directory being displayed.
    return path.find(u"\\SHELL\\BAGS\\") != path.npos && path.find(u"\\COMDLGLEGACY\\{") != path.npos &&
           path.ends_with(u"}");
}

void FolderFlags::observe(const std::u16string& key, const RegValue& value, u64 object) {
    if (value.type != 4 || value.data.size() != 4 || value.name.size() != 6 ||
        upcase(value.name) != u"FFLAGS" || !legacy_folder(key)) return;
    std::memcpy(&flags, value.data.data(), sizeof(flags));
    cm::Request read;
    read.op = cm::Command::QueryValue;
    read.key = object;
    read.name = u"NtemuSnapToGrid";
    cm::Reply reply;
    if (ok(cm::call(read, reply)) && reply.values.size() == 1) {
        const auto& grid = reply.values.front();
        if (grid.type == 4 && grid.data.size() == 4) {
            u32 bit;
            std::memcpy(&bit, grid.data.data(), sizeof(bit));
            if (bit <= 1) flags = (flags & ~snap_to_grid) | (bit ? snap_to_grid : 0);
        }
    }
    bag = key;
    read.name = u"NtemuIconPositions";
    cm::Reply saved;
    if (ok(cm::call(read, saved)) && saved.values.size() == 1 && saved.values.front().type == 3)
        positions = std::move(saved.values.front().data);
    found = true;
}

// The final ComDlgLegacy write narrows FFlags to FWF_AUTOARRANGE alone.
// Remember the grid bit from the full folder settings on the same handle,
// without modifying the value read by the Shell or opening another key.
void remember_grid(const std::u16string& key, u64 object, u8 flags) {
    if (!legacy_folder(key)) return;
    save_icons(key, object);
    if (!(flags & 0x40)) return;
    cm::Request write;
    write.key = object;
    write.op = cm::Command::SetValue;
    write.name = u"NtemuSnapToGrid";
    write.type = 4;
    write.data = {u8(bool(flags & snap_to_grid)), 0, 0, 0};
    cm::Reply reply;
    cm::call(write, reply);
}

u64 initialize_dialog(Call& c, const WindowInfo& w, u64 wp, u64 lp) {
    auto previous = std::move(initializing_folder);
    initializing_folder = {};
    initializing_folder.active = true;
    {
        std::lock_guard lock(enumeration_lock);
        ++enumerating;
        enumeration.clear();
        directory_watch.reset();
    }
    return call_window_proc(c, w, 0x110, wp, lp,
        [previous = std::move(previous), dialog = w.hwnd](Call&, u64 result) mutable {
            {
                std::lock_guard lock(enumeration_lock);
                if (--enumerating == 0) {
                    initializing_folder.files = std::move(enumeration);
                    initializing_folder.watch = std::move(directory_watch);
                }
            }
            auto pending = std::move(initializing_folder);
            initializing_folder = std::move(previous);
            restore(dialog, pending);
            return result;
        });
}
} // namespace nt::messages
