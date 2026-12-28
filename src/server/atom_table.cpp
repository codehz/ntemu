#include "atom_table.hpp"
#include "class_atoms.hpp"
#include "protocol.hpp"
#include <algorithm>
#include <locale.h>
#include <wctype.h>

namespace nt::server {
namespace {

std::u16string folded(std::u16string name) {
    static locale_t unicode = newlocale(LC_CTYPE_MASK, "C.UTF-8", nullptr);
    if (!unicode) return upcase(std::move(name));
    for (auto& ch : name) ch = towupper_l(ch, unicode);
    return name;
}

constexpr NTSTATUS was_locked = 0x40000019; // STATUS_WAS_LOCKED

}  // namespace

AtomTable::AtomTable() {
    for (const auto& cls : class_atoms) {
        if (cls.atom < 0xc000) continue;
        std::u16string name(cls.name);
        names_.emplace(folded(name), cls.atom);
        entries_.emplace(cls.atom, Entry{std::move(name), 0, 0, true});
    }
}

NTSTATUS AtomTable::resolve(const std::u16string& name, u16& id, Mode mode) {
    if (name.empty() || name.size() > 255 || name.find(u'\0') != name.npos) return st::INVALID_PARAMETER;
    // Integer atoms (including system classes #32768 etc.) never occupy slots.
    if (mode != Message && name.size() > 1 && name.front() == u'#' &&
        std::all_of(name.begin() + 1, name.end(), [](auto ch) { return ch >= u'0' && ch <= u'9'; })) {
        u32 value = 0;
        for (size_t i = 1; i < name.size(); ++i) {
            value = value * 10 + name[i] - u'0';
            if (value >= 0xc000) return st::INVALID_PARAMETER;
        }
        if (!value) return st::INVALID_PARAMETER;
        id = value;
        return st::SUCCESS;
    }
    auto key = folded(name);
    if (auto it = names_.find(key); it != names_.end()) {
        id = it->second;
    } else {
        if (mode == Find) return st::OBJECT_NAME_NOT_FOUND;
        while (next_ <= 0xffff && entries_.contains(next_)) ++next_;
        if (next_ > 0xffff) return st::NO_MEMORY;
        id = next_++;
        names_.emplace(std::move(key), id);
        entries_.emplace(id, Entry{name});
    }
    auto& entry = entries_.at(id);
    if (mode == Pin || mode == Message) entry.pinned = true;
    if (mode == Add && !entry.pinned) {
        if (entry.refs == 0xffff) entry.pinned = true;
        else ++entry.refs;
    }
    return st::SUCCESS;
}

void AtomTable::retain_property(u16 id) {
    if (auto it = entries_.find(id); it != entries_.end()) ++it->second.properties;
}

void AtomTable::release_property(u16 id) { release(id, true); }

NTSTATUS AtomTable::release(u16 id, bool property) {
    if (!id) return st::INVALID_HANDLE;
    if (id < 0xc000) return st::SUCCESS;
    auto it = entries_.find(id);
    if (it == entries_.end()) return st::INVALID_HANDLE;
    auto& entry = it->second;
    auto& refs = property ? entry.properties : entry.refs;
    if (!refs) return was_locked;
    --refs;
    if (!entry.pinned && !entry.refs && !entry.properties) {
        names_.erase(folded(entry.name));
        entries_.erase(it);
        next_ = std::min<u32>(next_, id);
    }
    return st::SUCCESS;
}

void AtomTable::release_process(u64 pid) {
    auto it = classes_.find(pid);
    if (it == classes_.end()) return;
    for (auto [id, count] : it->second) {
        auto& entry = entries_.at(id);
        entry.properties -= count - 1;
        release_property(id);
    }
    classes_.erase(it);
}

void AtomTable::request(u64 pid, proto::BufIn& in, proto::BufOut& out) {
    using enum proto::AtomOp;
    auto op = static_cast<proto::AtomOp>(in.r32());
    auto value = in.r32();
    auto name = in.rstr();
    if (!in.ok || in.at != in.n || value > 0xffff) return out.w32(st::INVALID_PARAMETER);
    u16 id = value;
    switch (op) {
        case AddClass: {
            if (id) return out.w32(st::INVALID_PARAMETER);
            auto status = resolve(name, id, Property);
            if (ok(status) && id >= 0xc000) {
                ++classes_[pid][id];
                retain_property(id);
            }
            out.w32(status);
            if (ok(status)) out.w32(id);
            return;
        }
        case DeleteClass: {
            auto it = classes_.find(pid);
            if (it == classes_.end() || !it->second.contains(id)) return out.w32(st::INVALID_HANDLE);
            if (!--it->second.at(id)) it->second.erase(id);
            release_property(id);
            return out.w32(st::SUCCESS);
        }
        case Add:
        case Pin:
        case Find:
        case RegisterMessage: {
            if (id) return out.w32(st::INVALID_PARAMETER);
            auto mode = op == Find ? AtomTable::Find : op == Pin ? AtomTable::Pin :
                        op == Add ? AtomTable::Add : AtomTable::Message;
            auto status = resolve(name, id, mode);
            out.w32(status);
            if (ok(status)) out.w32(id);
            return;
        }
        case Delete:
            if (!name.empty()) return out.w32(st::INVALID_PARAMETER);
            return out.w32(release(id, false));
        case List:
            if (id || !name.empty()) return out.w32(st::INVALID_PARAMETER);
            out.w32(st::SUCCESS);
            out.w32(entries_.size());
            for (const auto& pair : entries_) out.raw(&pair.first, sizeof(u16));
            return;
        case Query: {
            if (!name.empty()) return out.w32(st::INVALID_PARAMETER);
            if (!id) return out.w32(st::INVALID_HANDLE);
            if (id < 0xc000) {
                auto digits = std::to_string(id);
                out.w32(st::SUCCESS);
                out.w32(1);
                out.w32(1);
                out.wstr(u"#" + std::u16string(digits.begin(), digits.end()));
                return;
            }
            auto it = entries_.find(id);
            if (it == entries_.end()) return out.w32(st::INVALID_HANDLE);
            const auto& entry = it->second;
            out.w32(st::SUCCESS);
            out.w32(std::min<u32>(0xffff, entry.refs + entry.properties + entry.pinned));
            out.w32(entry.pinned);
            out.wstr(entry.name);
            return;
        }
        default: return out.w32(st::INVALID_PARAMETER);
    }
}

}  // namespace nt::server
