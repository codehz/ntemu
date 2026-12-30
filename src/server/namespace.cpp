#include "object.hpp"

#include <algorithm>

namespace nt {

std::shared_ptr<Object> Namespace::exact(const std::u16string& path) {
    if (auto p = permanent_.find(path); p != permanent_.end()) return p->second;
    auto it = names_.find(path);
    return it == names_.end() ? nullptr : it->second.lock();
}

NTSTATUS Namespace::resolve(std::u16string& path, bool insensitive, bool follow_final, std::shared_ptr<Object>& found) {
    found.reset();
    if (path.empty()) return st::SUCCESS;
    std::lock_guard lk(mu_);
    for (unsigned hops = 0; hops <= 32; ++hops) {
        if (path.empty() || path.front() != u'\\') return st::OBJECT_PATH_SYNTAX_BAD;
        if (path.size() > 32767 || path.find(char16_t{}) != path.npos) return st::OBJECT_NAME_INVALID;
        if (path.size() == 1) {
            found = exact(path);
            return st::SUCCESS;
        }
        std::u16string prefix;
        for (size_t pos = 1;;) {
            size_t end = path.find(u'\\', pos);
            if (end == pos || pos == path.size()) return st::OBJECT_NAME_INVALID;
            prefix.append(path, pos - 1, end == path.npos ? end : end - pos + 1);
            auto obj = exact(prefix);
            if (!obj && insensitive) {
                // Only fold this component; earlier components already identify the parent.
                auto key = prefix.substr(0, pos) + upcase(prefix.substr(pos));
                auto it = folded_.find(key);
                if (it != folded_.end()) obj = exact(it->second.front());
            }
            if (obj) prefix = obj->name;
            if (obj && obj->type == ObjType::SymbolicLink && (follow_final || end != path.npos)) {
                auto target = static_cast<SymbolicLink&>(*obj).target;
                if (end != path.npos) target.append(path, target == u"\\" ? end + 1 : end);
                path = std::move(target);
                break;
            }
            if (end == path.npos) {
                found = std::move(obj);
                path = std::move(prefix);
                return st::SUCCESS;
            }
            if (!obj) return st::OBJECT_PATH_NOT_FOUND;
            if (obj->type != ObjType::Directory) return st::OBJECT_TYPE_MISMATCH;
            pos = end + 1;
        }
    }
    return 0xc0000280; // STATUS_REPARSE_POINT_NOT_RESOLVED
}

static std::u16string folded_leaf(const std::u16string& path) {
    auto pos = path.rfind(u'\\') + 1;
    return path.substr(0, pos) + upcase(path.substr(pos));
}

static std::u16string parent_path(const std::u16string& path) {
    return path.substr(0, std::max<size_t>(1, path.rfind(u'\\')));
}

bool Namespace::insert(const std::u16string& path, std::shared_ptr<Object> obj, std::shared_ptr<Object>& existing) {
    std::lock_guard lk(mu_);
    existing = exact(path);
    if (existing) return false;
    obj->name = path;
    if (obj->permanent) permanent_[path] = obj;
    else names_[path] = obj;
    folded_[folded_leaf(path)].push_back(path);
    if (path.size() > 1) ++children_[parent_path(path)];
    return true;
}

bool Namespace::populated(const std::u16string& path) {
    std::lock_guard lk(mu_);
    return children_.contains(path);
}

u64 Namespace::remove(const std::u16string& path, Object* obj) {
    std::lock_guard lk(mu_);
    auto it = names_.find(path);
    if (it == names_.end() || it->second.lock().get() != obj) return 0;
    names_.erase(it);
    auto group = folded_.find(folded_leaf(path));
    std::erase(group->second, path);
    if (group->second.empty()) folded_.erase(group);
    auto parent = children_.find(parent_path(path));
    if (--parent->second) return 0;
    auto dir = exact(parent->first);
    children_.erase(parent);
    return dir && !dir->permanent ? dir->server_obj : 0;
}

std::vector<std::pair<std::u16string, std::shared_ptr<Object>>> Namespace::list(const std::u16string& dir) {
    std::lock_guard lk(mu_);
    std::vector<std::pair<std::u16string, std::shared_ptr<Object>>> out;
    auto prefix = dir;
    if (prefix.empty() || prefix.back() != u'\\') prefix += u'\\';
    auto take = [&](const std::u16string& key, std::shared_ptr<Object> o) {
        if (!o || key.size() <= prefix.size() || key.compare(0, prefix.size(), prefix) != 0) return;
        if (key.find(u'\\', prefix.size()) != std::u16string::npos) return;
        out.emplace_back(o->name.substr(prefix.size()), o);
    };
    for (auto& [k, o] : permanent_) take(k, o);
    for (auto& [k, w] : names_) take(k, w.lock());
    return out;
}

}  // namespace nt
