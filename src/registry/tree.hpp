#pragma once
#include <map>
#include <memory>
#include <optional>
#include <unordered_map>
#include "cm_rpc.hpp"
#include "hive_view.hpp"

namespace nt::cm {

// Folded child name -> target. Zero hides a baseline child. The original
// spelling is retained on the child itself. Value order is insertion order.
struct Delta {
    u64 parent = 0, time = 0;
    std::u16string name, cls;
    bool deleted = false, transient = false, link = false;
    // Dynamic hives use session handles even for nonvolatile keys.
    u64 mount_root = 0;
    bool mounted = false;
    std::vector<u8> security;
    std::u16string target;
    std::map<std::u16string, u64> children;
    std::vector<RegValue> values;
    std::vector<std::u16string> hidden;
};
using Overlay = std::map<u64, Delta>;
struct Batch {
    Overlay changes;
    u64 next = 0;
    u64 notify = 0;
    u32 mask = 0;
    std::string source_identity;
};

class Tree {
public:
    struct ViewPath {
        NTSTATUS status;
        u64 root;
        std::u16string name;
    };
    ViewPath view_path(const Request& req) const;
    NTSTATUS init(const std::string& root);
    NTSTATUS read(const Request& req, Reply& out);
    NTSTATUS prepare(const Request& req, Batch& batch, Reply& out);
    void apply(Batch& batch);
    bool below(u64 id, u64 ancestor) const;
    const Overlay& state() const { return nodes_; }
    u64 next() const { return next_; }
    u64 session() const { return session_; }
    // During a transaction nodes_ holds only private afterimages. Untouched
    // keys fall through to the committed overlay, then the native hive.
    void swap_overlay(Overlay& nodes, u64& next, u64& session) {
        committed_ = committed_ ? nullptr : &nodes;
        nodes_.swap(nodes);
        std::swap(next_, next);
        std::swap(session_, session);
        cache_.clear();
    }
    std::vector<u8> identity;
    bool matches_identity(std::span<const u8> saved) const;

private:
    std::vector<size_t> location_offsets_;
    friend class HiveIO;
    struct Index {
        std::vector<u64> children;
        std::vector<std::pair<bool, u32>> values;
        KeyMetadata meta;
    };
    Names names_;
    std::unordered_map<u32, std::unique_ptr<HiveView>> hives_;
    Overlay nodes_;
    const Overlay* committed_ = nullptr;
    std::unordered_map<u64, Index> cache_;
    u64 next_ = 1ull << 62, session_ = 2ull << 62;
    u64 system_ = 0, alias_ = 0;
    void project_brokers(const std::string& root);
    std::u16string fold(NameView name) const;
    HiveView* hive(u64 id) const;
    NTSTATUS node(u64 id, const Delta*& out) const;
    NTSTATUS child(u64 id, NameView name, u64& result) const;
    NTSTATUS resolve(u64 root, NameView path, u32 options, u64& id, unsigned depth = 0) const;
    RegValue base_value(u64 id, HiveValue&& native) const;
    NTSTATUS value(u64 id, NameView name, RegValue& result) const;
    bool proxy_configured() const;
    NTSTATUS info(u64 id, RegKeyInfo& out, bool full = false);
    NTSTATUS index(u64 id, const Index*& result);
    NTSTATUS enum_value(u64 id, u32 i, RegValue& result);
    // Lazily materialized NK descriptors, never included in snapshots.
    mutable Overlay baseline_;
};

}  // namespace nt::cm
