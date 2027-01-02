#pragma once

#include "cm.hpp"
#include <span>
#include <string>
#include <vector>

namespace nt::cm {

struct HiveKey {
    std::u16string name, class_name;
    u32 parent{}, flags{};
    KeyMetadata meta{};
};

struct HiveValue {
    std::u16string name;
    u32 type{};
    std::span<const u8> data;
    std::vector<u8> storage;

    // Moving transfers the buffer referenced by data; a shallow copy would alias it.
    HiveValue() = default;
    HiveValue(HiveValue&&) = default;
    HiveValue& operator=(HiveValue&&) = default;
};

// Names must outlive the view. Mapped spans expire on successful remount or destruction.
class HiveView {
public:
    explicit HiveView(const Names& names) : names_(names) {}
    ~HiveView();
    HiveView(const HiveView&) = delete;
    HiveView& operator=(const HiveView&) = delete;
    HiveView(HiveView&&) = delete;
    HiveView& operator=(HiveView&&) = delete;

    NTSTATUS mount(const std::string& path);
    u32 root() const { return root_; }
    const std::string& source_identity() const { return source_identity_; }
    NTSTATUS key(u32 offset, HiveKey& out) const;
    NTSTATUS child(u32 parent, u32 index, u32& offset) const;
    NTSTATUS find_child(u32 parent, NameView name, u32& offset) const;
    NTSTATUS value(u32 key, u32 index, HiveValue& out) const;
    NTSTATUS find_value(u32 key, NameView name, HiveValue& out) const;
    NTSTATUS security(u32 key, std::span<const u8>& out) const;

private:
    using Bytes = std::span<const u8>;
    Bytes cell(u32 offset) const;
    Bytes nk(u32 offset) const;
    NTSTATUS select_child(u32 parent, u32 index, const NameView* name, u32& offset) const;
    NTSTATUS select_value(u32 key, u32 index, const NameView* name, HiveValue& out) const;
    NTSTATUS payload(Bytes vk, HiveValue& out) const;

    const Names& names_;
    Bytes file_;
    std::string source_identity_;
    std::vector<u32> bin_ends_;
    u32 root_ = 0xffffffffu;
};

}  // namespace nt::cm
