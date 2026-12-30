#include "registry_info.hpp"

#include <cassert>
#include <cstdint>
#include <initializer_list>
#include <string_view>
#include <utility>

using namespace nt;
using namespace nt::cm;

namespace {
using Bytes = std::vector<u8>;

Bytes record(std::initializer_list<u32> words, Bytes tail = {}) {
    Bytes bytes;
    for (u32 word : words) {
        for (unsigned shift = 0; shift < 32; shift += 8)
            bytes.push_back(static_cast<u8>(word >> shift));
    }
    bytes.insert(bytes.end(), tail.begin(), tail.end());
    return bytes;
}

// Probe every truncation boundary and reuse dirty storage between calls.
template<class T>
void check(NTSTATUS (*serialize)(u32, const T&, u32, Bytes&), u32 cls, const T& input,
           const Bytes& expected, u32 overflow_from = UINT32_MAX) {
    Bytes out;
    for (u32 len = 0; len <= expected.size() + 1; ++len) {
        out.assign(80, 0xaa);
        NTSTATUS status = len >= expected.size() ? st::SUCCESS :
                          len >= overflow_from ? st::BUFFER_OVERFLOW : st::BUFFER_TOO_SMALL;
        assert(serialize(cls, input, len, out) == status);
        assert(out == expected);
    }
}

void keys() {
    RegKeyInfo k;
    k.name = u"\u4e2d";
    k.name_bytes = 2;
    k.class_name = u"AB";
    k.path = u"\\\u4e2d";
    k.last_write = 0x100000002ull;
    k.subkeys = 3;
    k.max_name_len = 4;
    k.max_class_len = 6;
    k.values = 7;
    k.max_value_name_len = 8;
    k.max_value_data_len = 9;
    check(key_info, 0, k, record({2,1,0,2}, {0x2d,0x4e}));
    check(key_info, 1, k, record({2,1,0,26,4,2}, {0x2d,0x4e,'A',0,'B',0}));
    check(key_info, 2, k, record({2,1,0,44,4,3,4,6,7,8,9}, {'A',0,'B',0}));
    check(key_info, 3, k, record({4}, {'\\',0,0x2d,0x4e}), 0);
    check(key_info, 4, k, record({2,1,0,3,4,7,8,9,2,0}));
    check(key_info, 5, k, record({0,0,0}));
    check(key_info, 6, k, record({0}));
    check(key_info, 7, k, record({0}));
    check(key_info, 8, k, record({1}));
    k.class_name.clear();
    check(key_info, 1, k, record({2,1,0,UINT32_MAX,0,2}, {0x2d,0x4e}));
    check(key_info, 2, k, record({2,1,0,UINT32_MAX,0,3,4,6,7,8,9}));
    Bytes out{1};
    assert(key_info(9, k, 0, out) == st::INVALID_INFO_CLASS && out.empty());
}

void values() {
    RegValue v{0, u"abc", 3, {1,0,2}};
    check(value_info, 0, v, record({0,3,6}, {'a',0,'b',0,'c',0}), 12);
    auto full = record({0,3,32,3,6}, {'a',0,'b',0,'c',0,0,0,0,0,0,0,1,0,2});
    check(value_info, 1, v, full, 20);
    check(value_info, 2, v, record({0,3,3}, {1,0,2}), 12);
    check(value_info, 3, v, full, 20);
    check(value_info, 4, v, record({3,3}, {1,0,2}), 8);
    v.name.clear();
    check(value_info, 1, v, record({0,3,24,3,0,0}, {1,0,2}), 20);
    v.data.clear();
    check(value_info, 2, v, record({0,3,0}));
    Bytes out{1};
    assert(value_info(5, v, 100, out) == st::INVALID_INFO_CLASS && out.empty());
}

void branding() {
    // Skip an unrelated entry, then read an unaligned DWORD without consuming padding.
    RegValue policy{0, u"ProductPolicy", 3, record({
        100, 80, 0, 0, 1,                   // v1 header
        20 | (2u << 16), 1, 0, 0, 'X',     // unrelated record
        60 | (38u << 16), 4 | (4u << 16), 0, 0
    })};
    for (char c : std::string_view("Kernel-BrandingInfo")) {
        policy.data.push_back(c);
        policy.data.push_back(0);
    }
    policy.data.insert(policy.data.end(), {0x78,0x56,0x34,0x12,0xaa,0xaa});
    assert(branding_id(policy) == 0x12345678);
    for (auto [offset, replacement] : {std::pair{0,99}, {4,79}, {4,81}, {16,2}, {20,0}, {20,19},
                                       {40,64}, {42,39}, {44,3}, {46,5}, {56,'X'}}) {
        auto malformed = policy;
        malformed.data[offset] = replacement;
        assert(!branding_id(malformed));
    }
    policy.type = 1;
    assert(!branding_id(policy));
}

void multiple() {
    RegValue input[] = {{0,u"a",3,{1}}, {0,u"",1,{}}, {0,u"b",4,{2,3,4,5}}, {0,u"a",3,{1}}};
    std::vector<MultipleEntry> entries;
    Bytes out(16, 0xaa);
    const Bytes expected{1,0,0,0,2,3,4,5,1};
    for (u32 len : {0u, 8u, 9u, 10u}) {
        assert(multiple_info(input, len, entries, out) == (len < 9 ? st::BUFFER_OVERFLOW : st::SUCCESS));
        assert(out == expected && entries.size() == 4);
        const u32 offsets[] = {0,4,4,8};
        for (size_t i = 0; i < entries.size(); ++i) {
            assert(entries[i].type == input[i].type);
            assert(entries[i].data_off == offsets[i]);
            assert(entries[i].data_len == input[i].data.size());
        }
    }
    assert(multiple_info({input + 1, 1}, 0, entries, out) == st::SUCCESS);
    assert(out.empty() && entries.size() == 1 && entries[0].data_off == 0);
    assert(multiple_info({}, 0, entries, out) == st::INVALID_PARAMETER);
    assert(entries.empty() && out.empty());
}
}  // namespace

int main() {
    keys();
    values();
    branding();
    multiple();
}
