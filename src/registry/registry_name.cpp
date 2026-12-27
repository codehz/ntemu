#include "cm.hpp"

#include <algorithm>
#include <fstream>

namespace nt::cm {

NTSTATUS Names::load(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return st::OBJECT_NAME_NOT_FOUND;
    // l_intl.nls: version, uppercase block length (including length word),
    // then the three-level 8/4/4 table of UTF-16 code unit deltas.
    u16 header[2];
    if (!in.read(reinterpret_cast<char*>(header), sizeof(header)) || header[0] != 1 || header[1] <= 256)
        return st::INVALID_IMAGE_FORMAT;
    std::vector<u16> t(header[1] - 1);
    if (!in.read(reinterpret_cast<char*>(t.data()), t.size() * sizeof(u16))) return st::INVALID_IMAGE_FORMAT;
    for (unsigned i = 0; i < 256; ++i) {
        if (t[i] > t.size() - 16) return st::INVALID_IMAGE_FORMAT;
        for (unsigned j = 0; j < 16; ++j)
            if (t[t[i] + j] > t.size() - 16) return st::INVALID_IMAGE_FORMAT;
    }
    table_ = std::move(t);
    return st::SUCCESS;
}

char16_t Names::upper(char16_t c) const {
    if (c < 128) return c >= u'a' && c <= u'z' ? c - 32 : c;
    const auto block = table_[c >> 8];
    const auto row = table_[block + ((c >> 4) & 15)];
    return static_cast<char16_t>(c + table_[row + (c & 15)]);
}

int Names::compare(NameView a, NameView b) const {
    for (size_t i = 0; i < std::min(a.size(), b.size()); ++i) {
        int diff = upper(a[i]) - upper(b[i]);
        if (diff) return diff;
    }
    return (a.size() > b.size()) - (a.size() < b.size());
}

u32 Names::hash(NameView name) const {
    // CM_KEY_FAST_INDEX ('lh') NameHint hash.
    u32 hash = 0;
    for (char16_t c : name) hash = hash * 37 + upper(c);
    return hash;
}

}  // namespace nt::cm
