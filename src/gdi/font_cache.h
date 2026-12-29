#pragma once
#include "font_wire.h"
#include <algorithm>
#include <atomic>
#include <cstring>
#include <functional>
#include <string_view>

namespace nt {
// Keys use the original 16.16 matrix, never a lossy float conversion.
struct GlyphKey {
    unsigned face, code;
    int em, x_em;
    unsigned flags;
    int matrix[4];
    bool operator==(const GlyphKey&) const = default;

    static GlyphKey metric(const FontMessage& m, unsigned code) {
        return {m.face, code, m.em, m.x_em,
                m.natural | m.unhinted << 1 | m.indexed << 2 | m.fallback << 3, {}};
    }
    static GlyphKey bitmap(const FontMessage& m, const FontGlyph& g) {
        GlyphKey k{g.face, g.glyph, m.em, m.x_em, 16u | m.natural | m.unhinted << 1 | m.mono << 2, {}};
        std::copy_n(m.matrix, 4, k.matrix);
        return k;
    }
    unsigned bucket() const {
        static_assert(sizeof(GlyphKey) == 36);
        return std::hash<std::string_view>{}({reinterpret_cast<const char*>(this), sizeof(*this)}) % 32768;
    }
};

// Only the host writes. Bucket heads publish immutable records by byte
// offset; mask pixels follow the record. Offset zero terminates a chain.
struct CachedGlyph {
    GlyphKey key;
    unsigned next;
    union { FontGlyph metric; FontMask mask; };
};
struct FontCache {
    unsigned recycling, heads[32768];
    alignas(CachedGlyph) unsigned char arena[8 * 1024 * 1024];

    const CachedGlyph* find(const GlyphKey& key) const {
        unsigned at = std::atomic_ref(heads[key.bucket()]).load(std::memory_order_acquire);
        while (at) {
            auto entry = reinterpret_cast<const CachedGlyph*>(arena + at);
            if (entry->key == key) return entry;
            at = entry->next;
        }
        return nullptr;
    }
};
static_assert(std::atomic_ref<unsigned>::is_always_lock_free);

// One non-nested reader per GDI client under lock_gdi. The host cannot
// recycle the arena until all clients have released their borrowed pixels.
struct FontRead {
    const FontCache* cache;
    FontRead();
    FontRead(const FontRead&) = delete;
    void release();
    ~FontRead() { release(); }
    const CachedGlyph* find(const GlyphKey& key) const { return cache ? cache->find(key) : nullptr; }
};
} // namespace nt
