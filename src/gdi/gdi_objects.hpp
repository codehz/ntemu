#pragma once

#include <memory>
#include <vector>
#include "dib.hpp"
#include "gdi_internal.hpp"

namespace nt::gdi_detail {
constexpr u32 bitmap = 5, font_type = 10, brush = 16, pen = 48;

struct GraphicObject {
    u32 color = 0;
    int width = 1, height = 1;
    std::vector<u32> bits;
    bool monochrome = false;
    std::unique_ptr<DibStorage> dib;
};

GraphicObject* lookup_bitmap(u64 h);
const GraphicObject* lookup_paint(u64 h, u32 type);
u32 create_graphic(u32 type, GraphicObject object);
u32 make_bitmap(i32 width, i32 height, u64 data);
}  // namespace nt::gdi_detail
