#pragma once

#include <vector>
#include "gdi_internal.hpp"
#include "window.hpp"

namespace nt::gdi_detail {
using Region = std::vector<WindowRect>;
struct RegionAttr {
    u32 flags, complexity;
    WindowRect bounds;
};
struct RegionObject {
    Region rects;
    RegionAttr* region = nullptr;
};

RegionObject* lookup_region(u64 h);
u64 create_region(RegionObject o);
u64 shape_error(u32 error);
u32 complexity(const Region& r);
void publish_region(RegionObject& o);
const Region* source_region(u32 h, WindowReply& storage);
bool set_rect(Region& r, i32 l, i32 t, i32 right, i32 bottom);
bool combine_regions(Region& dest, const Region& a, const Region& b, u32 mode);
}  // namespace nt::gdi_detail
