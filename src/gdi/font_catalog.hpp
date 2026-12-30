#pragma once
#include "font_wire.h"
#include "abi/gdi_font.hpp"

namespace nt {
// Owned by the process cache. Borrow only under the GDI table lock.
struct RealizedFont {
    FontDescription face;
    TextMetric metric;
    int em, x_em;
    bool natural, mono;
    int horizontal(int units) const;
};
const RealizedFont* realize_font(const LogFont&, u32 dpi);
} // namespace nt
