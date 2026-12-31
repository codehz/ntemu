#pragma once
#include "nt.hpp"
#include <vector>

namespace nt {
constexpr u32 cursor_max_side = 512;

// USER32 resolves missing ANI rate and sequence chunks before the syscall.
struct CursorSequence {
    struct Step { u32 frame, jiffies; }; // 1/60 second per jiffy
    std::vector<u64> frames;
    std::vector<Step> steps;
    static bool valid_counts(u32 images, u32 count) {
        return images && count && images <= 0xffff && count <= 0xffff;
    }
};

// Windows stock cursor ordinals, not guest handles. Xcursor/CSS, legacy
// Xcursor name, and X11 cursor-font glyph for hosts without a theme.
struct CursorStyle { const char* name; const char* alias; u16 glyph; };
constexpr CursorStyle cursor_style(u32 id) {
    switch (id) {
    case 32513: return {"text", "xterm", 152};
    case 32514: return {"wait", "watch", 150};
    case 32515: return {"crosshair", "cross", 34};
    case 32516: return {"up_arrow", "center_ptr", 22};
    case 32640: case 32646: return {"move", "fleur", 52};
    case 32641: return {"icon", "draped_box", 48};
    case 32642: return {"nwse-resize", "size_fdiag", 134};
    case 32643: return {"nesw-resize", "size_bdiag", 136};
    case 32644: return {"ew-resize", "sb_h_double_arrow", 108};
    case 32645: return {"ns-resize", "sb_v_double_arrow", 116};
    case 32648: return {"not-allowed", "crossed_circle", 88};
    case 32649: return {"pointer", "hand2", 60};
    case 32650: return {"progress", "left_ptr_watch", 150};
    case 32651: return {"help", "question_arrow", 92};
    case 32671: return {"pin", "pointer", 60};
    case 32672: return {"person", "pointer", 60};
    default: return {"default", "left_ptr", 68};
    }
}
} // namespace nt
