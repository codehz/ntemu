#pragma once

// Private ABI between the freestanding PE theme publisher and USER.
// A nonzero state count identifies an IST_SIZE glyph strip. Absent
// MINSIZE defaults to the dimensions of one state, not the whole strip.
typedef struct ThemeSizeRule {
    unsigned states, min_width, min_height, min_dpi;
} ThemeSizeRule;
