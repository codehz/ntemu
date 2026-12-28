#include <cassert>
#include <climits>
#include "user/menu_position.hpp"

int main() {
    nt::UserMonitor screens[2]{};
    screens[0].bounds = {0, 0, 1200, 900};
    screens[0].work = {20, 30, 1200, 860};
    screens[0].dpi = 144;
    screens[1].bounds = {-1000, -200, 0, 600};
    screens[1].work = {-990, -180, 0, 560};
    screens[1].dpi = 192;
    auto check = [&](int x, int y, int w, int h, unsigned flags, int parent, int left, int top) {
        nt::menu_position::place(screens, x, y, w, h, flags, parent);
        assert(x == left && y == top);
    };

    // Alignment operates on the original anchor, even across a monitor seam.
    check(400, 300, 101, 81, 0x14, 0, 350, 260);
    check(-200, 100, 100, 80, 0x28, 0, -300, 20);
    check(0, 100, 100, 80, 0x08, 0, 20, 100);
    check(400, 300, 100, 80, 2, 0, 400, 300); // TPM_RIGHTBUTTON is not alignment
    check(-999, -199, 100, 80, 0, 0, -990, -180);
    check(-1, 599, 100, 80, 0, 0, -100, 480);
    check(1199, 899, 1300, 950, 0, 0, 20, 30);
    check(-100, 700, 100, 80, 0, 0, 20, 700); // primary is 100 away vs 101
    check(INT_MIN, INT_MIN, 100, 80, 0x24, 0, -990, -180);
    check(INT_MAX, INT_MAX, 100, 80, 0, 0, 1100, 780);

    // Cascades ignore root alignment, flip past the full parent, and stay
    // on the parent monitor even if its right edge touches the next one.
    check(1100, 200, 100, 80, 0x24, 120, 1100, 200);
    check(1101, 840, 100, 80, 0, 120, 881, 780);
    check(0, 200, 100, 80, 0, 120, -220, 200);
    check(500, 200, 100, 80, 0x8000, 120, 280, 200);
    check(150, 200, 100, 80, 0x8000, 120, 150, 200);
    check(800, 200, 700, 80, 0, 120, 20, 200);
}
