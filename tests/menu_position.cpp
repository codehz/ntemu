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

    // Right/Bottom win over Center/VCenter; TPM_RIGHTBUTTON alone aligns nothing.
    check(400, 300, 100, 80, 0x2c, 0, 300, 220);
    check(400, 300, 100, 80, 0x1c, 0, 300, 260);
    check(400, 300, 100, 80, 0x06, 0, 350, 300);

    // work_area picks the nearest monitor's work rectangle (bounds on a
    // seam belong to the parent side), falls back when work is empty, and
    // reports an empty rectangle when there are no monitors.
    auto check_area = [&](int x, int y, int parent, unsigned dpi, nt::UserWindow::Rect expected) {
        auto got = nt::menu_position::work_area(screens, x, y, parent, dpi);
        assert(got.left == expected.left && got.top == expected.top &&
               got.right == expected.right && got.bottom == expected.bottom);
    };
    check_area(400, 300, 0, 0, {20, 30, 1200, 860});
    check_area(-200, 100, 0, 0, {-990, -180, 0, 560});
    check_area(-1, 599, 0, 0, {-990, -180, 0, 560});
    check_area(400, 300, 120, 0, {20, 30, 1200, 860});
    check_area(400, 300, 0, 144, {20, 30, 1200, 860});
    check_area(400, 300, 0, 96, {13, 20, 800, 573});
    check_area(-200, 100, 0, 96, {-495, -90, 0, 280});
    check_area(INT_MIN, INT_MIN, 0, 0, {-990, -180, 0, 560});
    check_area(INT_MAX, INT_MAX, 0, 0, {20, 30, 1200, 860});
    check_area(INT_MIN, INT_MAX, 0, 0, {-990, -180, 0, 560});
    nt::UserMonitor bad{};
    bad.bounds = {0, 0, 800, 600};
    bad.work = {10, 10, 10, 600}; // empty work falls back to bounds
    auto fallback = nt::menu_position::work_area({&bad, 1}, 100, 100, 0, 0);
    assert(fallback.left == 0 && fallback.top == 0 && fallback.right == 800 &&
           fallback.bottom == 600);
    auto empty = nt::menu_position::work_area(std::span<const nt::UserMonitor>{}, 5, 6, 0, 0);
    assert(empty.left == 0 && empty.top == 0 && empty.right == 0 && empty.bottom == 0);
    int px = 5, py = 6;
    nt::menu_position::place(std::span<const nt::UserMonitor>{}, px, py, 100, 80, 0, 0);
    assert(px == 5 && py == 6);

    // Exclusion rectangles push an overlapping menu just past the nearest
    // free edge (below, above, right, left) inside the work area; a
    // non-overlapping, degenerate, or unplaceable exclusion changes nothing.
    auto check_ex = [&](int x, int y, int w, int h, unsigned flags, int parent,
                        nt::WindowRect ex, int left, int top) {
        nt::menu_position::place(screens, x, y, w, h, flags, parent, 0, &ex);
        assert(x == left && y == top);
    };
    check_ex(400, 300, 100, 80, 0, 0, {500, 300, 600, 380}, 400, 300); // touching only
    check_ex(400, 300, 100, 80, 0, 0, {400, 300, 500, 380}, 400, 380); // below
    check_ex(400, 300, 100, 80, 0, 0, {400, 350, 500, 860}, 400, 270); // below blocked, above
    check_ex(400, 300, 100, 80, 0, 0, {400, 30, 500, 860}, 500, 300); // above blocked, right
    check_ex(400, 300, 100, 80, 0, 0, {400, 30, 1200, 860}, 300, 300); // right blocked, left
    check_ex(400, 300, 100, 80, 0, 0, {20, 30, 1200, 860}, 400, 300); // no free edge
    check_ex(1100, 200, 100, 80, 0, 120, {1100, 200, 1200, 280}, 1100, 280); // cascade below
    check_ex(1101, 840, 100, 80, 0, 120, {881, 780, 981, 860}, 881, 700); // cascade above
    check_ex(500, 200, 100, 80, 0x8000, 120, {280, 200, 380, 280}, 280, 280); // RTL cascade
    check_ex(-200, 100, 100, 80, 0, 0, {-200, 100, -100, 180}, -200, 180); // second monitor
    check_ex(1100, 780, 100, 80, 0, 0, {1100, 780, 1200, 860}, 1100, 700); // work-area corner
    check_ex(20, 30, 100, 80, 0, 0, {100, 30, 200, 110}, 20, 110); // work-area corner
    check_ex(400, 300, 100, 80, 0, 0, {400, 300, 400, 380}, 400, 300); // empty exclusion
    check_ex(400, 300, 100, 80, 0, 0, {400, 380, 500, 300}, 400, 300); // inverted exclusion
    check_ex(INT_MIN, INT_MIN, 100, 80, 0x24, 0, {-990, -180, -890, -100}, -990, -100);
    check_ex(400, 300, 0, 80, 0, 0, {400, 300, 500, 380}, 400, 300);
}
