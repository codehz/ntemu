#pragma once

#include "console.hpp"
#include <termios.h>
#include <algorithm>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <vector>

namespace nt::console_host {

constexpr u32 ENABLE_PROCESSED_INPUT = 0x1, ENABLE_LINE_INPUT = 0x2, ENABLE_ECHO_INPUT = 0x4;
constexpr u32 ENABLE_PROCESSED_OUTPUT = 0x1, ENABLE_WRAP_AT_EOL_OUTPUT = 0x2,
              ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x4;
constexpr u32 LEFT_CTRL_PRESSED = 0x8, SHIFT_PRESSED = 0x10, ENHANCED_KEY = 0x100;

struct Cell {
    char16_t ch = u' ';
    u16 attr = 7;
};

struct KeyEvent {
    u16 vk = 0, scan = 0;
    char16_t ch = 0;
    u32 state = 0;
    bool down = true;
};

struct Viewport {
    int x, y, w, h;
};

struct State {
    std::mutex mu;
    std::mutex reader;
    std::condition_variable input;
    u64 interrupt = 0;
    bool input_closed = false;
    int in_fd = 0, out_fd = 1;
    bool in_tty = false, out_tty = false;
    bool saved_ok = false;
    termios saved{};
    bool raw_set = false;
    u32 in_cp = 936, out_cp = 936;
    u32 in_mode = ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT;
    u32 out_mode = ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT;
    int w = 80, h = 25, cx = 0, cy = 0;
    int max_w = w, max_h = h;
    Viewport view{0, 0, w, h};
    u16 attr = 7;
    bool cursor_visible = true;
    u32 cursor_size = 25;
    std::u16string title = u"NtEmu";
    std::vector<Cell> grid;
    std::deque<KeyEvent> keys;
    std::string pending_bytes;
    std::string out_partial;
    std::u16string pending_line;
    int dirty_y0 = 0, dirty_y1 = -1;

    Cell& at(int x, int y) { return grid[static_cast<size_t>(y) * w + x]; }
    const Cell& at(int x, int y) const { return grid[static_cast<size_t>(y) * w + x]; }
    void mark(int y0, int y1) {
        if (dirty_y1 < dirty_y0) { dirty_y0 = y0; dirty_y1 = y1; }
        else { dirty_y0 = std::min(dirty_y0, y0); dirty_y1 = std::max(dirty_y1, y1); }
    }
    void mark_all() { mark(0, h - 1); }
};

State& state();
std::u16string bytes_to_utf16(u32 cp, const std::string& in);
std::string utf16_to_bytes(u32 cp, const std::u16string& in);
void emit_raw(const std::string& s);
void flush_paint(State& st);
void set_viewport(State& st, Viewport view);
void follow_cursor(State& st);
void newline(State& st);
void write_text(State& st, const std::u16string& text);
bool tty_ready(int timeout_ms);
void pump_input(State& st);
NTSTATUS read_console(State& st, std::unique_lock<std::mutex>& lock, std::u16string& text);
NTSTATUS send_control(u8 event, u32 group);

}  // namespace nt::console_host
