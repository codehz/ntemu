#pragma once

#include <mutex>
#include "nt.hpp"

namespace nt {
struct LogFont;
namespace gdi_detail {
constexpr u32 white = 0xffffff, invalid = 0xffffffff;

// Keep the guard alive while using any borrowed GDI object or DC.
[[nodiscard]] std::lock_guard<std::mutex> lock_gdi();
u32 stock_object(u32 id);
const LogFont* lookup_font(u64 h, u32 dpi);
bool remove_object(u32 h);
}  // namespace gdi_detail
}  // namespace nt
