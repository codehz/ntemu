#pragma once

namespace nt::activation {

// Call once at startup. The caller owns the fd, but not the socket path.
// Returns -1 for manual startup; malformed activation throws std::runtime_error.
int take_listener();
void ready();
void stopping();

} // namespace nt::activation
