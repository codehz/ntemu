#pragma once

namespace nt {

// Run synchronously in a dedicated, single-threaded foreground helper, never
// on a Runtime dispatch thread. All descriptors are borrowed. Use -1 for a
// missing TTY direction; at least one must be present. The helper is the sole
// user of its ends of the three ConPTY byte streams.
// Returns 0 on VT output EOF or terminal disconnect, 1 on error, or 128 +
// signal on termination. The caller owns closing the streams on return.
int run_terminal_bridge(int tty_in, int tty_out, int vt_in_write, int vt_out_read, int signal_write);

}  // namespace nt
