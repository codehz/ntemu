# Repository Guidelines

## Project Overview

ntemu runs unmodified x86_64 Windows PE programs and Microsoft DLLs directly in Linux user space. It emulates NT kernel services, not the CPU. Treat guests as native code, not sandboxed workloads.

## Architecture & Data Flow

1. `src/cli/main.cpp` handles `ntemu` commands. `ntemu-runtime` (`src/server/main.cpp`) owns the instance and launches `ntemu-host` (`src/host/main.cpp`). `src/boot/boot.cpp` maps ntdll and the executable, builds the PEB, TEB and process parameters, then enters ntdll’s `LdrInitializeThunk`. Guest GS points to the TEB; FS remains Linux TLS.
2. Linux Syscall User Dispatch raises `SIGSYS` for guest syscalls. `src/runtime/trap.cpp` passes the saved context to `src/runtime/syscall.cpp`. Follow this implementation over older seccomp descriptions.
3. The client owns mappings, handles and file I/O. The runtime owns shared names, waits, process/thread IDs and file sharing rules. Keep CLI control traffic separate from per-thread kernel RPC (`kernel.sock`). The server uses epoll; a wait can block the caller without blocking the server.

## Key Directories

- `src/*/nt_*.cpp`: keep NT handlers in their owning subsystem (executive, io, ipc, memory, registry, user or gdi).
- `src/memory/`: PE mapping and relocation in `image.cpp`; Windows allocation and protection semantics in `vm.cpp`.
- `src/fs/`: resolve NT paths case-insensitively. `C:` maps to the Windows root; `Z:` exposes the host filesystem.
- For RPC changes, update `src/common/protocol.hpp`, `src/client/kernel_client.cpp` and `src/server/server.cpp` together. Preserve existing operation numbers and match field order on both sides.

## Development Commands

~~~sh
cmake -S . -B build -G Ninja
cmake --build build              # build/ntemu, host tests and required fixtures
# First run only, if rootfs/ is missing:
python3 scripts/extract_rootfs.py --iso /path/to/windows11-x64.iso
./build/ntemu run --ephemeral --root rootfs --log 2 build/tests/hello.exe
./build/ntemu run --ephemeral --root rootfs --log 0 'C:\Windows\System32\cmd.exe' /c echo hello world
ctest --test-dir build --output-on-failure
ctest --test-dir build -L '^guest$'
cmake --build build --target clean
~~~

For persistent state, use `ntemu instance create --instance DIR --root DIR` once. `ntemu run --instance DIR PROGRAM` owns the instance exclusively for one run. For shared launches start `ntemu-runtime --instance DIR` in the foreground, wait for readiness, then use `ntemu exec --instance DIR --env KEY=VALUE PROGRAM` and `ntemu shutdown --instance DIR`. Do not wait for idle exit.

Alternatively use `ntemu-runtime --profile NAME` or systemd user socket activation (`ntemu@NAME.socket`), then `ntemu exec --profile NAME PROGRAM`. Bare `exec` selects profile `default`. Profiles clear inherited `NTEMU_*`, proxy and CA overrides; see `src/common/profile.cpp` and `docs/usage.md`. Use isolated instances for tests, not the user's default profile.

Use `--log 0` for output checks, `2` for syscall traces and `3` for object, file and memory detail. Check runtime stderr or direct guest logs to `--trace FILE`. No lint target exists; review `-Wall -Wextra` diagnostics.

## Code Conventions & Common Patterns

- Use four spaces, same-line braces, `namespace nt`, PascalCase types and snake_case functions. Keep file-local helpers in anonymous namespaces.
- Register handlers with `NTSYS(NtFoo)` by export name. Never hardcode service numbers: binding reads the loaded ntdll stubs. Read arguments via `c.arg(i)`, `c.arg32(i)` or `c.flag(i)`. Return `st::*` statuses and check `ok(s)` rather than comparing to zero.
- Use existing state accessors (`process()`, `client()`, `AddressSpace::get()`), not a new injection framework. Never use a local handle as a server object ID.

## Important Files

- `src/common/nt.hpp` defines guest ABI layouts and statuses. Preserve size and offset assertions; consult `docs/reference.md` for loader assumptions.
- `src/CMakeLists.txt` lists core sources explicitly. Keep the single subsystem level and update the source list when adding files.

## Runtime/Tooling Preferences

Use Linux x86_64 with Syscall User Dispatch, CMake 3.24+, Ninja and C++20 g++ with pthreads. No package manager is required. Test PEs need Clang targeting Windows MSVC, `lld-link`, `llvm-rc` and `/usr/lib/wine/x86_64-windows/libkernel32.a`.

Supply your own Windows 11 x64 image. Extraction uses Python 3, 7z and `wimlib-imagex`. An existing `.work/sources/install.wim` takes precedence over `--iso`. Keep Windows files, `.work/` and generated binaries out of commits.

## Testing & QA

Run `ctest --test-dir build -L '^smoke$'` with the Windows DLLs installed. It expects `hello world` from `build/tests/hello.exe` and exit 42 from `build/tests/hello_exit.exe`. The cmd echo check runs only if `rootfs/Windows/System32/cmd.exe` exists, even with a custom root. Register guest expectations in `tests/regular.cmake`. For behavior outside these checks, provide a focused guest command and its observed output or exit status.
