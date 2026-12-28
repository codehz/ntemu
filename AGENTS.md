# Repository Guidelines

## Project Overview

ntemu runs unmodified x86_64 Windows PE programs and Microsoft DLLs directly in Linux user space. It emulates NT kernel services, not the CPU. Treat guests as native code, not sandboxed workloads.

## Architecture & Data Flow

1. `src/main.cpp` initializes path resolution, virtual memory and traps. `src/boot/boot.cpp` maps ntdll and the executable, builds the PEB, TEB and process parameters, then enters ntdll’s `LdrInitializeThunk`. Guest GS points to the TEB; FS remains Linux TLS.
2. Linux Syscall User Dispatch raises `SIGSYS` for guest syscalls. `src/runtime/trap.cpp` passes the saved context to `src/runtime/syscall.cpp`. Follow this implementation over older seccomp descriptions.
3. The client owns mappings, handles and file I/O. The auto-started server owns shared names, waits, process/thread IDs and file sharing rules. Each thread makes synchronous Unix socket requests; the server uses a poll loop. A wait can block the caller without blocking the server.

## Key Directories

- `src/*/nt_*.cpp`: keep NT handlers in their owning subsystem (executive, io, ipc, memory, registry, user or gdi).
- `src/memory/`: PE mapping and relocation in `image.cpp`; Windows allocation and protection semantics in `vm.cpp`.
- `src/fs/`: resolve NT paths case-insensitively. `C:` maps to the Windows root; `Z:` exposes the host filesystem.
- For RPC changes, update `src/common/protocol.hpp`, `src/client/kernel_client.cpp` and `src/server/server.cpp` together. Preserve existing operation numbers and match field order on both sides.

## Development Commands

~~~sh
make -j$(nproc)                  # build/ntemu
make hello                       # build both test PEs
# First run only, if rootfs/ is missing:
python3 scripts/extract_rootfs.py --iso /path/to/windows11-x64.iso
./build/ntemu --log 2 tools/hello.exe
./build/ntemu 'C:\Windows\System32\cmd.exe' /c echo hello world
make check                       # builds host and fixtures, runs smoke tests
make test                        # build/run guest regression fixtures
make clean                       # removes build/ and generated test PEs
~~~

Use `--root DIR` or `NTEMU_ROOT` for a nondefault root. Use `--log 0` for output checks, `2` for syscall traces and `3` for object, file and memory detail. No lint target exists; review `-Wall -Wextra` diagnostics.

## Code Conventions & Common Patterns

- Use four spaces, same-line braces, `namespace nt`, PascalCase types and snake_case functions. Keep file-local helpers in anonymous namespaces.
- Register handlers with `NTSYS(NtFoo)` by export name. Never hardcode service numbers: binding reads the loaded ntdll stubs. Read arguments via `c.arg(i)`, `c.arg32(i)` or `c.flag(i)`. Return `st::*` statuses and check `ok(s)` rather than comparing to zero.
- Use existing state accessors (`process()`, `client()`, `AddressSpace::get()`), not a new injection framework. Never use a local handle as a server object ID.

## Important Files

- `src/common/nt.hpp` defines guest ABI layouts and statuses. Preserve size and offset assertions; consult `docs/reference.md` for loader assumptions.
- `Makefile` discovers only `src/*.cpp` and `src/*/*.cpp`. Update source and include paths before nesting modules deeper.

## Runtime/Tooling Preferences

Use Linux x86_64 with Syscall User Dispatch, GNU Make and C++20 g++ with pthreads. No package manager is required. Test PEs need Clang targeting Windows MSVC, `lld-link` and `/usr/lib/wine/x86_64-windows/libkernel32.a`.

Supply your own Windows 11 x64 image. Extraction uses Python 3, 7z and `wimlib-imagex`. An existing `.work/sources/install.wim` takes precedence over `--iso`. Keep Windows files, `.work/` and generated binaries out of commits.

## Testing & QA

Run `make check` with the Windows DLLs installed. It expects `hello world` from `tools/hello.exe` and exit 42 from `tools/hello_exit.exe`. The cmd echo check runs only if `rootfs/Windows/System32/cmd.exe` exists, even with a custom root. There is no unit framework or coverage threshold. For behavior outside these checks, provide a focused guest command and its observed output or exit status.
