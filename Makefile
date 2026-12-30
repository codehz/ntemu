CXX ?= g++
CXXFLAGS ?= -std=c++20 -O1 -g -Wall -Wextra -Wno-unused-parameter -fno-omit-frame-pointer -pthread
LDLIBS ?= -luring -lssl -lcrypto -lidn2
LDLIBS += -lexpat
LDFLAGS ?= -pthread -Wl,-z,noexecstack

INCLUDE_DIRS := common runtime memory boot fs server client registry console devices net rpc services host
INCLUDES := -Isrc $(addprefix -Isrc/,$(INCLUDE_DIRS))
SRCS := $(wildcard src/*.cpp src/*/*.cpp)
OBJS := $(patsubst src/%.cpp,build/obj/%.o,$(SRCS))
DEPS := $(OBJS:.o=.d)

all: build/ntemu

KNOWN_DEPS := $(wildcard $(DEPS))
-include $(KNOWN_DEPS)
# Recompile pre-depfile objects once, including after a lost .d file.
.PHONY: missing-depfile
$(patsubst %.d,%.o,$(filter-out $(KNOWN_DEPS),$(DEPS))): missing-depfile

LDLIBS += -lcairo
WAYLAND := $(shell pkg-config --exists wayland-client wayland-cursor xkbcommon 'wayland-protocols >= 1.31' && echo yes)
ifeq ($(WAYLAND),yes)
WP := $(shell pkg-config --variable=pkgdatadir wayland-protocols)
WL_XML := stable/xdg-shell/xdg-shell stable/viewporter/viewporter staging/fractional-scale/fractional-scale-v1 \
          unstable/xdg-output/xdg-output-unstable-v1 unstable/text-input/text-input-unstable-v3
ifneq ($(wildcard $(WP)/staging/xdg-toplevel-icon/xdg-toplevel-icon-v1.xml),)
WL_XML += staging/xdg-toplevel-icon/xdg-toplevel-icon-v1
endif
wl_name = $(subst -unstable-v1,,$(notdir $(1)))
define wl_protocol
build/wl/$(call wl_name,$(1)).h: $(WP)/$(1).xml
	@mkdir -p build/wl
	wayland-scanner client-header $$< $$@
build/wl/$(call wl_name,$(1)).o: $(WP)/$(1).xml Makefile
	@mkdir -p build/wl
	wayland-scanner private-code $$< $$@.c
	$$(CC) -c $$@.c -o $$@
endef
$(foreach p,$(WL_XML),$(eval $(call wl_protocol,$(p))))
WL_FILES := $(foreach p,$(WL_XML),build/wl/$(call wl_name,$(p)))
DISPLAY_SRC += tools/display_wayland.cpp
DISPLAY_FLAGS += -DHAVE_WAYLAND -lwayland-client -lwayland-cursor -lxkbcommon
endif
X11_PKGS := xcb xcb-shm xcb-shape xcb-randr xcb-xkb xkbcommon-x11 xkbcommon
X11 := $(shell pkg-config --exists $(X11_PKGS) && echo yes)
ifeq ($(X11),yes)
DISPLAY_SRC += tools/display_x11.cpp
DISPLAY_FLAGS += -DHAVE_X11 $(shell pkg-config --cflags --libs $(X11_PKGS))
ifneq ($(shell pkg-config --exists xcb-cursor && echo yes),)
DISPLAY_FLAGS += -DHAVE_XCB_CURSOR $(shell pkg-config --cflags --libs xcb-cursor)
endif
ifneq ($(shell pkg-config --exists xcb-imdkit && echo yes),)
DISPLAY_FLAGS += -DHAVE_XIM $(shell pkg-config --cflags --libs xcb-imdkit)
endif
ifneq ($(shell pkg-config --exists xcb-xfixes && echo yes),)
DISPLAY_FLAGS += -DHAVE_XCB_XFIXES $(shell pkg-config --cflags --libs xcb-xfixes)
endif
ifneq ($(shell pkg-config --exists xcb-present && echo yes),)
DISPLAY_FLAGS += -DHAVE_XCB_PRESENT $(shell pkg-config --cflags --libs xcb-present)
endif
ifneq ($(shell pkg-config --exists xcb-render && echo yes),)
DISPLAY_FLAGS += -DHAVE_XCB_RENDER $(shell pkg-config --cflags --libs xcb-render)
endif
ifneq ($(shell pkg-config --exists xcb-sync && echo yes),)
DISPLAY_FLAGS += -DHAVE_XCB_SYNC $(shell pkg-config --cflags --libs xcb-sync)
endif
endif
ifneq ($(DISPLAY_SRC),)
build/ntemu: | build/ntdisplay
build/ntdisplay: tools/display.cpp $(DISPLAY_SRC) $(wildcard tools/display*.hpp) src/common/display.hpp src/common/nt.hpp src/common/window.hpp \
                 src/common/keyboard.hpp src/common/frame_geometry.hpp \
                 $(addsuffix .h,$(WL_FILES)) $(addsuffix .o,$(WL_FILES)) Makefile
	@mkdir -p build
	$(CXX) $(CXXFLAGS) -Ibuild/wl -Isrc/common $(filter %.cpp %.o,$^) -o $@ $(DISPLAY_FLAGS)
endif

GIO_FLAGS := $(shell pkg-config --cflags --libs gio-2.0 2>/dev/null)
build/engcopybits: tools/engcopybits.cpp $(wildcard tools/eng_*.inc) src/memory/image.cpp \
    src/memory/image.hpp src/memory/vm.hpp src/common/object.hpp src/common/nt.hpp src/common/log.hpp \
    $(wildcard src/gdi/raster_*.hpp) src/gdi/rop.hpp src/gdi/inverse_palette.hpp src/gdi/stretch.hpp
	@mkdir -p build
	$(CXX) $(CXXFLAGS) $(INCLUDES) -ffunction-sections -Wl,--gc-sections $(filter %.cpp,$^) -lcairo -o $@

build/ntpac: tools/pac.cpp
	@mkdir -p build
	$(CXX) $(CXXFLAGS) $< -o $@ -lcurl -lduktape $(if $(GIO_FLAGS),-DHAVE_GIO $(GIO_FLAGS))

OBJS += build/theme_host.o build/font_host.o
build/ntemu: $(OBJS) | build/netns.dll build/nttls.dll build/ntdigest.dll build/winnsi.dll build/winbrand.dll build/ntpac
	@mkdir -p $(dir $@)
	$(CXX) $(OBJS) -o $@ $(LDFLAGS) $(LDLIBS)

build/obj/%.o: src/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(INCLUDES) -MMD -MP -c $< -o $@

# Minimal CRT-free Windows console programs (import kernel32.dll only).
CLANG_WIN = clang --target=x86_64-pc-windows-msvc -O1 -c
LLD_WIN = lld-link /nologo /subsystem:console /entry:mainCRTStartup /nodefaultlib \
	/usr/lib/wine/x86_64-windows/libkernel32.a

build/netns.dll build/winnsi.dll: build/%.dll: tools/%.c
	@mkdir -p build
	$(CLANG_WIN) -ffreestanding $< -o build/$*.obj
	lld-link /dll /noentry /nodefaultlib build/$*.obj /usr/lib/wine/x86_64-windows/libkernel32.a /out:$@

build/winbrand.dll: tools/winbrand.c tools/winbrand.def
	@mkdir -p build
	$(CLANG_WIN) -ffreestanding -isystem /usr/include/wine/windows -isystem /usr/include/wine/msvcrt $< -o build/winbrand.obj
	lld-link /dll /noentry /nodefaultlib /def:tools/winbrand.def build/winbrand.obj \
		$(addprefix /usr/lib/wine/x86_64-windows/lib,$(addsuffix .a,kernel32 advapi32 user32 gdi32 ole32)) /out:$@

build/ntdigest.dll: tools/ntdigest.c
	@mkdir -p build
	$(CLANG_WIN) -ffreestanding $< -o build/ntdigest.obj
	lld-link /dll /noentry /nodefaultlib build/ntdigest.obj /usr/lib/wine/x86_64-windows/libkernel32.a \
		/usr/lib/wine/x86_64-windows/libbcrypt.a /out:$@

build/nttls.dll: tools/nttls.c
	@mkdir -p build
	$(CLANG_WIN) -ffreestanding $< -o build/nttls.obj
	lld-link /dll /noentry /nodefaultlib build/nttls.obj /usr/lib/wine/x86_64-windows/libkernel32.a \
		/usr/lib/wine/x86_64-windows/libcrypt32.a /out:$@

tools/hello.exe: tools/hello.c
	@mkdir -p build
	$(CLANG_WIN) tools/hello.c -o build/hello.obj
	$(LLD_WIN) build/hello.obj /out:tools/hello.exe

tools/hello_exit.exe: tools/hello_exit.c
	@mkdir -p build
	$(CLANG_WIN) tools/hello_exit.c -o build/hello_exit.obj
	$(LLD_WIN) build/hello_exit.obj /out:tools/hello_exit.exe

hello: tools/hello.exe tools/hello_exit.exe


TEST_SRCS := $(wildcard tests/guest/*.c)
TEST_EXES := $(patsubst tests/guest/%.c,build/tests/%.exe,$(TEST_SRCS))
UNWIND_EXES := build/tests/unwind.exe build/tests/unwind_dll.exe build/tests/unwind_rethrow.exe
TEST_EXES += $(UNWIND_EXES)
TEST_CLANG_WIN = clang --target=x86_64-pc-windows-msvc -O1 -fno-builtin -c

# Exercise identical CreateProcess requests with both PE subsystems.
build/tests/console.exe: build/tests/console_gui.exe
build/tests/console_gui.exe: tests/guest/console.c tests/guest/win.h
	@mkdir -p build/tests
	$(TEST_CLANG_WIN) -DGUI_SUBSYSTEM $< -o build/tests/console_gui.obj
	$(subst /subsystem:console,/subsystem:windows,$(LLD_WIN)) build/tests/console_gui.obj /out:$@

UNWIND_CXX = $(TEST_CLANG_WIN) -std=c++17 -fexceptions -fcxx-exceptions -fno-rtti
UNWIND_CRT = /usr/lib/wine/x86_64-windows/libmsvcrt.a

build/tests/thrower.dll build/tests/thrower.lib &: tests/guest/thrower.cpp tests/guest/unwind.h
	@mkdir -p build/tests
	$(UNWIND_CXX) $< -o build/tests/thrower.obj
	lld-link /dll /noentry /nodefaultlib build/tests/thrower.obj $(UNWIND_CRT) \
		/out:build/tests/thrower.dll /implib:build/tests/thrower.lib

build/tests/unwind_dll.exe: build/tests/thrower.dll build/tests/thrower.lib
$(UNWIND_EXES): build/tests/%.exe: tests/guest/%.cpp tests/guest/win.h tests/guest/unwind.h
	@mkdir -p build/tests
	$(UNWIND_CXX) $< -o build/tests/$*.obj
	$(LLD_WIN) build/tests/$*.obj $(filter %.lib,$^) $(UNWIND_CRT) /out:$@

build/tests/seh.exe build/tests/stack_guard.exe build/tests/iocp.exe build/tests/token.exe build/tests/security.exe \
build/tests/namespace.exe build/tests/lpc.exe build/tests/csr.exe build/tests/alpc.exe build/tests/alpc_async.exe build/tests/lrpc_host.exe: LLD_WIN += /usr/lib/wine/x86_64-windows/libntdll.a
WINSOCK_EXES := build/tests/winsock.exe build/tests/inet6.exe build/tests/resolve.exe
$(WINSOCK_EXES): tests/guest/winsock.h
$(WINSOCK_EXES): LLD_WIN += /usr/lib/wine/x86_64-windows/libws2_32.a
build/tests/winhttp.exe build/tests/wininet.exe build/tests/websocket.exe: tests/guest/http.h
build/tests/proxy_isolation.exe build/tests/winhttp.exe build/tests/autoproxy.exe build/tests/websocket.exe: LLD_WIN += /usr/lib/wine/x86_64-windows/libwinhttp.a
build/tests/epm_resolve.exe: LLD_WIN += /usr/lib/wine/x86_64-windows/librpcrt4.a /usr/lib/wine/x86_64-windows/libadvapi32.a
build/tests/lsa.exe: LLD_WIN += /usr/lib/wine/x86_64-windows/librpcrt4.a /usr/lib/wine/x86_64-windows/libsecur32.a
build/tests/scm_query.exe build/tests/service_client.exe build/tests/service_pe.exe: LLD_WIN += /usr/lib/wine/x86_64-windows/libadvapi32.a
WIN_HEADERS = -isystem /usr/include/wine/windows -isystem /usr/include/wine/msvcrt
build/tests/dwrite.exe: TEST_CLANG_WIN += $(WIN_HEADERS)
build/tests/dwrite.exe: LLD_WIN += /usr/lib/wine/x86_64-windows/libdwrite.a
build/tests/user_menu.res: tests/guest/user_menu.rc
	@mkdir -p build/tests
	llvm-rc /fo $@ $<
build/tests/user_menu.exe: tests/guest/user_window.h build/tests/user_menu.res
build/tests/user_menu.exe: LLD_WIN += build/tests/user_menu.res /usr/lib/wine/x86_64-windows/libgdi32.a
build/tests/desktop.exe build/tests/user_queue.exe build/tests/user_menu.exe: LLD_WIN += /usr/lib/wine/x86_64-windows/libuser32.a
build/tests/user_class.exe build/tests/user_layout.exe: LLD_WIN += /usr/lib/wine/x86_64-windows/libuser32.a
build/tests/user_timer.exe: tests/guest/user_window.h
build/tests/user_timer.exe: LLD_WIN += /usr/lib/wine/x86_64-windows/libuser32.a
build/tests/user_atoms.exe: LLD_WIN += /usr/lib/wine/x86_64-windows/libuser32.a \
    /usr/lib/wine/x86_64-windows/libntdll.a /usr/lib/wine/x86_64-windows/libadvapi32.a
GUI_TESTS := user_position user_gdi user_paint user_monitor user_seamless user_shape
GUI_TESTS += user_dpi user_dpi_pmv2
TEST_EXES += build/tests/user_dpi_pmv2.exe
build/tests/user_dpi_pmv2.exe: tests/guest/user_dpi.c tests/guest/win.h tests/guest/user_dpi.manifest
	@mkdir -p build/tests
	$(TEST_CLANG_WIN) -DDPI_PMV2 $< -o build/tests/user_dpi_pmv2.obj
	$(LLD_WIN) build/tests/user_dpi_pmv2.obj /manifest:embed /manifestinput:tests/guest/user_dpi.manifest /out:$@

.PHONY: wayland-dpi
wayland-dpi: all build/tests/user_dpi.exe build/tests/user_dpi_pmv2.exe
	python3 tests/wayland_dpi.py
	python3 tests/resize_wayland.py --app user_dpi_pmv2

GUI_TESTS += user_shortcut
GUI_TESTS += user_metrics
GUI_TESTS += user_icons
GUI_TESTS += user_branding
GUI_TESTS += user_font
GUI_TESTS += user_font_host
build/tests/user_font_host.exe: tests/guest/user_window.h
.PHONY: user-font-host
user-font-host: all build/tests/user_font_host.exe
	python3 tests/user_font_host.py
GUI_TESTS += user_enumfont
GUI_TESTS += user_glyph
GUI_TESTS += user_dib
GUI_TESTS += user_blit user_gradient
GUI_TESTS += user_dc
GUI_TESTS += user_control
GUI_TESTS += user_dialog user_dlu user_file_dialog user_ole
.PHONY: user-dlu
user-dlu: all build/tests/user_dlu.exe
	@set -e; for dpi in 96 120 144 168 192; do \
		NTEMU_DISPLAY=headless NTEMU_HEADLESS_DPI=$$dpi \
		NTEMU_SERVER="$$PWD/build/dlu-$$$$-$$dpi.sock" \
		build/ntemu --log 0 build/tests/user_dlu.exe --dpi=$$dpi; \
	done
build/tests/user_ole.exe: LLD_WIN += /usr/lib/wine/x86_64-windows/libole32.a
build/tests/user_file_dialog.exe: LLD_WIN += /usr/lib/wine/x86_64-windows/libcomdlg32.a /usr/lib/wine/x86_64-windows/libcomctl32.a
GUI_TESTS += user_controls
GUI_TESTS += user_combo user_scroll
GUI_TESTS += user_common user_common6
TEST_EXES += build/tests/user_common6.exe
build/tests/user_common.exe build/tests/user_common6.exe: tests/guest/user_common_extra.h
build/tests/user_common.exe build/tests/user_common6.exe: LLD_WIN += \
    /usr/lib/wine/x86_64-windows/libcomctl32.a /usr/lib/wine/x86_64-windows/libuxtheme.a
build/tests/user_common6.exe: tests/guest/user_common.c tests/guest/win.h
	@mkdir -p build/tests
	$(TEST_CLANG_WIN) -DCOMMON_V6 $< -o build/tests/user_common6.obj
	$(LLD_WIN) build/tests/user_common6.obj /out:$@
build/tests/user_scroll6.exe: tests/guest/user_scroll.c tests/guest/win.h tests/guest/user_window.h
	@mkdir -p build/tests
	$(TEST_CLANG_WIN) -DCOMMON_V6 $< -o build/tests/user_scroll6.obj
	$(LLD_WIN) build/tests/user_scroll6.obj /usr/lib/wine/x86_64-windows/libuser32.a /usr/lib/wine/x86_64-windows/libgdi32.a /out:$@
FONT_PE := build/font_host.obj build/font_faces.obj build/font_render.obj
$(FONT_PE): build/%.obj: src/gdi/%.c src/gdi/font_host.h src/gdi/font_wire.h Makefile
	@mkdir -p build
	$(CLANG_WIN) -ffreestanding $(WIN_HEADERS) $< -o $@
build/font_host.o: $(FONT_PE)
	$(LLD_WIN) $^ /usr/lib/wine/x86_64-windows/libdwrite.a /usr/lib/wine/x86_64-windows/libmsvcrt.a /out:build/font_host.pe
	cd build && objcopy -I binary -O elf64-x86-64 -B i386:x86-64 \
	    --rename-section .data=.rodata,alloc,load,readonly,data,contents font_host.pe font_host.o
build/obj/gdi/font_catalog.o build/obj/gdi/nt_gdi_text.o build/obj/gdi/font_transport.o \
build/obj/gdi/font_service.o build/obj/io/nt_file_control.o build/obj/main.o: src/gdi/font_wire.h
build/obj/gdi/font_service.o build/obj/gdi/font_transport.o build/obj/gdi/nt_gdi_text.o: src/gdi/font_cache.h

# The publisher is data in ntemu, not a separately installed program.
build/theme_host.o: src/user/theme_host.c src/common/theme_image.hpp Makefile
	@mkdir -p build
	$(CLANG_WIN) -ffreestanding $< -o build/theme_host.obj
	$(LLD_WIN) build/theme_host.obj /usr/lib/wine/x86_64-windows/libntdll.a \
	    /usr/lib/wine/x86_64-windows/libadvapi32.a /out:build/theme_host.pe
	cd build && objcopy -I binary -O elf64-x86-64 -B i386:x86-64 \
	    --rename-section .data=.rodata,alloc,load,readonly,data,contents theme_host.pe theme_host.o

.PHONY: user-theme
user-theme: build/tests/user_scroll6.exe build/tests/user_seamless.exe
user-theme: all build/tests/user_theme.exe build/tests/user_common.exe build/tests/user_common6.exe build/tests/user_menu.exe build/tests/user_scroll.exe
	python3 tests/user_theme.py

GUI_TESTS += user_theme
build/tests/user_theme.exe: tests/guest/user_theme_audit.h
.PHONY: menu-audit
menu-audit: all build/tests/user_theme.exe
	@NTEMU_THEME=1 NTEMU_DISPLAY=headless NTEMU_SERVER="$$PWD/build/menu-audit-$$$$.sock" \
		build/ntemu --log 0 build/tests/user_theme.exe --menu-audit
build/tests/user_theme.exe: LLD_WIN += /usr/lib/wine/x86_64-windows/libuxtheme.a
$(addprefix build/tests/,$(addsuffix .exe,$(GUI_TESTS))): tests/guest/user_window.h
build/tests/user_control.exe build/tests/user_common6.exe build/tests/user_scroll6.exe build/tests/user_file_dialog.exe build/tests/user_theme.exe: LLD_WIN += /manifest:embed \
    "/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'"
$(addprefix build/tests/,$(addsuffix .exe,$(GUI_TESTS))): LLD_WIN += /usr/lib/wine/x86_64-windows/libuser32.a /usr/lib/wine/x86_64-windows/libgdi32.a
build/tests/user_window.exe build/tests/user_destroy.exe build/tests/user_find.exe build/tests/user_shape.exe: tests/guest/user_window.h
build/tests/user_window.exe build/tests/user_destroy.exe build/tests/user_find.exe build/tests/user_send.exe: \
    LLD_WIN += /usr/lib/wine/x86_64-windows/libuser32.a
build/tests/process_shutdown.exe: LLD_WIN += /usr/lib/wine/x86_64-windows/libntdll.a
build/tests/wininet.exe: LLD_WIN += /usr/lib/wine/x86_64-windows/libwininet.a
build/tests/proxy_settings.exe build/tests/host_proxy.exe: LLD_WIN += /usr/lib/wine/x86_64-windows/libwinhttp.a \
    /usr/lib/wine/x86_64-windows/libwininet.a /usr/lib/wine/x86_64-windows/libadvapi32.a

build/tests/%.exe: tests/guest/%.c tests/guest/win.h
	@mkdir -p build/tests
	$(TEST_CLANG_WIN) $< -o build/tests/$*.obj
	$(LLD_WIN) build/tests/$*.obj /out:$@

tests: $(TEST_EXES)

build/gui_classes.exe: tools/gui_classes.c tests/guest/win.h tests/guest/user_window.h
	@mkdir -p build
	$(TEST_CLANG_WIN) -Itests/guest $< -o build/gui_classes.obj
	$(LLD_WIN) build/gui_classes.obj /usr/lib/wine/x86_64-windows/libuser32.a /out:$@

build/gui_digits.exe: tools/gui_digits.c tests/guest/win.h tests/guest/user_window.h
	@mkdir -p build
	$(TEST_CLANG_WIN) -Itests/guest $< -o build/gui_digits.obj
	$(LLD_WIN) build/gui_digits.obj /usr/lib/wine/x86_64-windows/libuser32.a /usr/lib/wine/x86_64-windows/libgdi32.a /out:$@

.PHONY: gui-baseline
gui-baseline: all build/gui_classes.exe
	python3 tests/gui_baseline.py

test: all $(TEST_EXES)
	@sh tests/run.sh ./build/ntemu build/tests

build/tests/kernel_wire: tests/kernel_wire.cpp src/common/protocol.cpp src/common/protocol.hpp \
    src/common/nt.hpp src/common/theme_image.hpp $(wildcard src/wire/*.hpp)
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $(filter %.cpp,$^) -o $@

.PHONY: architecture-baseline
architecture-baseline: build/tests/kernel_wire
architecture-baseline: all $(addprefix build/tests/,$(addsuffix .exe,sync_edge thread process_shutdown job_limits ob_remote transfer overlapped io_remote user_position user_destroy csr))
	@build/tests/kernel_wire
	@python3 tests/architecture_baseline.py
	@NTEMU_DISPLAY=headless python3 tests/csr_session.py

compat: all
	@python3 tests/compat.py

.PHONY: node-compat
node-compat: all
	@python3 tests/node_compat.py

.PHONY: ninja-compat
ninja-compat: all
	@python3 tests/ninja_compat.py

.PHONY: llvm-compat
llvm-compat: all
	@python3 tests/llvm_compat.py

.PHONY: ninja-toolchain
ninja-toolchain: all
	@python3 tests/ninja_toolchain.py

.PHONY: cxx-toolchain
cxx-toolchain: all
	@python3 tests/cxx_toolchain.py

.PHONY: cmake-toolchain
cmake-toolchain: all
	@python3 tests/cmake_toolchain.py

.PHONY: cmake-projects
cmake-projects: all
	@python3 tests/cmake_projects.py

.PHONY: cmake-upstream
cmake-upstream: all
	@python3 tests/cmake_upstream.py $(PROJECTS)

.PHONY: windows-proxy
windows-proxy: all build/tests/proxy_settings.exe build/tests/autoproxy.exe build/tests/host_proxy.exe
	@python3 tests/proxy_settings.py
	@python3 tests/autoproxy.py
	@python3 tests/host_proxy.py

build/tests/alpn.exe: LLD_WIN += /usr/lib/wine/x86_64-windows/libsecur32.a

.PHONY: windows-http windows-https windows-http2
windows-http: all build/tests/winhttp.exe build/tests/wininet.exe
	@python3 tests/windows_http.py
	@python3 tests/http_policy.py

windows-https: all build/tests/winhttp.exe build/tests/wininet.exe
	@python3 tests/windows_http.py --https
	@python3 tests/http_policy.py --https

windows-http2: all build/tests/alpn.exe build/tests/winhttp.exe build/tests/wininet.exe
	@./build/ntemu --log 0 build/tests/alpn.exe
	@python3 tests/windows_http2.py

.PHONY: windows-websocket
windows-websocket: all build/tests/websocket.exe
	@python3 tests/windows_websocket.py

python-net: all
	@python3 tests/python_net.py

python-https: all
	@python3 tests/python_https.py

python-threads: all
	@python3 tests/python_threads.py

python-subprocess: all
	@python3 tests/python_subprocess.py

python-files: all
	@python3 tests/python_files.py

python-spawn: all
	@python3 tests/python_spawn.py

python-queue: all
	@python3 tests/python_queue.py

python-pool: all
	@python3 tests/python_pool.py

python-wal: all
	@python3 tests/python_wal.py

python-shm: all
	@python3 tests/python_shm.py

python-workers: all
	@python3 tests/python_workers.py

python-manager: all
	@python3 tests/python_manager.py

python-broken: all
	@python3 tests/python_broken.py

python-soak: all
	@python3 tests/python_soak.py

python-soak-io: all
	@NTEMU_SOAK_SCENARIOS=io-exit NTEMU_SOAK_ROUNDS=$${NTEMU_SOAK_ROUNDS:-128} \
	    NTEMU_SOAK_DEPTH=$${NTEMU_SOAK_DEPTH:-256} python3 tests/python_soak.py

python-soak-shared-io: all
	@NTEMU_SOAK_SCENARIOS=shared-io python3 tests/python_soak.py

python-soak-consumers: all
	@NTEMU_SOAK_SCENARIOS=consumers,batches python3 tests/python_soak.py

python-concurrency: python-threads python-subprocess python-spawn python-queue python-pool python-files python-wal \
                    python-shm python-workers python-manager python-broken

build/tests/registry_read.exe: tests/guest/registry.c tests/guest/win.h
	@mkdir -p build/tests
	$(TEST_CLANG_WIN) -DREGISTRY_READ_ONLY $< -o build/tests/registry_read.obj
	$(LLD_WIN) build/tests/registry_read.obj /out:$@

.PHONY: lrpc-codec
lrpc-codec: build/tests/lrpc_codec
	@$<

build/tests/lrpc_codec: tests/rpc/codec.cpp src/rpc/lrpc.cpp src/rpc/lrpc.hpp src/common/nt.hpp
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $(filter %.cpp,$^) -o $@

.PHONY: registry-host
registry-host: build/tests/cm_names build/tests/cm_hive build/tests/cm_tree build/tests/cm_info build/tests/cm_hive_io
	@for t in $^; do $$t || exit 1; done

build/tests/cm_hive: tests/registry/hive.cpp src/registry/hive_view.cpp src/registry/registry_name.cpp \
                     src/registry/hive_view.hpp src/registry/cm.hpp src/common/nt.hpp
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $(filter %.cpp,$^) -o $@

build/tests/cm_names: tests/registry/names.cpp src/registry/registry_name.cpp src/registry/cm.hpp src/common/nt.hpp
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $(filter %.cpp,$^) -o $@

build/tests/cm_info: tests/registry/info.cpp src/registry/registry_info.cpp src/registry/registry_info.hpp \
                     src/registry/registry.hpp src/common/nt.hpp
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $(filter %.cpp,$^) -o $@

.PHONY: registry-info-host
registry-info-host: build/tests/cm_info
	@$<

build/tests/cm_tree build/tests/cm_mutation build/tests/cm_manager build/tests/cm_hive_io: \
    src/registry/key_security.cpp src/registry/key_security.hpp
build/tests/cm_manager build/tests/cm_hive_io: src/registry/hive_io.cpp src/registry/hive_io.hpp src/common/util.cpp

build/tests/cm_hive_io: tests/registry/hive_io.cpp src/registry/tree.cpp src/registry/tree_index.cpp \
                        src/registry/mutation.cpp src/registry/hive_view.cpp src/registry/registry_name.cpp \
                        src/registry/tree.hpp src/registry/cm_rpc.hpp src/registry/cm.hpp src/registry/registry.hpp
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $(filter %.cpp,$^) -o $@

build/tests/cm_tree: tests/registry/tree.cpp src/registry/tree.cpp src/registry/tree_index.cpp \
                     src/registry/hive_view.cpp src/registry/registry_name.cpp \
                     src/registry/tree.hpp src/registry/cm_rpc.hpp src/registry/cm.hpp src/registry/registry.hpp
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $(filter %.cpp,$^) -o $@

.PHONY: registry-tree-host
registry-tree-host: build/tests/cm_tree
	@$<

build/tests/cm_mutation: tests/registry/mutation.cpp src/registry/tree.cpp src/registry/tree_index.cpp \
                         src/registry/mutation.cpp src/registry/hive_view.cpp src/registry/registry_name.cpp \
                         src/registry/tree.hpp src/registry/cm_rpc.hpp src/registry/cm.hpp src/registry/registry.hpp
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $(filter %.cpp,$^) -o $@

.PHONY: registry-mutation-host
registry-mutation-host: build/tests/cm_mutation
	@$<

build/tests/cm_store: tests/registry/store.cpp src/registry/store.cpp src/registry/journal.cpp src/registry/snapshot.cpp \
                      src/registry/store.hpp src/common/nt.hpp
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $(filter %.cpp,$^) -o $@

build/tests/cm_manager: tests/registry/manager.cpp src/registry/cm_manager.cpp src/registry/overlay_codec.cpp \
                        src/registry/store.cpp src/registry/journal.cpp src/registry/snapshot.cpp \
                        src/registry/mutation.cpp src/registry/tree.cpp src/registry/tree_index.cpp \
                        src/registry/hive_view.cpp src/registry/registry_name.cpp src/common/ntsync.cpp \
                        src/registry/cm_manager.hpp src/registry/overlay_codec.hpp src/registry/store.hpp
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $(filter %.cpp,$^) -o $@

.PHONY: registry-persistence-host
registry-persistence-host: build/tests/cm_store build/tests/cm_manager build/tests/cm_hive_io
	@for t in $^; do $$t || exit 1; done

registry-cold: all build/tests/registry_read.exe build/tests/registry_cold.exe
	@python3 tests/registry_cold.py

build/tests/menu_position: tests/menu_position.cpp src/user/menu_position.hpp src/abi/user_shared.hpp src/abi/csr_layout.hpp \
    src/common/nt.hpp src/common/window.hpp src/common/theme_image.hpp src/common/system_colors.hpp src/abi/gdi_font.hpp src/common/dpi.hpp src/user/position.hpp
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $< -o $@

build/tests/resize_preview: tests/resize_preview.cpp tools/display_preview.hpp tools/display_frame.hpp src/common/frame_geometry.hpp src/common/system_colors.hpp src/common/display.hpp src/common/window.hpp src/common/nt.hpp
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) -Itools -Isrc/common $< -o $@

# Check resolved transitive paths, including unqualified includes. Public
# headers have no translation unit of their own, so preprocess them together.
LAYER_DEPS := $(filter build/obj/common/% build/obj/server/% build/obj/client/%,$(DEPS))
.PHONY: check-layers
check-layers: $(LAYER_DEPS:.d=.o)
	@$(CXX) $(CXXFLAGS) $(INCLUDES) -MM -x c++ -MF build/obj/public.d \
	    $(addprefix -include ,$(wildcard src/common/*.hpp src/abi/*.hpp src/wire/*.hpp)) /dev/null
	@awk 'FILENAME ~ /\/(public\.d|common\/)/ { for (i=1;i<=NF;i++) \
	          if ($$i ~ /^src\// && $$i !~ /^src\/(common|abi|wire)\//) bad=1 } \
	      FILENAME ~ /\/client\// && /src\/server\// { bad=1 } \
	      FILENAME ~ /\/server\// && /src\/(boot|client|runtime)\// { bad=1 } \
	      bad { print FILENAME ": forbidden dependency: " $$0; exit 1 }' build/obj/public.d $(LAYER_DEPS)

check: all check-layers hello build/tests/menu_position build/tests/resize_preview
	@build/tests/resize_preview
	@build/tests/menu_position
	@out=$$(./build/ntemu --log 0 tools/hello.exe); \
	[ "$$out" = "hello world" ] || { echo "FAIL hello.exe: '$$out'"; exit 1; }; \
	./build/ntemu --log 0 tools/hello_exit.exe; rc=$$?; \
	[ $$rc -eq 42 ] || { echo "FAIL hello_exit.exe exit $$rc"; exit 1; }; \
	if [ -f rootfs/Windows/System32/cmd.exe ]; then \
		out=$$(./build/ntemu --log 0 'C:\Windows\System32\cmd.exe' /c echo hello world | tr -d '\r'); \
		[ "$$out" = "hello world" ] || { echo "FAIL cmd.exe: '$$out'"; exit 1; }; \
	fi; \
	echo "OK"

clean:
	rm -rf build tools/hello.exe tools/hello_exit.exe

.PHONY: all clean hello check tests test compat registry-cold python-net python-https python-threads python-subprocess \
        python-spawn python-queue python-pool python-files python-wal python-shm python-workers python-manager \
        python-broken python-concurrency python-soak python-soak-io python-soak-shared-io python-soak-consumers
