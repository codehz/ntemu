# ntemu

在 Linux/x86_64 上运行的 **用户态 Windows NT 内核模拟器**，思路与 [PocketNT](https://github.com/everettjf/PocketNT) 相同：
不跑虚拟机、不做指令翻译/JIT，直接把未经修改的 x86_64 Windows PE 程序和微软自己的 DLL
映射进普通 Linux 进程，用 Syscall User Dispatch + `SIGSYS` 截获 Windows 代码发出的 `syscall`，由本进程扮演
NT 内核回答系统调用。Microsoft 的 ntdll 加载器、kernel32/kernelbase、ucrtbase 等真实代码照常在
用户态执行。

当前已验证（Windows 11 26H2 x64 中文商业版 ISO，build 26300.9457）：

- 自带的 CRT-free `hello.exe`：加载 kernel32/kernelbase，输出 `hello world`，返回码 0。
- 该 ISO 里真实的 `cmd.exe /c echo hello world`：额外加载 ucrtbase、kernel.appcore、msvcrt，
  输出 `hello world`，`cmd.exe /c exit /b 7` 返回 7。
- 真实 `cmd.exe` 通过 ConDrv + 内置 console host 运行，支持虚拟控制台屏幕/输入和核心控制台 API；
  支持标准输出重定向和基础管道读写。更多回归入口和限制见[兼容性缺口](docs/gaps.md)。

**只运行可信程序。** ntemu 不是沙箱，guest 执行原生代码，`Z:` 可访问宿主文件系统。

## 快速开始

宿主需要 Linux x86_64 的 Syscall User Dispatch、可读写的 `/dev/ntsync` 和内核头文件 `linux/ntsync.h`。
异步文件和管道回归还需允许 io_uring。构建使用 CMake 3.24+、Ninja、C++20、liburing、OpenSSL 3 或更新版本、libidn2、Expat、libcurl 7.85+ 和 Duktape 2.x；构建 guest 组件需要 Clang、`lld-link`、`objcopy` 和 [Wine 导入库](docs/reference.md#本地工具链与注意事项)。默认测试另需 Python 3.10+、`llvm-rc`、GNU timeout 和 pgrep。只构建产品可设 `-DBUILD_TESTING=OFF`。
软件绘图需要 Cairo。GDI 文字使用 rootfs 中的 Windows `DWrite.dll` 和字体，构建时需要 Wine 的 DirectWrite 头文件及导入库。构建按开发包自动启用独立显示后端：X11/XWayland 需要 xcb、xcb-shm、xcb-shape、xcb-randr、xcb-xkb、xkbcommon、xkbcommon-x11；原生 Wayland 需要 wayland-client、wayland-cursor、wayland-scanner、wayland-protocols 1.31+、xkbcommon。切换后端请使用新构建目录；`-DNTEMU_WAYLAND=OFF -DNTEMU_X11=OFF` 可跳过显示宿主。
安装 `xcb-present` 开发包后，支持 Present 的 X11/XWayland 会按宿主刷新节奏提交画面，不需要指定刷新率。

```bash
# 1. 提取命令行、网络和桌面程序共用的 rootfs（需要 7z / wimlib-imagex）
python3 scripts/extract_rootfs.py --iso /path/to/windows11-x64.iso
# 已有 .work/sources/install.wim 时优先使用它，不再读取 ISO。
# 可用 --wim PATH --index 3 指定 WIM 和版本。更新旧 rootfs 时重新运行同一命令。

# 2. 编译模拟器和测试程序（需要 liburing 开发包）
cmake -S . -B build -G Ninja
cmake --build build

# 3. 运行
./build/ntemu build/tests/hello.exe
./build/ntemu --log 0 build/tests/hello.exe
./build/ntemu 'C:\Windows\System32\cmd.exe' /c echo hello world

# 4. 默认回归（宿主、烟测、guest）及常用子集
ctest --test-dir build --output-on-failure
ctest --test-dir build -R '^(smoke[.]|host[.](layers|menu_position|resize_preview)$)'
ctest --test-dir build -L '^guest$'

# 5. 仅构建单个或全部 guest；不运行测试
cmake --build build --target guest_process
cmake --build build --target guest-fixtures

# 6. 专项按需启用，再按标签选择。这里先运行真实 Windows CLI 回归。
cmake -S . -B build-extra -G Ninja '-DNTEMU_SUITES=system;desktop;network;python;toolchain;upstream'
cmake --build build-extra
ctest --test-dir build-extra -L '^compat$' --output-on-failure

# 7. Windows Python Embeddable（未修改的 x64 包）
curl -fL https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip -o .work/python312.zip
echo '4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3  .work/python312.zip' | sha256sum -c -
unzip .work/python312.zip -d .work/python312
ctest --test-dir build-extra -L '^python-net$'  # 也可用 NTEMU_PYTHON 指定已解压的 python.exe
ctest --test-dir build-extra -L '^python-https$'  # 另需宿主 openssl；离线验证 HTTPS、证书信任与主机名检查
ctest --test-dir build-extra -L '^python-concurrency$'  # 线程、多进程、共享内存、文件和 SQLite WAL
# 同一回归也可运行新版 Windows Embeddable 包
NTEMU_PYTHON=.work/python314/python.exe ctest --test-dir build-extra -L '^python-net$'
NTEMU_PYTHON=.work/python315/python.exe ctest --test-dir build-extra -L '^python-net$'

# 8. Windows LLVM-MinGW 20250613 和 Ninja 1.13.1
# 如需隔离已有注册表状态，可从缓存 WIM 提取到新目录：
# export NTEMU_ROOT=$(mktemp -d "$PWD/.work/llvm-root.XXXXXX")
# export NTEMU_SERVER="$NTEMU_ROOT/server.sock"
# python3 scripts/extract_rootfs.py --dest "$NTEMU_ROOT"
scripts/fetch_toolchain.sh  # curl 下载，sha256sum 校验，7z 解压；复用 .work/downloads 缓存
ctest --test-dir build-extra -L '^llvm-compat$'      # Windows Clang 编译 hello.c，LLD 链接，运行并检查输出
ctest --test-dir build-extra -L '^ninja-toolchain$'  # Windows Ninja -j2、Clang 默认链接 UCRT、头文件增量构建、编译失败与恢复
ctest --test-dir build-extra -L '^cxx-toolchain$'    # clang++、libc++、跨 DLL 异常、线程与文件系统
ctest --test-dir build-extra -L '^cmake-toolchain$'  # Windows CMake 3.31.8 探测编译器、生成 Ninja 项目、构建并运行
ctest --test-dir build-extra -L '^cmake-projects$'   # 下载校验 zlib、fmt、pugixml、libuv 和 Catch2，安装后用 Windows CTest 验证消费项目
cmake -S . -B build-extra '-DNTEMU_PROJECTS=libuv;zlib'  # 也可选 pugixml、fmt、Catch2；空值表示全部
ctest --test-dir build-extra -L '^cmake-upstream$'   # Windows 上游测试，独立于下游安装验证
# libuv 串行运行 11 个独立用例；Catch2 需要第 7 步的 Windows Python（可设 NTEMU_PYTHON），运行 SelfTest 的 RunTests。
# fmt 11.1.4 使用 MinGW 的 long double 格式化并将 invalid-specialization 降为警告；Catch2 3.8.1 使用旧版模板匹配规则。
# zlib 额外比较 -j1/-j4 清理重建，退出采样见 build-extra/zlib-j*.server.tsv。
```

CTest 只运行已构建的产物。`NTEMU_SUITES` 默认空，除上例外还可选 `wayland` 和 `soak`。启用后不带筛选的 CTest 会运行所有已注册专项，包括可能下载项目或执行长压的测试。用 `ctest --test-dir build-extra -N` 查看清单。直接运行脚本时可设置 `NTEMU_BUILD_DIR`（默认 `build`）。不同会话可共享同一安装的注册表，不要同时对同一个 `NTEMU_ROOT` 启动多个 CTest；`host-lifecycle` 需要空闲测试安装。清理用 `cmake --build build --target clean`。

参数：`--root DIR`（默认 `rootfs`）、`--cwd PATH`、`--log N`（0 安静，1 信息默认，2 跟踪系统调用，
3 更详细）、`-v`/`-vv`。`PROGRAM` 可以是宿主机路径（映射为 `Z:`）或 Windows 路径（`C:\...`）。

## 工作原理

| PocketNT（Android/ARM64） | ntemu（Linux/x86_64） |
| --- | --- |
| `svc #0` 触发 seccomp `SIGSYS`，按 ntdll 导出 stub 里的立即数绑定服务号 | `syscall` 由 Syscall User Dispatch（`PR_SET_SYSCALL_USER_DISPATCH` + 每线程 selector）在 ntdll 导出 stub 读出 SSN 并绑定 handler |
| `x18` 存 TEB，主机代码用独立 x18 | `GS` 基址存 TEB（`arch_prctl(ARCH_SET_GS)`），主机代码使用 Linux `FS` TLS，两者共存 |
| 映射 ntdll/exe，构造 PEB/TEB/ProcessParameters/KUSER_SHARED_DATA，跳转 `LdrInitializeThunk` | 相同；x64 `CONTEXT` 作为参数传入，`NtContinue` 恢复寄存器后进入 `RtlUserThreadStart` |
| Microsoft ntdll 加载器加载 DLL、解析 API Set、调用 DllMain | 相同；API Set schema 取自 `apisetschema.dll` 的 `.apiset` 节 |
| win32k 会话 | 服务会话 0 与交互会话 1，独立的 CSR、命名对象、USER 句柄和线程消息队列；支持窗口站、线程桌面及子进程桌面选择 |
| 每进程独立内核 + 共享会话 | kernel server 管理进程/线程、命名对象、文件共享模式和 section；客户端通过 Unix socket RPC 取得对象和 fd，同步对象的状态操作与等待使用会话共享的 `/dev/ntsync` |

一个运行中的 server 绑定一个安装根。显式设置 `NTEMU_SERVER` 时，客户端仍须使用同一个 `--root` 或 `NTEMU_ROOT`（允许指向同一目录的符号链接）。安装根、协议或共享 ABI 不符时连接失败，退出码 70；升级时可使用新的 socket，不必终止旧实例。同根不同实例共享注册表，不共享进程和对象 ID。见[架构路线图](docs/architecture-roadmap.md)。

模块：

- `src/runtime/trap.cpp`：Syscall User Dispatch（主机可执行区间放行，其余 IP 的 syscall 触发 `SIGSYS`；每线程 selector）、
  寄存器上下文转换、`NtContinue` 恢复、线程暂停/终止信号、崩溃诊断。
- `src/runtime/syscall.cpp`：解析 ntdll `Nt*` 导出 stub → SSN，分发，未实现服务记录日志。
- `src/memory/vm.cpp`：Windows 视角的地址空间（MEM_RESERVE/COMMIT/DECOMMIT/RELEASE、占位符、保护、查询、
  section view 映射），底层是 mmap/mprotect。
- `src/memory/image.cpp`：PE32+ 解析、映射、重定位（DIR64/HIGHLOW）、节保护、导出表、section 信息。
- `src/boot/boot.cpp`：KUSER_SHARED_DATA（含 0x7FFE0308 `SystemCall=0` 走 `syscall`）、PEB/TEB、
  进程参数、NLS 码表、标准句柄、初始栈和线程。
- `src/fs/fs.cpp`：Windows 路径（`\??\C:\...`、`\SystemRoot\...`、`\Device\HarddiskVolume3\...`、`Z:`）
  到 rootfs 的大小写不敏感解析。
- `src/server/server.cpp`：自动启动的 kernel server（`--server` 内部模式）及 epoll 事件循环。
  `session.cpp`、`server_core.cpp` 管理会话和共享状态，`handle_*.cpp` 按资源类型处理 RPC，`registry_worker.cpp` 处理注册表请求。
- `src/client/kernel_client.cpp`、`src/client/rpc_*.cpp`、`src/common/protocol.cpp`：每线程连接、各类请求编解码及 Unix `SOCK_SEQPACKET` 传输（`SCM_RIGHTS` 传递 fd）。
- `src/*/nt_*.cpp`：NT 入口按职责归入 `executive/`、`io/`、`ipc/`、`memory/`、`registry/`、`user/` 和 `gdi/`。
- `src/devices/`：AFD、NSI 和 TLS 设备模拟。
- `src/net/`：宿主代理配置和 PAC 自动代理策略。
- `src/services/`：CSR SharedSection 与 ApiPort、进程内 RPC 端口和 Windows 服务模拟。
- `src/console/`：`\Device\ConDrv` 设备、虚拟控制台屏幕/输入和 console host 进程。
- `src/registry/`：只读原生 regf hive 视图、注册表树、稀疏 overlay、二进制 journal 和 snapshot。
- `src/common/nt.hpp`、`src/common/object.*`：NT 类型/状态码/结构布局、对象类型与句柄表。
- `src/common/log.*`、`src/common/util.cpp`：日志与 UTF-16/字符串辅助。
- `tools/hello.c`、`tools/hello_exit.c`：不依赖 CRT、只导入 kernel32.dll 的测试 PE。
- `tests/guest/`、`tests/regular.cmake`：进程/线程/同步/文件/目录/上下文/注册表/WNF/对象回归程序与预期。新增 `.c` 可单独构建，需显式注册才会运行。

## 当前边界

- 注册表支持只读 mmap Windows regf hive，server 按 root 管理共享键对象及稀疏修改。Guest 写入进入版本化二进制 journal，
  定期折叠为 snapshot，原始 Windows hive 不会被修改。支持跨进程键句柄与通知、WOW64 视图、基本 DACL 检查、
  注册表事务和动态 hive 的装载与导出。兼容性边界见 `docs/syscalls.md`。
- 控制台：已实现 `\Device\ConDrv` + console host（`src/console/`），包括虚拟控制台屏幕、输入、
  核心控制台 API、宿主终端启动和子进程控制台创建/继承；可在无显示环境下运行线程消息循环。
- 线程：支持 `NtCreateThreadEx`（含 `CREATE_SUSPENDED`）、`SuspendThread`/`ResumeThread`（同进程与远程线程）、
  同/跨进程 `NtOpenThread`/`NtTerminateThread`、线程句柄等待/退出码、`ThreadAmILastThread`、每线程独立 server 连接与
  TEB/栈、线程退出清理。支持同进程普通用户 APC 和可警报等待；不支持特殊 APC 或跨进程 APC。
  `NtCreateThreadEx` 仅支持当前进程；优先级/亲和性实际调度未实现。
- 异常：基础 x64 SEH 通过 `KiUserExceptionDispatcher` 分发，支持显式抛出、访问违例恢复和未处理异常退出。
  栈溢出、完整浮点异常映射和 C++ 栈展开仍需验证。
- 窗口：Unicode 窗口类、父子窗口、消息窗口、窗口过程回调、消息队列、基础软件 GDI 和 X11/XWayland 或 Wayland 独立顶层窗口。没有完整的 Windows Shell 或标准控件支持。
  CSR 仅模拟部分同步应答，尚无完整 ALPC、网络和 Direct3D 支持。

可用 `cmake --build build --target ntemu guest_user_seamless` 后执行 `./build/ntemu build/tests/user_seamless.exe --interactive`。主窗口和工具窗口独立显示，单击色块或按键可重绘，Esc 退出。不创建容纳整个桌面的宿主窗口。

真实桌面程序启动诊断（Windows 11 x64 中文镜像）：

```bash
ctest --test-dir build-extra -L '^gui-baseline$' -V
```

诊断在 headless 模式下用独立 server socket 查询系统类并启动 winver、记事本、字符映射表和注册表编辑器；若已有 Windows CMake 3.31.8，也启动 cmake-gui。`build-extra/gui-baseline/` 保存标准输出、调用日志和 `summary.json`。每个程序最多观察 3 秒，超时或退出都不表示界面可用；未实现调用只记录首次告警。目标成功表示探针完成且系统样本齐全，不要求应用成功启动。

在 X11/XWayland 桌面可运行 `NTEMU_BUILD_DIR=build-extra python3 tests/gui_baseline.py --display x11`。`mapped` 统计映射事件，`presented` 统计收到非跳过 Present 完成事件的窗口数（需 XCB Present），两者均不代表界面内容正确。构建 `guest_user_seamless` 后可附加 `--control` 运行三秒可见对照，未观察到对照窗口则诊断失败。当前 Windows API 枚举一个美式布局（KLID `00000409`），不改变 Linux 的键盘设置，实际按键转换仍使用宿主 XKB。

交互验证：准备上述 Windows CMake 和 `.work/ninja/ninja.exe`，运行 `python3 tests/cmake_gui.py`。脚本创建独立的无编译器项目，先用命令行初始化 Ninja 缓存，再追加生成规则。在 GUI 搜索 `show`，勾选 `SHOW_DETAILS`，依次按 Configure、Generate 并关闭窗口。脚本检查两个阶段输出及新增的 Ninja 目标，项目保留在 `build/gui-*/`。

记事本验证：运行 `python3 tests/notepad_gui.py`，在打开的测试文件里按 Ctrl+A，输入 `desktop`，按 Ctrl+S 后关闭。脚本检查保存内容并在另一个独立实例中重新打开文件，确认文字后再次关闭。测试文件保留在 `build/notepad-*/`。

剪贴板默认只在同一模拟会话的 Windows 进程间共享。启动新 server 前设置 `NTEMU_X11_CLIPBOARD=1`（X11/XWayland）或 `NTEMU_WAYLAND_CLIPBOARD=1`（原生 Wayland），可双向共享 Unicode 文本（含终止符最多 29,500 个 UTF-16 码元）。启用后，guest 可以读取及替换宿主剪贴板文本。原生 Wayland 使用标准数据设备，需要窗口获得键盘焦点，复制时需要有效输入序列号。

宿主文件拖放默认关闭。启动新 server 和 Windows 应用前设置 `NTEMU_HOST_DRAG=1`，可在 X11 或原生 Wayland 下从经典文件对话框向 Linux 应用拖出文件，或向对话框文件列表及 Windows OLE 目标拖入文件。仅协商复制；宿主应用会获得实际文件路径（包括 Windows 根目录下的路径），请只对可信应用启用。支持本地普通文件，`text/uri-list` 编码后合计至多 1024 字节，拖入路径须短于 260 个 UTF-16 码元。与文本剪贴板开关独立。

输入法沿用宿主已有配置。原生 Wayland 用 `NTEMU_WAYLAND_IME=1` 启用 text-input-v3；X11/XWayland 用 `NTEMU_X11_XIM=1` 启用 XIM（构建时需 `xcb-imdkit`）。宿主负责选词，提交的文本送到 guest 焦点窗口，不切换 Windows HKL。未启用时仍由 XKB 转换按键。

`NTEMU_DISPLAY=auto`（默认）优先连接现有 `$DISPLAY`，其次为原生 Wayland；也可指定 `x11`、`wayland` 或 `headless`。显示环境由共享服务器启动时读取，需要隔离时给 `NTEMU_SERVER` 指定独立的 socket 路径。X11 默认 `NTEMU_X11_WINDOW_MODE=hybrid`，主窗口与对话框由宿主管理，菜单、下拉列表和提示使用 override-redirect。`managed` 和 `unmanaged` 可强制切换策略，后者通常没有任务栏或 Alt+Tab 集成。原生 Wayland 的窗口位置由合成器决定。

默认使用经典窗口。`NTEMU_THEME=1` 启用 Aero 控件和 Basic 窗口装饰；`NTEMU_THEME=1 NTEMU_FRAME=composited build/ntemu notepad.exe` 选择 Win11 风格的细边框、圆角和标题栏。透明边缘仍可拖动缩放。`NTEMU_FRAME=basic` 是默认值，单设 `composited` 不会开启主题。无合成器的 X11 回退 Basic，主题失效或高对比度回退经典。切换设置需新建 server；这项外观选项不启用 DWM API。

X11/XWayland 按 `Xft.dpi` 选择桌面缩放。通过清单或 API 声明 DPI 感知的程序按目标分辨率绘制，未声明的窗口继续按 96 DPI 绘制并放大。`NTEMU_X11_DPI=192` 指定 200%，已由合成器放大时用 `NTEMU_X11_DPI=96`。整个 X 屏幕共用启动时的比例；暂不支持跨屏动态 DPI。可为有兼容问题的程序设置 `NTEMU_DPI_MODE=legacy` 强制使用 96 DPI 绘制。`NTEMU_DISPLAY=headless` 下可用 `NTEMU_HEADLESS_DPI=192` 测试 1920×1080 虚拟屏幕。

原生 Wayland 下，Per-Monitor 感知窗口可随输出比例变化接收 `WM_DPICHANGED`，应用决定是否采用建议矩形。支持 viewporter 时按窗口 DPI 提交缓冲区，未声明感知的窗口仍按 96 DPI 绘制。安装 Sway 和 swaymsg 并启用 `wayland` 专项后，可用 `ctest --test-dir build-extra -L '^wayland-dpi$'` 在独立的 headless 合成器中验证跨屏缩放，不需要操作当前桌面。

- 网络：默认 rootfs 提供 Winsock 服务提供程序；IPv4/IPv6 TCP 和 UDP 使用宿主网络，支持重叠 I/O、IOCP、`select` 和 `WSAPoll`。
  通配绑定会监听宿主接口，外部可达性取决于宿主路由和防火墙。IPv6 默认仅接收 IPv6，可在绑定前关闭 `IPV6_V6ONLY` 启用双栈。
  下列专项使用 CTest 标签，例如 `ctest --test-dir build-extra -L '^windows-http$'`。`python-net` 在有 IPv4 路由时也验证非回环通信。`python3 tests/curl_http.py [本机 IPv4 地址]` 使用 Windows `curl.exe` 请求临时 HTTP 服务。
  `windows-http` 使用原版 WinHTTP 和 WinINet 直连本地服务器，验证 302 跳转、连接复用、二进制 POST、分块读取、中途关闭响应、接收超时和后续请求恢复。分发时将 `winnsi.dll` 与 `ntemu` 放在同一目录。
  两个 Windows HTTP 目标还验证同步和异步定长分段 POST、异步并发 GET、连接复用、挂起读取取消，以及解析失败、连接拒绝、证书拒绝、读取超时和连接重置的错误回调。WinHTTP 另验证由调用方显式分帧的 HTTP/1.1 chunked 上传。只运行异步用例可用 `python3 tests/windows_http.py --async-only [--https]`（需先构建两个客户端）。
  `python3 tests/windows_http.py --uploads-only [--https]` 验证两个客户端在接收端暂停读取时的 8 MiB 异步上传、数据完整性、挂起写入取消和发送超时。
  `windows-proxy` 验证当前用户代理、绕过列表、DNS WPAD 发现及 `WinHttpGetProxyForUrl` 的显式 PAC URL。分发时将 `ntpac` 放在 `ntemu` 旁；脚本下载不使用代理，支持 HTTP/HTTPS。Winsock 优先查询 guest 的 `C:\Windows\System32\drivers\etc\hosts`，未命中再使用宿主解析器。
  启动时继承 `http_proxy`、`https_proxy`、`all_proxy`、`no_proxy`（小写优先，CGI 环境忽略 `HTTP_PROXY`）。例如 `http_proxy=http://127.0.0.1:7890 no_proxy=localhost,127.0.0.1 ./build/ntemu app.exe`。不传递代理 URL 中的用户名和密码。HTTP 代理按目标协议映射到进程内的 Internet Settings，不写入共享注册表；guest 显式设置优先。应用自行指定的代理、直连和 PAC 不变。
  `WinHttpGetProxyForUrl` 自动模式按 URL 处理域名后缀、端口、IPv4/IPv6 及 CIDR；静态 Windows 绕过列表不能表达 CIDR。没有对应环境变量时可使用桌面 GIO 代理解析器（构建时经 `pkg-config` 自动检测 `gio-2.0`，可用 `-DNTEMU_GIO=OFF` 禁用）。仅支持 HTTP 代理和直连，`https_proxy` 指 HTTPS 目标使用的代理，不表示代理本身必须使用 TLS。
  `tests/http_policy.py` 验证 POST 重定向、禁止自动跳转、循环限制和显式 HTTP 代理；加 `--https` 验证 CONNECT 隧道、源站 SNI 和不可信证书拒绝。跨主机用例由客户端禁用自动跳转，检查 `Location` 后另建请求，不复制 `Authorization`。测试代理只连接本地测试服务。
  WinHTTP 自动重发 307/308 的 POST；WinINet 遇到 307 时要求确认（12168），测试客户端仅对同源相对路径显式重发一次 307/308 的 POST。
  名称解析通过随 `ntemu` 一起构建的 `netns.dll` 使用宿主解析器，分发时将两者放在同一目录。可用 `build/ntemu build/tests/resolve.exe --external` 验证 `example.org` 查询。
  `GetAdaptersAddresses` 默认查询和 `DnsQueryConfig` 读取宿主全局 DNS 服务器列表；IP Helper 可枚举 IPv4/IPv6 路由并按前缀和度量值选择路由。
  使用 OpenSSL 的 Windows 客户端可通过 `SSL_CERT_FILE` 加载宿主 PEM 证书包。默认查找系统 CA 文件，亦可用 `SSL_CERT_FILE=./ca.pem` 指定宿主路径。
  原版 Windows `curl.exe`、WinHTTP 和 WinINet 使用 SSPI 与 `nttls.dll` 建立 HTTPS 连接。分发时将 `nttls.dll` 放在 `ntemu` 旁。
  `windows-http2`（测试端需要 Python `h2`）验证 WinHTTP 和 WinINet 经 Schannel ALPN 协商 HTTP/2、复用连接、二进制上传及 HTTP/1.1 回退。
  HTTP/2 回归还覆盖异步多路复用、单流取消和复位、流控上传、GOAWAY 后重连、CONNECT 隧道、Basic 认证和跨端口重定向。
  `windows-websocket` 验证 WS/WSS 升级、文本和二进制分片、扩展长度大消息、空闲 Ping/Pong、关闭写侧后的半关闭、异步收发与取消，以及 CONNECT 代理认证。旧 rootfs 可用 `python3 scripts/extract_rootfs.py --add Windows/System32/websocket.dll` 补齐依赖。
  `windows-http` 验证源站 Basic、Digest（显式 ASCII 凭据、`qop=auth`）及 HTTP 代理 Basic 认证；`windows-https` 还验证 CONNECT 代理认证。分发时将 `ntdigest.dll` 放在 `ntemu` 旁。Basic 本身不加密凭据，测试只使用本地临时服务和测试账号。
  `windows-https` 验证本地 HTTPS、主机名不匹配和不受信任的证书。Schannel 兼容提供程序使用宿主 OpenSSL 校验对端；
  Windows 证书链检查可读取当前进程的 PEM 根证书，既不写入注册表也不替换已有 Windows 根证书。暂不支持入站 TLS 和客户端证书。
- 进程创建/共享：支持 `NtCreateUserProcess`（`CreateProcessA`/`W`）：当前进程 fork/exec 新 ntemu host 子进程并 attach 到同一
  server，子进程在独立 host 地址空间加载镜像/PEB/TEB/ProcessParameters；支持 `CREATE_SUSPENDED` + `ResumeThread`、
  Process/Thread 句柄等待与退出码、`PS_CREATE_INFO`/`PS_ATTRIBUTE_LIST` 的 ClientId/ImageInfo/Teb 输出，以及
  `OBJ_INHERIT` 句柄继承（file/section/event/mutex/semaphore/process/thread/port 等通过 server `DescribeObject` 传递
  fd/元数据）。仅控制台子系统程序自动创建或继承控制台；图形程序可显式申请或附加控制台，也可重定向标准句柄。
  顶层进程使用默认 Windows 环境；
  子进程继承启动时的环境快照，显式指定的环境块替代继承值。
  同一 server 内还可跨进程复制管道、信号量、IOCP、注册表键和注册表事务句柄。复制与进程创建时的继承范围不同。
  不同 socket 的 server 使用同一 root 时仍共享注册表；只要其他 server 仍在使用注册表，负责该 root 的 server 就不会因本地客户端断开而退出。
- 跨进程内存：`NtReadVirtualMemory`/`NtReadVirtualMemoryEx`、`NtWriteVirtualMemory` 通过 Linux
  `process_vm_readv`/`process_vm_writev`（进程启动时 `PR_SET_PTRACER_ANY`）；远程 `NtAllocateVirtualMemory(Ex)` 由 server
  管理每个进程启动时预映射的 64 MiB arena，`NtFreeVirtualMemory` 释放分配元数据，`NtProtectVirtualMemory` 仅更新元数据，
  `NtQueryVirtualMemory` 基本类（0/8）使用 arena 元数据与 `/proc/<host_pid>/maps` 近似。限制：远程分配仅在 arena 内、
  释放后 host 映射保留、保护未实际生效、不支持远程映射 section 或其他 Query 信息类。
- 文件：server 按规范化主机路径维护 open 组，检查 access/share 冲突（`STATUS_SHARING_VIOLATION`）、删除未决
  （`STATUS_DELETE_PENDING`），`FILE_DELETE_ON_CLOSE` / 删除处置在最后句柄关闭时 unlink，重命名同步更新组；
  支持基础命名管道、匿名管道及常用卷信息查询。重叠 I/O 支持事件、APC 和完成端口通知，
  异步磁盘读写和挂起的管道请求需要宿主允许 io_uring。支持共享和独占字节范围锁，但异步锁冲突不排队；oplock 和文件 ACL 语义不完整。
- server socket 默认在 `$XDG_RUNTIME_DIR`（或 `/tmp`）的 `ntemu-<uid>/session-<rootfs-hash>.sock`，可用 `NTEMU_SERVER` 覆盖。


## 调试

`--log 2` 会打印每个系统调用及参数、返回值、调用方模块+偏移（如 `KERNELBASE.dll+0xbf56c`）。
未实现的服务只提示一次。`--log 3` 额外打印对象/文件/内存操作细节。

## 参考文档

实现时查到的结构布局、加载器行为、来源链接和踩坑记录整理在 [docs/reference.md](docs/reference.md)；
系统调用覆盖情况见 [docs/syscalls.md](docs/syscalls.md)，当前优先缺口见 [docs/gaps.md](docs/gaps.md)。
