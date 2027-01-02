# 测试指南

先按[快速开始](../README.md#快速开始)准备 Windows 文件并构建。**CTest 只运行已构建的产物。** 下文从仓库根目录执行，`build` 为默认测试构建，`build-extra` 为自行选择了专项的构建。

## 日常回归

```bash
ctest --test-dir build --output-on-failure
ctest --test-dir build -L '^smoke$' --output-on-failure
ctest --test-dir build -R '^guest[.]process$' --no-tests=error --output-on-failure
```

`-L` 匹配标签，`-R` 匹配测试名。用 `-N` 预览匹配项，精确运行时建议用 `--no-tests=error`，避免把空选择当作通过。

| 默认标签 | 适用场景 |
| --- | --- |
| [host](../tests/host.cmake) | 宿主侧编解码、注册表、显示几何和依赖分层。`host.layers` 检查传递依赖 |
| [smoke](../tests/regular.cmake) | `hello.exe` 输出、`hello_exit.exe` 退出码 42 和原版 CMD 回显。即使设置 `NTEMU_ROOT`，`smoke.cmd` 仍按默认 `rootfs/Windows/System32/cmd.exe` 是否存在决定是否跳过 |
| [guest](../tests/regular.cmake) | Windows 测试程序的退出码与预期输出。例：进程退出 `guest.process_shutdown`，句柄传递 `guest.transfer`，异步完成 `guest.overlapped`，跨 DLL 异常 `guest.unwind_dll`，注册表事务 `guest.registry_transaction` |

[场景注册](../tests/CMakeLists.txt)默认设置 `NTEMU_DISPLAY=headless`，用 [with_session.py](../tests/with_session.py) 将 `NTEMU_INSTANCE` 指向独立的临时实例。资源锁只在同一次 CTest 中生效，不要对同一构建目录并发运行多个 CTest。直接运行脚本时，`NTEMU_BUILD_DIR` 默认指向 `build`。参见[实例隔离](usage.md#实例隔离)。

手工复现单个 guest 时用 `build/ntemu run --ephemeral --root rootfs --log 0 build/tests/hello.exe`。需要保留数据做冷启动对照时，先 `build/ntemu instance create --instance .work/repro --root rootfs`，再分别 `build/ntemu run --instance .work/repro PROGRAM`。`with_session.py` 提供临时目录，不等于启动共享运行时。

跨进程共享测试应启动独立的 `build/ntemu-runtime --instance .work/repro`，等 `Runtime ready:` 后用 `build/ntemu exec --instance .work/repro --log 2 --trace guest.log PROGRAM`。结束时显式 `build/ntemu shutdown --instance .work/repro` 并等待运行时退出再清理。不要省略 `exec` 的选择器，以免连接个人的 `default` 配置。

独立服务、共享服务、宿主生命周期及自定义 `hosts` 的代理场景需要 `unshare`、`mount` 和允许用户命名空间挂载的 OverlayFS。测试文件只叠加在场景私有的只读安装模板上，实例仍由 ntemu 正常创建，不必预先复制安装目录。

原版简体中文记事本的经典视图菜单延迟可用 `python3 tests/worker_factory_popup.py --restarts 3 --repeats 10 --smoke` 测量。需 Xvfb、xcompmgr、xdotool、python-xlib 和 Pillow。每轮使用独立实例和 192 DPI 显示，只在临时实例中移除 `System32/shellstyle.dll` 以选择经典对话框，不修改安装模板。分别统计首次及重复点击到弹窗映射、菜单文字可见的耗时；`--smoke` 还检查目录切换和两张 BMP 的缩略图。结果不代表现代文件对话框或实体屏幕扫描延迟。

## 原装软件驱动实验

`ntemu-driver` 在独立 Linux 用户进程执行原生 x64 代码，**不是沙箱，只使用可信安装镜像**。不需要 root，不加载 Linux 内核模块，也不改变实例的控制台实现。默认不构建；指定驱动文件后可用 CTest 验证：

```bash
mkdir -p build/kdriver
wimlib-imagex extract .work/sources/install.wim 3 Windows/System32/drivers/condrv.sys --dest-dir=build/kdriver --no-acls
cmake -S . -B build -G Ninja -DNTEMU_CONDRV_IMAGE="$PWD/build/kdriver/condrv.sys"
cmake --build build
ctest --test-dir build -L '^driver$' --no-tests=error --output-on-failure
```

`host.driver_routes` 通过独立宿主检查相对打开、文件归属、取消与断开。`--serve`、`--managed` 需要私有通信通道，不是应用入口。

启动 Runtime 时，`NTEMU_NATIVE_DRIVER` 指定一个可信 `.sys` 的绝对路径；`NTEMU_NATIVE_DRIVERS` 用冒号分隔多个绝对路径。两者同时设置时先加载单个驱动。默认不加载。每个镜像独占一个用户态宿主，按配置顺序初始化，名称冲突时保留先注册者。改配置需启动新的 Runtime。通用路径仅适用于平坦缓冲区，不转换内嵌指针或句柄，不支持跨进程继承。

`driver.manager` 在同一 Guest 中通过 `CreateFileW(\\.\名称)`、NT 设备路径和相对路径读写两个软件驱动，检查动态符号链接的创建、查询、冲突和删除。测试会故意让第二个宿主退出，再验证第一个仍可用。`driver.manager_condrv` 将测试驱动和原装 ConDrv 一起加载，通过 `\??\GLOBALROOT\Device\ConDrv\Server` 验证挂起、取消与断开；常规 `\Device\ConDrv` 仍走控制台适配层。

```bash
NTEMU_NATIVE_DRIVER="$PWD/build/tests/driver_files.sys" build/ntemu run --ephemeral --root rootfs --log 0 build/tests/driver_files.exe
NTEMU_NATIVE_DRIVERS="$PWD/build/tests/driver_files.sys:$PWD/build/tests/driver_peer.sys" \
    build/ntemu run --ephemeral --root rootfs --log 0 build/tests/driver_manager.exe
```

`driver.service` 验证按需加载。`NTEMU_DRIVER_ALLOWLIST` 是由 Runtime 启动者指定的可信 `.sys` 绝对路径列表（冒号分隔），与预加载列表独立。Runtime 在启动时按文件名保存只读快照，不从 Guest 可写路径加载代码。仅使用普通文件（单个不超过 64 MiB），替换镜像后需重启 Runtime。

```bash
NTEMU_DRIVER_ALLOWLIST="$PWD/build/tests/driver_files.sys" \
    build/ntemu run --ephemeral --root rootfs --log 0 build/tests/driver_service.exe
```

调用方须启用 `SeLoadDriverPrivilege`，向 `NtLoadDriver` 传入 `\Registry\Machine\System\CurrentControlSet\Services\服务名`。服务配置读取实例注册表的 `Type`（DWORD，1）、`Start`（DWORD，0–3 允许显式加载，4 禁用）及 `ImagePath`（SZ/EXPAND_SZ，例如 `\SystemRoot\System32\drivers\driver_files.sys`，省略时使用 `服务名.sys`）。不自动扫描或启动注册表中的驱动。关闭所有设备句柄后用同一服务路径调用 `NtUnloadDriver`；不允许 Guest 卸载宿主预加载的驱动。

`driver.scm` 通过原版 `services.exe` 创建和启动驱动服务，不直接修改注册表。测试先尝试未授权的镜像，再用 `ChangeServiceConfigW` 改为已授权路径，检查状态、设备读写、占用时拒绝停止、关闭后停止、重启和删除。上例中改用 `build/tests/driver_scm.exe` 即可运行。

按镜像选择索引。`build/ntemu-driver FILE.sys` 单独验证初始化和卸载；追加 `--probe-condrv` 测试 Connect、分段传输、异步取消和断开。`NTEMU_NATIVE_CONDRV` 单独启用原装控制台驱动与 `conhost.exe` 的适配路径，例如 `NTEMU_NATIVE_CONDRV="$PWD/build/kdriver/condrv.sys" build/ntemu run --ephemeral --root rootfs --log 0 build/tests/console_buffers.exe`。实验仍由 Runtime 启动 conhost、管理进程和句柄继承。清空 `NTEMU_CONDRV_IMAGE` 取消专项注册。

## 选择专项

`NTEMU_SUITES` 是分号分隔的 CMake 缓存选项，默认空。下面只启用三个专项，先查看清单，再单独跑 CMD 兼容性测试：

```bash
cmake -S . -B build-extra -G Ninja '-DNTEMU_SUITES=system;desktop;network'
cmake --build build-extra
ctest --test-dir build-extra -N
ctest --test-dir build-extra -L '^compat$' --no-tests=error --output-on-failure
```

改选时重新传入**完整列表**并重新构建。专项一旦启用，不带筛选条件的 CTest 会运行全部已注册场景，包括可能触发下载和长时间压力测试的场景。组名本身也是标签，具体用例见下表链接的注册文件。

| 专项 | 可选标签及准备工作 |
| --- | --- |
| [system](../tests/suites/system.cmake) | `compat`：原版 CMD 的环境、子进程、管道、批处理和退出码，缺 `findstr.exe`、`where.exe` 或 `sort.exe` 时部分用例会跳过。`architecture-baseline`：退出、句柄、I/O、窗口和 CSR。`file-slow`：慢文件操作期间的响应性。`instance-isolation`：安装模板保护、私有 `C:`、实例独占与重启。`registry-cold`：实例隔离、同实例多进程共享、重启恢复和易失键。`server-orphan`、`host-lifecycle`：[宿主生命周期](services.md) |
| [desktop](../tests/suites/desktop.cmake) | `gui-baseline`、`user-theme`、`user-dlu`、`menu-audit`、`user-font-host`。启动探针与交互验收的区别见[桌面指南](desktop.md) |
| [wayland](../tests/suites/wayland.cmake) | `wayland-dpi`：要求启用 Wayland 后端并安装 Sway、`swaymsg`，使用独立合成器 |
| [network](../tests/suites/network.cmake) | 按[网络指南](network.md)选择 HTTP、HTTPS、HTTP/2、WebSocket 或代理回归 |
| [python](../tests/suites/python.cmake) | `python-concurrency`：线程、进程池、队列、共享内存、文件及 SQLite WAL。`python-net`：socket、selectors、asyncio。`python-https`：本地证书与主机名验证，另需宿主 `openssl` |
| [soak](../tests/suites/soak.cmake) | Windows Python 长压。`python-soak` 运行多场景；`python-soak-io`、`python-soak-shared-io`、`python-soak-consumers` 分别定位退出清理、共享 IOCP 和并发取包。查看构建目录的 `soak-*.server.tsv` |
| [toolchain](../tests/suites/toolchain.cmake) | Windows Node.js、Ninja、LLVM-MinGW 和 CMake，按下文准备相应用到的程序 |
| [upstream](../tests/suites/upstream.cmake) | `cmake-projects` 检查安装后的消费项目，`cmake-upstream` 运行上游项目自己的选定测试。需要 Windows 工具链，脚本会下载并校验源码 |

## Windows Python

使用 x64 Embeddable 包，`NTEMU_PYTHON` 指向宿主上的 `python.exe`，默认 `.work/python312/python.exe`。示例使用 Python 3.12.10：

```bash
mkdir -p .work
curl -fL https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip -o .work/python312.zip
echo '4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3  .work/python312.zip' | sha256sum -c - && unzip .work/python312.zip -d .work/python312
cmake -S . -B build-extra -G Ninja -DNTEMU_SUITES=python
cmake --build build-extra
ctest --test-dir build-extra -L '^python-net$' --output-on-failure
```

这些测试覆盖选定标准库用例，不验证 pip、第三方原生扩展或完整标准库。

## Windows 工具链和上游项目

`node-compat` 单独需要 `NTEMU_NODE`（默认 `.work/node/node.exe`），检查子进程、标准输出与错误流和退出码，不覆盖 npm。`ninja-compat` 可用 `NTEMU_NINJA`（默认 `.work/ninja/ninja.exe`）独立检查并行、增量构建和失败传播。

[下载脚本](../scripts/fetch_toolchain.sh)使用 `curl`、`sha256sum` 和 `7z` 准备 Windows LLVM-MinGW 20250613、Ninja 1.13.1 和 CMake 3.31.8，复用 `.work/downloads`；不下载 Node.js 或 Python。

```bash
scripts/fetch_toolchain.sh
cmake -S . -B build-extra -G Ninja '-DNTEMU_SUITES=toolchain;upstream' '-DNTEMU_PROJECTS=libuv;zlib'
cmake --build build-extra
ctest --test-dir build-extra -L '^llvm-compat$' --output-on-failure
ctest --test-dir build-extra -L '^cmake-upstream$' --output-on-failure
```

- `llvm-compat` 检查编译、链接并运行 C 程序；`ninja-toolchain` 检查头文件依赖、增量重建和编译错误恢复；`cxx-toolchain` 检查 libc++、跨 DLL 异常、线程与文件系统；`cmake-toolchain` 由 Windows CMake 探测编译器并生成 Ninja 项目。这不是 MSVC SDK 测试。
- `NTEMU_PROJECTS` 只筛选 [cmake-upstream](../tests/cmake_upstream.py)，空值表示 `libuv`、`zlib`、`pugixml`、`fmt` 和 `Catch2` 全部。Catch2 另需 Windows Python。libuv 串行运行选定用例，zlib 额外比较 `-j1` 和 `-j4` 清理重建，输出 `zlib-j*.server.tsv`。

## 新增或单独构建 guest

1. 将不依赖 CRT 的测试程序放入 [tests/guest](../tests/guest/)。普通 `.c` 文件按文件名生成 `guest_<名称>` 构建目标；特殊导入库写在 [imports.cmake](../tests/guest/imports.cmake)，变体和额外构建依赖写在 [CMakeLists.txt](../tests/guest/CMakeLists.txt)。
2. 构建目标不等于测试注册。常规预期写在 [regular.cmake](../tests/regular.cmake)；专项在 [suites](../tests/suites/) 下用 `nt_scenario` 声明 `INPUTS`，不要从测试脚本临时编译。
3. 只构建一个 guest 不会自动构建模拟器。以 `process` 为例：

```bash
cmake --build build --target ntemu guest_process
ctest --test-dir build -R '^guest[.]process$' --no-tests=error --output-on-failure
# 只构建所有 guest 测试产物，不运行
cmake --build build --target guest-fixtures
```
