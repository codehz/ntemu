# 构建与运行

[快速开始](../README.md#快速开始)给出了默认构建和首次运行命令。以下路径均相对于仓库根目录。

## 构建依赖

| 用途 | 依赖 |
| --- | --- |
| 宿主 | 原生 Linux x86_64，支持 Syscall User Dispatch，可读写 `/dev/ntsync`，有 `linux/ntsync.h`。异步磁盘读写和挂起的管道请求还需要允许 io_uring |
| 提取 Windows 文件 | Python 3、`wimlib-imagex`；从 ISO 提取 WIM 另需 `7z` |
| 主程序和辅助进程 | CMake 3.24+、单配置 Ninja、C++20 编译器、pthread、liburing、OpenSSL 3+、libidn2、Expat、Cairo、libcurl 7.85+、Duktape 2.x 及相应开发文件 |
| Windows 组件 | Clang、`lld-link`、`objcopy`、Wine 的 x64 PE 导入库和头文件（含 DirectWrite） |
| 默认测试构建与运行 | Python 3.10+、`llvm-rc`、GNU `timeout`、`pgrep`；专项依赖见[测试指南](testing.md) |

[PE 构建规则](../cmake/WindowsPE.cmake)默认在 `/usr/lib/wine/x86_64-windows` 查找 `libkernel32.a` 等导入库，在 `/usr/include/wine` 下查找 `windows/` 和 `msvcrt/`。发行版路径不同时，配置 CMake 时传入 `-DNTEMU_WINE_LIBDIR=...` 和 `-DNTEMU_WINE_INCLUDEDIR=...`。Wine 用于构建，不代替运行时的 Windows DLL。

### 可选组件

`NTEMU_X11`、`NTEMU_WAYLAND`、`NTEMU_GIO` 是 CMake 选项，默认 `AUTO`，通过 `pkg-config` 探测。设为 `ON` 可让配置在缺依赖时直接失败，`OFF` 则禁用。配置输出中的 `Display backends` 显示实际启用的后端。

- X11/XWayland：xcb、xcb-shm、xcb-shape、xcb-randr、xcb-xkb、xkbcommon-x11、xkbcommon。另可安装 xcb-present（按刷新节奏提交画面）、xcb-imdkit（XIM）等[扩展](../components/display/CMakeLists.txt)。
- 原生 Wayland：wayland-client、wayland-cursor、wayland-scanner、wayland-protocols 1.31+、xkbcommon。
- [桌面代理解析](network.md)：gio-2.0。

切换显示后端时用新的构建目录，避免加载旧的 `ntdisplay`。例如，只构建无显示宿主的产品，不构建 `hello.exe` 等测试程序：

```bash
cmake -S . -B build-headless -G Ninja -DBUILD_TESTING=OFF -DNTEMU_WAYLAND=OFF -DNTEMU_X11=OFF
cmake --build build-headless
./build-headless/ntemu cmd.exe /c ver
```

已有图形构建只想临时无显示运行，用 `NTEMU_DISPLAY=headless` 即可。移动构建产物时，把 `ntpac`、`netns.dll`、`ntdigest.dll` 及启用显示时的 `ntdisplay` 和 `ntemu` 放在同一目录。LSASS 和 Schannel 使用 Windows 镜像中的系统文件，升级旧安装后需重新提取模板并使用新实例。

## 准备 Windows 安装根

[提取脚本](../scripts/extract_rootfs.py)从安装镜像中提取系统 DLL、注册表 hive、命令行和桌面程序、字体、清单及语言资源，并创建用户目录。这是供多种程序共用的文件子集，不是完整安装，也不包含 Windows Python 等第三方程序。

- 从 ISO 提取需要镜像内有 `sources/install.wim`。脚本只在指定的 WIM 不存在时才读取 `--iso`，默认 WIM 路径为 `.work/sources/install.wim`。
- 默认 `--index 3` 对应[参考镜像](reference.md)的 Pro 版。其他镜像的编号可能不同，先用 `wimlib-imagex info` 确认。换镜像时注意 `.work/wim3.list` 等文件清单只按索引缓存；移走对应的旧清单，并使用新安装根，避免混用系统文件和持久状态。
- 更新同一镜像的文件集时，先退出使用该安装根的程序，再重新运行提取脚本。已有默认缓存时无需参数。`--add` 可重复传入额外路径或带引号的通配符；脚本仍会提取默认文件集。

例如，已有 WIM 时直接指定它，同时隔离安装数据：

```bash
wim=/path/to/install.wim
wimlib-imagex info "$wim"
export NTEMU_ROOT="$PWD/.work/test-root"
python3 scripts/extract_rootfs.py --wim "$wim" --index 3 --dest "$NTEMU_ROOT"
./build/ntemu cmd.exe /c echo hello world
```

`NTEMU_ROOT` 只指定运行时安装根，提取脚本需显式传 `--dest`。

## 启动程序

```text
ntemu [--root DIR] [--instance DIR] [--cwd PATH] [--log N | -v | -vv] [--] PROGRAM [ARG...]
ntemu [--root DIR] --init-administrator NEW_INSTANCE_DIR
```

- `--root` 覆盖 `NTEMU_ROOT`，默认 `rootfs`，指定只读安装模板（Installation）。
- `--instance` 覆盖 `NTEMU_INSTANCE`，指定可写实例目录（Instance）。`C:` 对应实例的 `rootfs/`；`Z:` 对应宿主 `/`，不能用来直接打开当前安装目录或其他实例的存储目录。
- `--cwd` 指定 Windows 进程工作目录，默认 `C:\`，不改变宿主查找程序的目录。
- `PROGRAM` 可以是带盘符的 Windows 路径或现有宿主文件。只写文件名时，宿主当前目录的文件优先，其次是 `C:\Windows\System32` 和 `C:\Windows`。程序名之后的参数都交给程序。
- `--log` 覆盖 `NTEMU_LOG`。`0` 静默，`1` 默认信息，`2`（`-v`）跟踪调用、返回值和调用模块，`3`（`-vv`）增加对象、文件与内存细节。

```bash
./build/ntemu --cwd 'C:\Windows' cmd.exe /c cd
./build/ntemu -v build/tests/hello.exe 2>hello.log
```

## 实例隔离

首次运行从安装模板创建独立的 `C:`，注册表日志、快照和 owner 锁位于实例的 `registry/`，不在 `C:` 内。实例保留到下次运行，退出程序或停止 server 不会重置它。

要在**新实例**中自动登录 Windows 内置本地 `Administrator`（RID 500），运行：

```bash
./build/ntemu --init-administrator .work/admin
./build/ntemu --instance .work/admin cmd.exe /c set USERNAME
```

目标目录必须不存在。使用可信、干净且包含 SAM 和 MSV1_0 的安装模板。初始化时补齐空的工作组名，为实例账户设置独立的随机密码，再冷启动验证本地交互登录。只有成功后才发布实例；不复用 `NTEMU_SERVER` 或 `NTEMU_INSTANCE`。之后该实例每次启动 server 都会自动登录，应用和子进程无需输入密码。认证失败会拒绝启动，不会切换到 `user` 或重置密码。

`login.key` 是自动登录凭据，权限为 `0600`，与 `account.sid` 一同保存在实例目录、`C:` 之外。备份时保护整个目录，不要单独复制或分享这些文件。ntemu 不是沙箱，切勿运行不可信程序。普通实例和旧版仅启用账户的实例仍使用模拟 `user`；请另建实例使用自动登录。

| 选择方式（优先级从高到低） | 实例目录 |
| --- | --- |
| `--instance DIR` 或 `NTEMU_INSTANCE=DIR` | 指定目录，可不存在或为空。不同 socket 显式指定同一目录时共享 `C:` 和注册表，但不共享进程、命名对象、窗口或运行中的服务 |
| 只指定 `NTEMU_SERVER=/path/to/a.sock` | `/path/to/a.sock.instance`。换 socket 默认也换实例；删除 socket 文件不会清除实例 |
| 都不指定 | `$XDG_STATE_HOME/ntemu/instances/<安装路径哈希>`，未设置时使用 `~/.local/state/ntemu/instances/`。安装目录的符号链接别名使用同一默认实例 |

```bash
# 两个持久实例，使用同一份 Windows 安装
./build/ntemu --instance .work/a cmd.exe /c 'echo A>C:\name.txt'
./build/ntemu --instance .work/b cmd.exe /c 'if not exist C:\name.txt echo isolated'
# 临时实例，命令退出后清理
NTEMU_DISPLAY=headless python3 tests/with_session.py ./build/ntemu cmd.exe /c ver
```

默认 server socket 位于 `$XDG_RUNTIME_DIR/ntemu-<uid>/session-<实例路径哈希>.sock`，未设置运行时目录时改用 `/tmp`。指定 `NTEMU_SERVER` 时父目录须已存在。不要把实例、socket 或统计文件放在安装模板内。已绑定的实例拒绝其他安装目录，同一运行中 socket 也拒绝其他实例。

指定非空 `SSL_CERT_FILE` 时，`NTEMU_SERVER` 仍决定默认实例，但实际 socket 是同一目录下按原 socket 名和信任根集合区分的 `ca-<哈希>.sock`。切换信任根会隔离 LSASS 和其他运行时对象，不隔离同一实例的注册表和文件。需要完全隔离时另设 `NTEMU_INSTANCE`。

**更新与重置**：首次创建优先用写时复制（reflink），不支持时需要完整副本的时间和空间。普通文件链接复制为独立文件，目录符号链接和特殊文件不支持。更新模板不会覆盖已有实例；要使用新文件集，换一个新实例目录。重置前退出使用该实例的所有程序并等 server 退出，再备份或移走整个实例目录，不要单独替换 hive 或注册表日志。

旧安装根的 `.ntemu/` 和 `registry.db` 及其日志不会被导入或删除；以前直接写入安装根的其他文件仍是模板内容。要获得干净模板，请另行提取到空目录。实例隔离不等于安全沙箱，宿主其他路径仍可通过 `Z:` 读写，只运行可信程序。

## 启动失败时

1. 先用 `--log 0` 区分程序的标准输出、错误输出和退出码。退出码 70 可能来自 ntemu 初始化失败，恢复默认日志查看 `fatal` 原因。检查安装根、`ntdll.dll`、SUD 和 `/dev/ntsync`；若提示根目录、协议或 ABI 不匹配，使用新 socket，不要终止其他实例。
2. 仅某个程序失败时，检查镜像有没有缺少依赖或语言资源。旧安装运行批处理时若缺 `CmdBatNotificationStub`，检查 `Windows/System32/cmdext.dll`。更新文件集后再试。
3. 用 `-v` 定位最先改变程序行为的返回状态，必要时用 `-vv`。加载器和 CRT 会探测可选服务；未实现调用通常只告警一次，单条告警不能证明是根因。反过来，USER32/GDI 可能直接读取共享数据而不触发系统调用。
4. 根据症状选择[最小回归](testing.md)，再对照[加载器初始化顺序](reference.md)或[系统调用边界](syscalls.md)。
