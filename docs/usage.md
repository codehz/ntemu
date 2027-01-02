# 构建与运行

[快速开始](../README.md#快速开始)给出了默认构建和首次运行命令。以下路径均相对于仓库根目录。

## 构建依赖

| 用途 | 依赖 |
| --- | --- |
| 宿主 | 原生 Linux x86_64，支持 Syscall User Dispatch，可读写 `/dev/ntsync`，有 `linux/ntsync.h`。异步磁盘读写和挂起的管道请求还需要允许 io_uring |
| 提取 Windows 文件 | Python 3、`wimlib-imagex`；从 ISO 提取 WIM 另需 `7z` |
| 主程序和辅助进程 | CMake 3.24+、单配置 Ninja、C++20 编译器、pthread、liburing、OpenSSL 3+、libidn2、Expat、Cairo 及相应开发文件 |
| Windows 组件 | Clang、`lld-link`、`objcopy`、Wine 的 x64 PE 导入库和头文件（含 DirectWrite） |
| 默认测试构建与运行 | Python 3.10+、`llvm-rc`、GNU `timeout`、`pgrep`；专项依赖见[测试指南](testing.md) |

[PE 构建规则](../cmake/WindowsPE.cmake)默认在 `/usr/lib/wine/x86_64-windows` 查找 `libkernel32.a` 等导入库，在 `/usr/include/wine` 下查找 `windows/` 和 `msvcrt/`。发行版路径不同时，配置 CMake 时传入 `-DNTEMU_WINE_LIBDIR=...` 和 `-DNTEMU_WINE_INCLUDEDIR=...`。Wine 用于构建，不代替运行时的 Windows DLL。

### 可选组件

`NTEMU_X11`、`NTEMU_WAYLAND`、`NTEMU_GIO` 是 CMake 选项，默认 `AUTO`，通过 `pkg-config` 探测。设为 `ON` 可让配置在缺依赖时直接失败，`OFF` 则禁用。配置输出中的 `Display backends` 显示实际启用的后端。

- X11/XWayland：xcb、xcb-shm、xcb-shape、xcb-randr、xcb-xkb、xkbcommon-x11、xkbcommon。另可安装 xcb-present（按刷新节奏提交画面）、xcb-imdkit（XIM）等[扩展](../components/display/CMakeLists.txt)。
- 原生 Wayland：wayland-client、wayland-cursor、wayland-scanner、wayland-protocols 1.31+、xkbcommon。
- [桌面代理解析](network.md)：gio-2.0。
- systemd 用户套接字激活：需要带 libsystemd 支持的运行时及安装好的用户单元。手动启动不需要 systemd 用户管理器。

切换显示后端时用新的构建目录，避免加载旧的 `ntdisplay`。例如，只构建无显示宿主的产品，不构建 `hello.exe` 等测试程序：

```bash
cmake -S . -B build-headless -G Ninja -DBUILD_TESTING=OFF -DNTEMU_WAYLAND=OFF -DNTEMU_X11=OFF
cmake --build build-headless
./build-headless/ntemu run --ephemeral --root rootfs cmd.exe /c ver
```

已有图形构建只想临时无显示运行，可在 `ntemu run` 前设置 `NTEMU_DISPLAY=headless`。移动构建产物时，把同一构建的 `ntemu`、`ntemu-runtime`、`ntemu-host`、`ntemu-driver`、`ntpac`（桌面代理查询）及启用显示时的 `ntdisplay` 放在一起。`ntemu-driver` 始终构建并安装，即使禁用测试和显示也不可省略。LSASS、Schannel、WDigest 和 WinHTTP 自动代理使用 Windows 镜像中的系统文件，升级旧安装后需重新提取模板并使用新实例。

## 准备 Windows 安装根

[提取脚本](../scripts/extract_rootfs.py)从安装镜像中提取系统 DLL、注册表 hive、命令行和桌面程序、字体、清单、语言资源和 `Users\Default`。首次完整登录时由原版 ProfSvc 创建交互用户目录。这是供多种程序共用的文件子集，不是完整安装，也不包含 Windows Python 等第三方程序。

从预挂载 Default 用户 hive 的旧版本升级时，重新提取模板并新建实例。旧实例的注册表日志与新挂载布局不兼容，不会自动迁移。保留整个旧实例目录作为备份；只复制用户目录中的 `.dat` 文件不包含注册表修改。

- 从 ISO 提取需要镜像内有 `sources/install.wim`。脚本只在指定的 WIM 不存在时才读取 `--iso`，默认 WIM 路径为 `.work/sources/install.wim`。
- 默认 `--index 3` 对应[参考镜像](reference.md)的 Pro 版。其他镜像的编号可能不同，先用 `wimlib-imagex info` 确认。换镜像时注意 `.work/wim3.list` 等文件清单只按索引缓存；移走对应的旧清单，并使用新安装根，避免混用系统文件和持久状态。
- 更新同一镜像的文件集时，先退出使用该安装根的程序，再重新运行提取脚本。已有默认缓存时无需参数。`--add` 可重复传入额外路径或带引号的通配符；脚本仍会提取默认文件集。

例如，已有 WIM 时直接指定它，同时隔离安装数据：

```bash
wim=/path/to/install.wim
wimlib-imagex info "$wim"
export NTEMU_ROOT="$PWD/.work/test-root"
python3 scripts/extract_rootfs.py --wim "$wim" --index 3 --dest "$NTEMU_ROOT"
./build/ntemu run --ephemeral --root "$NTEMU_ROOT" cmd.exe /c echo hello world
```

`NTEMU_ROOT` 不改变提取目标，提取脚本需显式传 `--dest`。

### 补齐控制台驱动

原版 Windows 11 x64 `condrv.sys` 是必需组件。运行时从实例的 `C:\Windows\System32\drivers\condrv.sys` 加载它。无需设置环境变量或 CMake 选项，也不要把它加入额外驱动列表。

新模板由提取脚本自动安装驱动。若旧模板只缺此文件，先关闭使用它的所有运行时，再从创建模板时使用的同一份 WIM 和索引提取。默认路径和索引的命令如下（自定义模板请替换 `rootfs`，不要指定实例目录）：

```bash
wimlib-imagex extract .work/sources/install.wim 3 Windows/System32/drivers/condrv.sys \
    --dest-dir=rootfs --preserve-dir-structure --no-acls --no-attributes
```

确认文件位于 `rootfs/Windows/System32/drivers/condrv.sys`。更新模板不会更新已有实例。旧实例若也缺少该文件，请在关机后将同一版本的驱动复制到实例的 `rootfs/Windows/System32/drivers/`，或从补齐的模板创建新实例。

## 启动程序

以下用命令名表示 `build/` 下的程序。在仓库根目录执行 `export PATH="$PWD/build:$PATH"` 即可使用。先决定是否需要共享运行中的桌面和服务：

```bash
# 临时实例：独占运行，结束后清理
ntemu run --ephemeral --root rootfs cmd.exe /c ver

# 持久实例：创建一次，以后每次 run 独占使用，结束后保留数据
ntemu instance create --instance .work/demo --root rootfs
ntemu run --instance .work/demo cmd.exe /c set USERNAME
```

`ntemu instance create --instance DIR --root DIR` 从安装模板创建可写实例。`ntemu run --ephemeral --root DIR PROGRAM` 不需要预先创建实例。`ntemu run --instance DIR [--root DIR] [--log N] PROGRAM [ARG...]` 可用 `NTEMU_ROOT` 和 `NTEMU_INSTANCE` 提供模板和持久实例路径；显式路径优先。不要用 `run` 加入已在使用的实例，应改用 `exec`。

未指定实例也未设置 `NTEMU_INSTANCE` 时，`run` 按安装模板的规范路径选择默认持久实例，位于 `$XDG_STATE_HOME/ntemu/instances/`（默认 `~/.local/state/ntemu/instances/`）。`run` 不接受 `--detach`，会等待普通子孙进程退出并完成关机，返回主程序的退出码；服务和后台激活工作进程不延长这次运行。

### 手动启动共享运行时

在终端 A 运行 `ntemu-runtime --instance .work/demo`（完整形式为 `ntemu-runtime --instance DIR [--root DIR]`），等标准错误出现 `Runtime ready:`。它在前台监听实例目录的 `control.sock`。在终端 B 使用相同目录：

```bash
ntemu status --instance .work/demo
ntemu exec --instance .work/demo --cwd 'C:\Windows' cmd.exe /c cd
ntemu exec --instance .work/demo --env GREETING=hello --env LANG_TAG=zh cmd.exe /c set GREETING
ntemu exec --instance .work/demo --log 2 --trace hello.log build/tests/hello.exe
ntemu ps --instance .work/demo
ntemu shutdown --instance .work/demo
```

`exec` 连接控制套接字，不会自行创建实例或启动后台进程。`status` 查看运行时状态，`ps` 按制表符输出 `PID`、`PPID`、`HOST`、`IMAGE`。最后一个程序退出不会触发空闲关机；保存工作后用 `shutdown` 停止整个运行时，等终端 A 返回再复用实例。

### 程序参数与输出

```text
ntemu exec [--profile NAME | --instance DIR] [--cwd WINDOWS_PATH] [--env KEY=VALUE]... [--log N] [--trace FILE] [--detach] [--] PROGRAM [ARG...]
```

- `--env KEY=VALUE` 可重复，为本次 Windows 程序设置环境变量。含空格时把整个赋值引起来，如 `--env 'GREETING=hello world'`。它不修改共享运行时的显示、网络或日志配置。
- `--cwd` 指定 Windows 进程工作目录，默认 `C:\`，不改变宿主查找程序的目录。
- `PROGRAM` 可以是带盘符的 Windows 路径或现有宿主文件。只写文件名时，宿主当前目录的文件优先，其次是 `C:\Windows\System32` 和 `C:\Windows`。程序名之后的参数都交给程序。
- 前台 `exec` 等待程序退出，返回退出码的低 8 位。交互终端通过伪终端和原版 `conhost.exe` 的 VT 接口转发输入、输出和尺寸变化。重定向只改变相应的标准流，不决定进程是否附着控制台；程序仍可用 `CONIN$`、`CONOUT$` 访问已附着的控制台。`--detach` 在启动确认后返回，不等待程序退出，标准流接到 `/dev/null`。
- `--log` 级别：`0` 静默，`1` 信息，`2` 跟踪调用、返回值和调用模块，`3` 增加对象、文件与内存细节。默认查看运行时的标准错误（`run` 在当前终端）；`exec --trace FILE` 把 guest 日志写入文件，不要只重定向 CLI 的标准错误。

## 命名配置

配置名 `NAME` 必须匹配 `[A-Za-z0-9][A-Za-z0-9_-]{0,63}`。配置文件位于 `$XDG_CONFIG_HOME/ntemu/profiles/NAME.toml`；若 `XDG_CONFIG_HOME` 未设或不是绝对路径，则使用 `$HOME/.config/ntemu/profiles/NAME.toml`（`HOME` 须为绝对路径）。只有 systemd 激活需要额外的 `$XDG_RUNTIME_DIR/ntemu/NAME.sock`，要求 `XDG_RUNTIME_DIR` 为绝对路径且套接字路径不超过 Unix 地址长度限制。

下面把已创建的 `.work/demo` 设为 `default`。若已有同名配置，先检查内容，不要覆盖：

```bash
case "$XDG_CONFIG_HOME" in /*) config=$XDG_CONFIG_HOME ;; *) config=$HOME/.config ;; esac
profiles="$config/ntemu/profiles"
mkdir -p "$profiles"
(set -C; printf '[instance]\ndirectory = "%s"\n' "$(realpath .work/demo)" > "$profiles/default.toml")
```

只有 `[instance]` 下的 `directory` 必填，必须是已创建实例的绝对路径，不是模板或 `rootfs/` 子目录。配置文件不展开 `~` 或环境变量。以下为含可选项的完整示例，路径请换成自己的：

```toml
[instance]
directory = "/home/alice/instances/demo"

[display]
backend = "auto"
headless_dpi = 192
clipboard = "disabled"
host_drag = false

[desktop]
frame = "composited"
color_mode = "light"

[network]
proxy = "desktop"
trust = "system"

[console]
terminal = "xterm"

[diagnostics]
log_level = 1
```

[配置解析器](../src/common/profile.cpp)只接受上述表和键，每行一项，允许空行和 `#` 注释。字符串用单引号或双引号，双引号内只支持 `\\` 和 `\"` 转义；整数不加引号或多余前导零。未知或重复的表、键和无效值会使启动失败。

| 表 | 可选项与取值 |
| --- | --- |
| `display` | `backend`：`auto`、`headless`、`x11`、`wayland`；`headless_dpi`：96–480；`clipboard`：`disabled` 或 `bidirectional`（同时设置 X11 和 Wayland）；`host_drag`：`true` 或 `false` |
| `desktop` | `frame`：`basic` 或 `composited`；`color_mode`：`light`、`dark` 或 `high-contrast` |
| `network` | `proxy`：`desktop`（GIO）、`direct` 或 `http://` 代理地址；`trust`：`system` 或 CA 包绝对路径 |
| `console` | `terminal`：新建独立控制台时使用的外部终端可执行文件名或路径；不指定时在交互桌面使用原版 `conhost.exe` 窗口。前台终端仍在原处交互，Session 0 或无桌面时不弹窗。 |
| `diagnostics` | `log_level`：0–3 |

旧配置请删除 `[desktop]` 下的 `theme` 键。视觉样式默认启用；经典模式通过实例内的 [Themes 服务](services.md)设置，不再由宿主环境变量或配置文件控制。

应用配置前会清除继承的所有 `NTEMU_*`、大小写两套 `http_proxy`、`https_proxy`、`all_proxy`、`no_proxy`，以及 `GIO_USE_PROXY_RESOLVER`、`SSL_CERT_FILE`、`SSL_CERT_DIR`，即使省略相应表也不会继承这些覆盖值。要使用表外的环境开关，用手动 `--instance` 模式。修改配置后重启运行时。

### 手动按配置启动

关闭占用该实例的运行时后，在终端 A 执行 `ntemu-runtime --profile default`。在终端 B 中：

```bash
ntemu exec cmd.exe /c ver                  # 等同于 exec --profile default
ntemu exec --profile default --env MODE=demo cmd.exe /c set MODE
ntemu status --profile default
ntemu ps --profile default
ntemu shutdown --profile default
```

其他配置将两端的 `default` 换成同一个 `NAME`。`ntemu exec` 省略选择器时连接 `default`，不是按当前目录猜测实例。`--profile NAME` 和 `--instance DIR` 不能混用。两者都优先连接实例的 `control.sock`；按名称连接还会核对正在运行的配置名。即使指向同一目录，也不能通过另一个配置名启动程序或关机。只有按名称执行的 `exec` 在没有运行时可连接时才尝试套接字激活。

### systemd 用户套接字激活

这是手动启动的替代方式，不要同时占用同一地址或实例。安装带 libsystemd 支持的构建，确保用户管理器能找到 `ntemu@.socket` 和生成的 `ntemu@.service`，且服务的 `ExecStart` 指向已安装的 `ntemu-runtime`。使用与 CLI 相同的用户和配置目录：

```bash
systemctl --user daemon-reload
systemctl --user enable --now ntemu@default.socket
ntemu exec cmd.exe /c ver
systemctl --user status ntemu@default.service
journalctl --user -u ntemu@default.service
```

用户管理器监听 `%t/ntemu/default.sock`（目录 `0700`，套接字 `0600`），首次连接触发 `ntemu-runtime --profile default`。它接收一个名为 `control` 的 Unix `SOCK_SEQPACKET` 监听套接字。服务使用用户管理器的环境；图形会话要确保它能访问 `DISPLAY` 或 `WAYLAND_DISPLAY`。`ntemu status` 等连接也可能触发启动；只想检查而不激活时用 `systemctl --user is-active ntemu@default.service`。

`ntemu shutdown --profile default` 不禁用套接字，下次连接可再次激活。要改回手动启动或维护实例，保存工作后同时停用监听和服务：

```bash
systemctl --user disable --now ntemu@default.socket
systemctl --user stop ntemu@default.service
```

## 实例隔离

**实例由目录的实际路径标识。** 同一目录同时只运行一个 kernel server，启动多个程序会共享进程命名空间、命名对象、窗口、服务、`C:` 和注册表。相对路径、绝对路径和指向该目录的符号链接等价。需要同时运行两个独立环境时，指定不同的实例目录。

创建时从安装模板复制独立的 `C:`（实例的 `rootfs/`），注册表日志、快照和实例锁位于实例的 `registry/`，不在 `C:` 内。写入 `C:` 不会修改模板或其他实例。停止运行时不会重置持久实例。

**实例隔离不是安全沙箱。** `Z:` 对应宿主 `/`，不屏蔽安装模板、当前实例或其他实例的目录。权限允许时，通过 `Z:` 写入会直接修改宿主文件，临时实例退出也不会撤销。只运行可信程序，不要直接修改运行中的实例数据。

新实例默认启用并自动登录 Windows 内置本地 `Administrator`（RID 500）。

使用可信、干净且包含 SAM 和 MSV1_0 的安装模板。创建时，ntemu 在临时目录中补齐空的工作组名、为实例账户设置独立的随机密码并冷启动验证登录，成功后才发布实例。每次启动运行时都会自动登录，应用和子进程无需输入密码。认证失败会拒绝启动，不会重置密码。

`login.key` 是自动登录凭据，权限为 `0600`，与 `account.sid` 一同保存在实例目录、`C:` 之外。备份时保护整个目录，不要单独复制或分享这些文件。已有的 Administrator 自动登录实例可继续使用；没有登录材料的旧实例不再支持。请保留旧目录并用 `--instance` 指定新目录，不要删除或覆盖原数据。ntemu 不是沙箱，切勿运行不可信程序。

配置名只选择运行时及其设置，不隔离数据。不同配置若指向同一目录也不能并发启动。不要手动移除运行中的 `control.sock`、`kernel.sock` 或实例锁。不要把实例或统计文件放在安装模板内。切换信任根前先关闭运行时，并行使用多套信任根请创建不同实例。

**更新与重置**：首次创建优先用写时复制（reflink），不支持时需要完整副本的时间和空间。普通文件链接复制为独立文件，目录符号链接和特殊文件不支持。更新模板不会覆盖已有实例；要使用新文件集，换一个新实例目录。重置前退出使用该实例的所有程序并等 server 退出，再备份或移走整个实例目录，不要单独替换 hive 或注册表日志。

旧安装根的 `.ntemu/` 和 `registry.db` 及其日志不会被导入或删除；以前直接写入安装根的其他文件仍是模板内容。要获得干净模板，请另行提取到空目录。

## 启动失败时

1. 连接失败先核对选择器、运行时就绪提示或用户单元日志。配置错误按文件名和行号修正。启动失败检查模板、`ntdll.dll`、SUD 和 `/dev/ntsync`；协议或 ABI 不匹配时先停止旧运行时，确保 CLI、运行时和宿主来自同一构建。
2. 仅某个程序失败时，检查镜像有没有缺少依赖或语言资源。旧安装运行批处理时若缺 `CmdBatNotificationStub`，检查 `Windows/System32/cmdext.dll`。更新文件集后再试。
3. 先用 `--log 0` 区分程序输出和退出码，再用 `--log 2` 定位最先改变行为的返回状态，必要时用 `--log 3`。加载器和 CRT 会探测可选服务；未实现调用通常只告警一次，单条告警不能证明是根因。反过来，USER32/GDI 可能直接读取共享数据而不触发系统调用。
4. 根据症状选择[最小回归](testing.md)，再对照[加载器初始化顺序](reference.md)或[系统调用边界](syscalls.md)。
