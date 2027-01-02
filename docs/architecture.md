# 运行时架构

一个 Windows 应用对应一个执行原生 PE 的 Linux 宿主进程。`ntemu` 是命令行客户端，`ntemu-runtime` 运行 kernel server 并监管宿主，`ntemu-host` 执行应用或承担系统宿主职责。应用进程负责地址空间和调用现场；kernel server 负责多个进程必须一致观察的状态。

```mermaid
flowchart TB
    subgraph App[应用进程]
        PE[PE 与 Windows DLL] -->|syscall| T[SUD / SIGSYS]
        T --> H[NT 入口]
        H --> L[本地 VM、句柄表和 I/O]
        H --> C[Kernel Client]
    end
    C <-->|Unix socket / fd| S[Kernel Server]
    S --> K[对象、进程、文件共享、ALPC]
    S --> U[Session USER]
    S --> W[文件和注册表 worker]
    S --> M[DriverManager] --> HDriver[ntemu-driver]
    W --> R[实例的注册表快照和日志]
    K <-->|ALPC| A[原生服务宿主与 PE 服务]
    U <-->|窗口、像素与输入| D[ntdisplay]
    L <-->|直接通道| F[字体宿主]
    L --> N["/dev/ntsync"]
    K --> N
```

## 一次程序启动

1. [CLI](../src/cli/main.cpp) 通过控制套接字提交启动请求和标准流。`run` 独占运行一次；`exec` 连接手动启动或由 [systemd 按需激活](usage.md#systemd-用户套接字激活)的运行时。[运行时](../src/server/main.cpp)独占实例并[启动宿主](../src/server/launch.cpp)。[宿主](../src/host/main.cpp)建立自己的地址空间和信号处理现场，通过 [Kernel Client](../src/client/kernel_client.cpp) 与同一 server 通信。
2. [引导代码](../src/boot/boot.cpp)使用 [PE 映射器](../src/memory/image.cpp)装入 `ntdll.dll` 和 EXE，构造共享数据页、PEB、TEB、进程参数、NLS 数据及初始寄存器。`GS` 指向 TEB，`FS` 继续服务于 Linux TLS。
3. `LdrInitializeThunk` 由 Windows 自己执行，负责加载依赖、解析 API Set、调用 DLL 初始化代码。`NtContinue` 恢复上下文，进入 `RtlUserThreadStart`。结构布局和定位加载失败的线索见 [ABI 参考](reference.md)。
4. 每个 guest 线程都启用 Syscall User Dispatch。Windows 代码执行 `syscall` 时，[陷阱处理器](../src/runtime/trap.cpp)从 `SIGSYS` 的保存现场取参数，[分发器](../src/runtime/syscall.cpp)调用对应入口。普通返回写回 `RAX`；继续执行、异常分发等路径可替换整个上下文。

`NtCreateUserProcess` 创建的子进程附着到同一运行时，但重新建立自己的地址空间。普通子进程继承父进程主身份，身份、Session 和是否由 SCM 管理是三件不同的事。只有控制台子系统程序自动创建或继承控制台；图形程序仍可显式申请、附加或重定向。

每个实例只有一个 `DriverManager`，由运行时统一管理原版 ConDrv 和其他[软件驱动](testing.md#软件驱动)，每个驱动在独立的 `ntemu-driver` 用户态进程中执行。实例内所有控制台共享同一个 ConDrv 驱动，各有独立的服务器文件和通信通道。`\Device\ConDrv` 由可信只读安装模板中的 `Windows/System32/drivers/condrv.sys` 提供，不从可写实例加载。

运行时启动镜像里的 `Windows\System32\conhost.exe`，由它为每个控制台处理屏幕、输入编辑、代码页和控制事件。它是同一 Session 中有独立 NT PID 的 PE 进程，不是用户工作负载。[客户端](../src/console/)和控制台宿主通过原版 ConDrv 交换请求和数据。控制台文件可随子进程继承；切换活动屏幕不会把先前打开的输出句柄重定向到新屏幕。

## 状态由谁维护

| 作用域 | 负责的状态 | 边界 |
| --- | --- | --- |
| Installation | 只读 Windows 文件和原始 hive 模板 | 实例首次创建时取快照。模板后续变更不回灌到已有实例 |
| Instance | 可写 `rootfs/` 和独立的 `registry/` | 实例由目录实际路径标识，绑定安装模板。[注册表 worker](../src/server/registry_worker.cpp) 以实例快照中的原生 hive 为基线 |
| kernel server | NT PID/TID、对象、句柄传递、Job、共享打开规则、端口和宿主监督 | 独占实例，通过 `kernel.sock` 处理内核 RPC。握手核对 `C:` 实际路径、信任根、协议和 ABI；进程内新连接还要匹配原 server ID |
| Windows Session | 命名对象目录、窗口站、桌面、消息队列、输入、CSR | 服务使用 Session 0，交互程序使用 Session 1；不是任意数量的登录会话。见[用户态服务](services.md) |
| 进程与线程 | VM、PEB/TEB、本地句柄、回调、APC、挂起的 I/O | guest 指针在所属进程验证和使用，不能让 server 直接解引用；线程各有自己的客户端连接 |
| 共享对象 | [ObjectStore](../src/server/server_state.hpp)跟踪进程引用和内核持有的引用 | [本地句柄槽](../src/client/handle_table.cpp)、server 对象 ID、宿主 fd 和 C++ 对象的生存期不同。复制、继承、关闭和最后释放不是同一操作 |

## 跨进程请求与等待

启动和管理命令使用实例的 `control.sock` 或 `$XDG_RUNTIME_DIR/ntemu/NAME.sock`，不要把控制连接当作内核 RPC。共享运行时不会因最后一个 CLI 退出而停止，需显式关机。

客户端通过 Unix `SOCK_SEQPACKET` 发送请求，`SCM_RIGHTS` 传递 fd。操作号和报文边界见[协议](../src/common/protocol.hpp)，进程、继承和句柄的双端编解码见 [wire](../src/wire/)。修改协议时保持已有操作号，核对双方字段顺序、长度、状态和 fd 归属。不要把本地句柄值直接当作服务端对象 ID，也不要在实例切换后重放有副作用的请求。

[server 的 epoll 循环](../src/server/server.cpp)仲裁共享状态。慢文件操作由 [FileWorker](../src/server/file_worker.cpp)处理；服务业务在[原生宿主](../src/host/)执行。客户端可以等待回复而不阻塞整个实例。同步对象通过实例共享的 [`/dev/ntsync`](../src/common/ntsync.cpp) 操作和等待。

### I/O 与退出顺序

- [完成逻辑](../src/io/file_completion.cpp)区分未受理、即时完成和挂起，不能只看 `NT_SUCCESS`。挂起时固定通知目标，完成时写入 IOSB，再按策略通知事件、APC 或 IOCP；不能在完成线程重新解释可能已复用的句柄。取消请求不表示原请求已完成。
- [退出提交](../src/server/server_core.cpp)区分请求终止、提交退出码、清理和唤醒。线程退出先释放窗口与队列、遗弃持有的 mutex，再唤醒等待者。进程清理先释放映射、锁、管道等引用，再唤醒进程等待者。其他进程仍可持有已退出对象的句柄。
- 要检查退出后的引用，在手动启动 `ntemu-runtime --instance DIR` 前把 `NTEMU_SERVER_STATS` 设为一个**尚不存在**的 TSV 文件路径。每行对应一次进程清理采样，不是关机快照。`process_refs` 和 `kernel_pins` 分开计数；`staged` 是尚未物化的槽，`ref_mismatches` 用于查引用对账差异。回归入口见[测试指南](testing.md#选择专项)。

## 窗口与显示

[Session USER](../src/server/session_user.cpp)协调窗口状态、焦点与输入。[USER 共享表](../src/server/user_table.cpp)供 Windows DLL 的用户态快路径读取；[显示传输](../src/server/display_transport.cpp)把顶层窗口状态和画面交给 [ntdisplay](../components/display/)，宿主事件再返回 USER。窗口对象、宿主映射和像素缓冲区各有自己的生存期，看到宿主窗口并不表示绘制或消息循环正确。

软件 GDI 使用 Cairo，文字由字体宿主调用 Windows `DWrite.dll`。server 负责[启动和监督](../src/server/spawn_host.cpp)，字体请求通过客户端与宿主之间的直接通道传递。显示配置和检查方式见[桌面指南](desktop.md)。

## 用户态实现与原版的差异

判断兼容性时要分别问：加载的是哪份 DLL、谁决定操作结果、返回成功后状态是否真的改变。原版客户端能工作，不等于运行了原版服务。目标是给原版程序和 DLL 提供 NT、win32k、驱动与回调接口，而不是在系统调用里替它们执行应用逻辑。提供 USER 共享表、执行 GDI 绘制指令、转发输入和映射宿主设备本身不属于替代。

**优先排查主动改变原版行为的路径。** 对照相同 DLL 版本、激活上下文、语言、DPI 感知与窗口 DPI 下的 Windows 行为。原版自身的显示缺陷可以保留；不要以截图更美观或现有测试通过为由改写控件结果。下表是源码可见的差异，不代表每项都已在 Windows 上复现，也不代表移除特判后依赖已经齐备。

| 入口 | 与原版的差异 | 验收重点 |
| --- | --- | --- |
| [窗口装饰](../src/user/native_frame.cpp) | 可选合成边框近似 uDWM | 核对不同 DPI 下的窗口装饰 |

[控制台登录](../src/boot/session.c)通过原版 UXInit 初始化主题会话，使用与应用相同的[显示器](../src/user/nt_monitor.cpp)。原版 UxTheme 按加载时的拓扑决定保留哪些资源，离屏请求更高 DPI 不保证有对应图像。[绘制流](../src/gdi/nt_gdi_drawstream.cpp)按调用方指定的位图、源和目标矩形、九宫格边距及裁剪绘制，不按控件或图集重选资源、重新着色。[配色与合成标题栏](../src/boot/appearance.c)单独使用用户个性化设置和 DWMWindow 图集。

[菜单栏](../src/user/nt_menu.cpp)按窗口可用宽度自动换行，行数决定客户区上沿。`MFT_MENUBREAK` 和 `MFT_MENUBARBREAK` 强制菜单栏换行、弹出菜单分列，只有后者绘制列间竖线。弹出菜单各列独立测宽，高度取最高列；超过工作区或 `MENUINFO.cyMax` 时，可用键盘、滚轮和上下箭头滚动。`TrackPopupMenuEx` 定位时会尽量避开 `TPMPARAMS.rcExclude`。

`MFT_OWNERDRAW` 和 `HBMMENU_CALLBACK` 菜单项由所属窗口响应 `WM_MEASUREITEM` 和 `WM_DRAWITEM`。启用主题时，UxTheme 在应用测量的基础上计算边距，并在同一菜单 DC 上合成应用绘制的内容。

普通深色偏好不替换传统 `GetSysColor` 颜色和画刷；高对比度另行处理。窗口创建和消息出队不代应用设置主题或控件颜色。[菜单主题](../src/user/theme_paint.cpp)通过窗口过程发送 UAH 初始化、测量和绘制消息。菜单栏项宽、弹出菜单各行高度和列宽来自原版 UxTheme 的目标 DPI 测量，未接管时走经典布局和绘制。USER 合并列宽，按同一份布局定位窗口、绘制、查询矩形和跟踪输入。标题栏按窗口响应 `DWMWA_USE_IMMERSIVE_DARK_MODE`，与菜单配色独立。

[公共控件回归](../tests/guest/user_common.c)检查默认策略和应用显式选择，[主题回归](../tests/guest/user_theme.c)检查个性化设置、窗口间隔离和标题栏像素，并在取出 `WM_SYSCOLORCHANGE` 后、分发前检查进程策略和 TreeView 自定义颜色。分发后由原版窗口过程决定如何响应。

窗口[滚动条](../src/user/nt_controls.cpp)的非客户区点击先发送 `WM_SYSCOMMAND`，应用可拦截。原版 UxTheme 通过窗口主题数据和 COMCTL32 处理绘制、悬停和跟踪，未接管的命令走 USER32 经典回调。拖动滑块时，指针移出滚动条甚至远离到使滑块回弹，箭头仍保持可见；松手后按指针所在区域恢复悬停状态。Basic 和 Composited 的顶层标题栏仍由窗口装饰路径负责，不代表提供了完整 DWM。[滚动条回归](../tests/guest/user_scroll.c)检查双轴重入、滑块边缘、端点和跟踪期间的窗口 DC。

`GetScrollBarInfo` 返回屏幕坐标的滚动条矩形，滑块起止位置相对条首。窗口横纵轴的查询使用经典几何，主题绘制的最小滑块可能更长。独立 `ScrollBar` 控件的 `OBJID_CLIENT` 查询由 USER32 或控件自身处理。

经典打开、保存对话框的导航、刷新、图标排列和拖动由原版 Shell、公共控件和 OLE 处理。`FFlags` 只是普通注册表值；目录枚举不建立视图索引，`EndPaint` 不恢复图标位置。旧实例中的 `NtemuSnapToGrid`、`NtemuIconPositions` 和 `ShellIconLocations` 不再使用，也不主动删除。

[对话框回归](../tests/guest/user_file_dialog.c)对照同版本工具栏窗口过程取得的小图标尺寸，检查列表能取出 F2/F5、视图能自行处理 `LVN_BEGINDRAG`。这不验证现代文件对话框，也不保证快捷键最终生效、外部目录变动自动刷新或手动排列跨进程保存。[OLE 回归](../tests/guest/user_ole.c)检查目标注册、撤销、捕获及同线程 `DoDragDrop` 的接收、拒绝和取消；[宿主文件桥接](../src/user/shell_drop.cpp)是单独的[可选功能](desktop.md#输入与宿主数据共享)，不决定 Windows 窗口间的复制或移动。

**其次区分服务替代与没有实际效果的成功回复。** 缺少完整 Windows 启动环境时，独立宿主可以提供有限服务，但应明确其数据来源和不支持的操作。优先检查以下可观察差异：

- [控制台](../src/console/)使用镜像内的 `conhost.exe`。前台终端通过 ConPTY 传输 VT 字节流；独立控制台窗口使用 Win32 显示后端。隐藏控制台仍可通过 `CONIN$`、`CONOUT$` 操作。`guest.console_buffers` 检查活动屏幕切换、输入等待和大块读写；[伪终端回归](../tests/console_tty.py)分别检查传统控制台的可见区域和终端的尺寸、绘制、行编辑及控制事件。
- [CSR](services.md#csr启动期的另一条路径)由每个 Session 按需启动的[原生宿主](../src/host/csr_host.cpp)提供，使用真实 NT PID 和 LPC/ALPC 端口，不运行镜像内的 `csrss.exe`。启动期在应用进程构建激活上下文，显式 `CreateActCtxW` 由 CSR 构建；两条路径共用 [SxS 绑定与编码](../src/memory/sxs.cpp)，不替代 NTDLL 加载器。
- [网络](network.md)使用原版 Winsock 命名空间提供程序和 Dnscache。显式 PAC 由镜像内的 `pacjsworker.exe` 执行。SSPICLI 通过本地 RPC 向 Session 0 的原版 `lsass.exe` 查询 Schannel、WDigest 等安全包。
- [用户态服务](services.md)由 Session 0 的原版 `services.exe` 管理。端点映射、本地 COM 解析、自动代理、DNS 和 NSI 由原版 `svchost.exe` 加载服务 DLL；这些不是 ALPC 传输本身的功能。
- [USER 共享表](../src/server/user_table.cpp)的默认消息框按钮固定为中文；[硬错误](../src/executive/nt_hard_error.cpp)按选项预选回答，不代表加载了当前语言资源或发生过用户交互。

## 修改入口

- NT handler 放在所属的 `src/*/nt_*.cpp` 中，按导出名 `NTSYS(NtFoo)` 注册。SSN 从实际加载的 DLL 解析，不写死。按[系统调用](syscalls.md)定位具体实现与限制。
- [Windows ABI](../src/abi/)描述原版 DLL 可见的布局和回调，不是内部 RPC 格式。不要从 OS build 号推断所有 DLL 的修订版。
- 核心源文件由 [src/CMakeLists.txt](../src/CMakeLists.txt) 显式列出。[分层检查](../tests/check_layers.py)约束传递依赖：公共层仅依赖 `common`、`abi`、`wire`；client 不引用 server 私有实现；server 不依赖 `boot`、`client`、`runtime`。
