# 运行和检查 Windows 桌面程序

ntemu 把 Windows 顶层窗口分别显示在 Linux 桌面上，不创建容纳整个 NT 桌面的宿主窗口。子控件留在 Windows 窗口树内。可以使用经典对话框、菜单和快捷键、文本编辑、列表和树形控件等；这不等于完整的 Windows Shell、标准控件或 Direct3D 支持。

## 在当前桌面启动

从图形会话的终端运行，保留宿主的 `DISPLAY`、`WAYLAND_DISPLAY` 和 `XDG_RUNTIME_DIR`。下面每次使用独立临时实例，方便比较后端和外观：

```bash
build/ntemu run --ephemeral --root rootfs notepad.exe
NTEMU_DISPLAY=x11 NTEMU_X11_DPI=192 build/ntemu run --ephemeral --root rootfs notepad.exe
NTEMU_DISPLAY=wayland NTEMU_FRAME=composited build/ntemu run --ephemeral --root rootfs notepad.exe
```

共享桌面时，在手动启动 `ntemu-runtime --instance DIR` 前设置下文的环境变量，再用 `ntemu exec --instance DIR notepad.exe`。换构建、后端、DPI、主题或宿主集成开关时，先 `ntemu shutdown --instance DIR` 并等运行时退出。`exec --env` 不能重配显示宿主。

使用[命名配置](usage.md#命名配置)时，运行时会清除继承的 `NTEMU_*`。在 `[display]` 设置 `backend`、`headless_dpi`、`clipboard` 和 `host_drag`，在 `[desktop]` 设置 `theme`、`frame` 和 `color_mode`。例如 `clipboard = "bidirectional"` 同时打开两种后端的剪贴板。表外的调试开关请用 `run` 或手动实例模式。

| `NTEMU_DISPLAY` | 选择和限制 |
| --- | --- |
| `auto`（默认） | 有 `DISPLAY` 时先尝试 X11，再尝试原生 Wayland。两个显示变量都没有时不启动显示宿主。在 Wayland 桌面上也可能实际走 XWayland。 |
| `x11` | X11 或 XWayland。`NTEMU_X11_WINDOW_MODE=hybrid`（默认）让窗口管理器管理主窗与对话框，菜单、下拉列表和提示用 override-redirect。用 `managed` 或 `unmanaged` 强制切换；后者通常没有任务栏和 Alt+Tab 集成。 |
| `wayland` | 原生 Wayland。组合框下拉列表和文件对话框的“组织”等菜单随所属窗口定位，展开时不抢走键盘焦点。合成器决定顶层窗口位置，不能保证 Windows 屏幕坐标与实际全局位置一致。 |
| `headless` | 运行窗口逻辑和软件绘制，不连接宿主显示，不能手动操作窗口。 |

## 调整缩放和外观

- **X11/XWayland**：整个 X 屏幕共用 `Xft.dpi`，不按显示器分别缩放。后端监听 X 资源及 RandR 输出变化。`NTEMU_X11_DPI=192` 固定为 200%；若合成器已放大，可用 `96` 避免重复缩放。不要用显示器物理 DPI 推算桌面比例。
- **原生 Wayland**：Per-Monitor 感知窗口跨输出时可收到 `WM_DPICHANGED`，应用决定是否采纳建议矩形。支持 viewporter 时按窗口 DPI 提交缓冲区。窗口尺寸换算为整数逻辑单位时，取整余量在右边框和下边框内侧消化，避免加粗描边。检查点击偏移时要区分窗口逻辑尺寸与缓冲区像素。
- **鼠标光标**：应用可通过 `SetCursor`、`WM_SETCURSOR` 或窗口类选择光标。X11 和原生 Wayland 的系统光标跟随宿主主题；Wayland 优先使用 `cursor-shape-v1`，回退时可用 `XCURSOR_THEME` 和 `XCURSOR_SIZE` 指定主题和逻辑大小。自定义光标支持最大 512×512 的彩色、透明和单色位图，保留应用指定的热点。宿主光标无法反转下方画面，单色反色像素显示为白色。
- **应用兼容性**：通过清单或 API 声明 DPI 感知的应用可按目标 DPI 绘制；未声明的窗口按 96 DPI 绘制后放大。可用 `NTEMU_DPI_MODE=legacy` 强制按 96 DPI 绘制作对照。显式 `NTEMU_DISPLAY=headless` 时可设 `NTEMU_HEADLESS_DPI=192`，在 1920×1080 虚拟屏幕测试（可设 96–480）。
- **控制台窗口**：右键标题栏或按 Alt+Space。“默认值”用于新开的控制台，不改变当前窗口；“属性”中的窗口大小、颜色等设置会应用到当前窗口，并按原始启动标题保存。同一实例中再次使用该标题时，单独保存的设置优先于默认值。旧安装请重新运行 `scripts/extract_rootfs.py` 并使用新实例，以补齐设置对话框、中文资源和等宽字体。
- **文件对话框**：更新提取清单后，重新运行 `scripts/extract_rootfs.py` 并使用新实例。简体中文记事本的现代“打开”和“另存为”窗口支持切换目录、打开和另存文本、查看 BMP、JPEG、PNG 缩略图及详细信息，按 Esc 取消。文件右键菜单可重命名、查看属性、复制及确认删除，在目录空白处右键可粘贴。带钩子的 `GetOpenFileNameW` / `GetSaveFileNameW` 仍可使用经典界面，其高 DPI 工具栏图标可能很小。
- **目录自动刷新**：现代“打开”对话框会跟踪当前本地目录的文件新增、重命名和删除，包括宿主对同一实例目录的操作。通知异步到达，无需按 F5；新文件仍须符合当前文件类型筛选条件。修改安装模板不会更新已创建的实例。
- **搜索与筛选**：现代对话框默认按文件类型筛选。要查看图片，请先选“所有文件”。右上角搜索框支持当前目录的文件名搜索；未运行索引服务时会提示搜索较慢，首次查询还需生成用户的查询缓存。
- **重开窗口**：保存尺寸由应用负责。按 96 DPI 逻辑坐标保存的窗口，在 192 DPI 下重开时宽高像素数会翻倍；按设备像素原样保存的窗口则可能保持相同像素数。比较时固定 `run --instance DIR`，正常关闭程序，等命令返回再用目标 DPI 启动。不要把这种跨进程恢复与同一个窗口最大化后的还原混淆。
- **主题**：新实例默认使用原版 Themes 和 UXInit 管理的 Aero 控件及 Basic 窗口装饰。旧安装需重新提取 Windows 文件并创建新实例。需要经典模式时[禁用 Themes 服务](services.md)并重启实例。`NTEMU_FRAME=composited` 可用 Win11 风格细边框、圆角和标题栏，透明边缘仍可拖动缩放。X11 缺少合成器时回退 Basic；高对比度或主题失效时窗口装饰回退经典。高对比度不卸载视觉样式，客户端是否使用主题由原版 UxTheme 决定。应用可用 `DWMWA_USE_IMMERSIVE_DARK_MODE` 为单个窗口启用跟随配色的标题栏，不代表完整 DWM 支持。
- **配色**：`NTEMU_COLOR_MODE=light|dark|high-contrast` 覆盖会话启动时的配色，不写回注册表。普通深色偏好不反转传统系统颜色，也不强制应用、菜单或标题栏变暗。原版 UxTheme 仍从当前用户的 `AppsUseLightTheme` 读取应用偏好。单设配色或边框不会启用主题。
- **公共控件版本**：由应用或 DLL 的程序集清单选择，与 Themes 的启动类型无关。同一进程可以同时使用传统控件和 v6 控件。需要匹配的 amd64 程序集及其清单；只复制 `System32` 下的 DLL 不够。

## 输入与宿主数据共享

Windows API 枚举美式布局 `00000409`，实际按键转换使用宿主 XKB，不修改 Linux 键盘设置。输入法沿用宿主配置，选词后将提交文本送到 guest 焦点窗口，不切换 Windows HKL。

| 功能（默认关闭） | X11/XWayland | 原生 Wayland |
| --- | --- | --- |
| 宿主输入法 | `NTEMU_X11_XIM=1`，构建时需 `xcb-imdkit` | `NTEMU_WAYLAND_IME=1`，需 text-input-v3 |
| 双向文本剪贴板 | `NTEMU_X11_CLIPBOARD=1` | `NTEMU_WAYLAND_CLIPBOARD=1`，需键盘焦点，复制还需有效输入序列号 |
| 宿主文件拖放 | `NTEMU_HOST_DRAG=1` | `NTEMU_HOST_DRAG=1` |

**只对可信应用开启共享。** 默认剪贴板只在同一模拟会话的 Windows 进程间共享。启用宿主桥接后，guest 可读取和替换宿主 Unicode 文本，含终止符最多 29,500 个 UTF-16 码元。

文件拖放独立于文本剪贴板，启动 server 和 Windows 应用前都要设置。经典和现代文件对话框均可从原版 Shell 视图的选择取得 `CF_HDROP` 拖出文件，宿主应用会得到真实路径，包括 rootfs 内的路径。拖入只交给已注册的 Windows OLE 目标，由目标决定是否接收。可在现代“打开”对话框的目录空白处放下文件，核对目录中的副本。仅协商复制本地普通文件，不包括目录和虚拟文件。`text/uri-list` 编码后合计最多 1024 字节，每条路径须短于 260 个 UTF-16 码元。

Windows 窗口内和窗口之间的拖放不需要开启宿主共享。在经典“打开”对话框中选择“中等图标”，将文件拖到同一列表的空白处，拖影应跟随指针，松开后由 Shell 视图决定图标位置。验证跨窗口拖放时分别检查目标拒绝、取消和实际落盘结果，不要用光标形状或宿主传输成功代替 OLE 验收。

## 按验证目标选择测试

以下命令从仓库根目录运行，测试构建统一用 `build-extra`。构建、专项启用和 CTest 选择见[测试指南](testing.md)。`desktop` 和 `wayland` 是不同专项；显示测试还需要构建对应后端。直接运行 Python 脚本时显式指定构建目录。

### 无显示：检查 Windows 行为和启动差异

```bash
ctest --test-dir build-extra -R '^guest[.]user_(seamless|dialog|menu|common6|blit|glyph|dpi_pmv2)$' --output-on-failure
ctest --test-dir build-extra -L '^gui-baseline$' -V
```

第一组分别检查窗口消息、对话框、菜单、公共控件、位图、字形和 DPI 行为。`desktop` 专项还可按标签选 `user-dlu`（多档 DPI 的对话框单位）、`user-theme`、`menu-audit`、`user-font-host`。软件 GDI 像素回读可以定位绘制问题，但不能验证宿主最终画面。字形使用 DirectWrite 灰度或单色覆盖，不是 RGB ClearType。

`gui-baseline` 用独立实例查询系统类并观察 winver、记事本、字符映射表和注册表编辑器；有 Windows CMake 3.31.8 时还观察 cmake-gui。每个应用最多观察约 3 秒。查看 `build-extra/gui-baseline/` 中的 `summary.json`、标准输出和调用日志。通过只说明诊断完成且必需样本齐全；退出、超时或首次未实现调用都不足以判断应用是否可用。

### 隔离显示：检查宿主协议、几何和像素

Xvfb 是独立的 X 服务器，Sway headless 是独立的 Wayland 合成器；两者都实际运行显示后端，**不是** `NTEMU_DISPLAY=headless`。

```bash
cmake --build build-extra --target guest_user_seamless
NTEMU_BUILD_DIR=build-extra xvfb-run -a python3 tests/gui_baseline.py --display x11 --control
ctest --test-dir build-extra -L '^wayland-dpi$' --output-on-failure
```

- X11 对照探针显示约 3 秒，未观察到对照窗口映射则失败。`mapped` 统计映射事件；`presented` 统计收到非跳过 Present 完成事件的窗口数（需 XCB Present）。二者都不证明内容正确。用 `tests/resize_x11.py` 检查缩放时只在 Xvfb 内运行；无合成器可选 `--fallback`，检查合成外观需另启合成器。
- `wayland` 专项需要 Sway 和 `swaymsg`。`wayland-dpi` 包括双屏切换和缩放探针，检查 96 → 192 → 144 → 96 DPI 下的消息顺序、逻辑尺寸、缓冲区和点击坐标。不能据此判定实体多屏体验。

### 实际桌面：检查操作结果

在实际桌面的终端运行，不要套短超时。可将 `x11` 换成 `wayland` 分别检查：

```bash
NTEMU_DISPLAY=x11 build-extra/ntemu run --ephemeral --root rootfs build-extra/tests/user_seamless.exe --interactive
```

1. 确认主窗与工具窗独立显示，子色块留在主窗内。单击色块、按普通键，确认重绘和焦点正确。
2. 拖动边缘改变尺寸，再最大化、还原，比较还原矩形。连续拖动时观察中间帧是否闪白、残留或错位；在不同缩放下复查边缘和子控件命中。
3. 按 Esc 退出。不带 `--interactive` 时探针自行投递输入并结束；`user_seamless ok` 不证明无闪烁。

在 `--interactive` 后加 `--animated-cursor`，将鼠标停在子色块内，检查 `.ani` 光标是否按不同帧时长循环，十字热点保持不动。按住左键隐藏，松开切换为系统等待光标，再单击恢复动画。移出色块后应恢复箭头或边框缩放光标。用 `--bitmap-cursors` 对照静态彩色和单色光标。

以下脚本自行创建实例，固定使用 X11/XWayland，不会因外部设置 `NTEMU_DISPLAY=wayland` 而改测原生 Wayland。逐个运行：

```bash
NTEMU_BUILD_DIR=build-extra python3 tests/notepad_gui.py
NTEMU_BUILD_DIR=build-extra python3 tests/cmake_gui.py
```

- **记事本**：Ctrl+A，输入 `desktop`，Ctrl+S，关闭。脚本检查文件并用另一实例重开；目视确认后不编辑直接关闭。文件保留在 `build-extra/notepad-*/`。
- **CMake GUI**：准备 `.work/cmake-3.31.8-windows-x86_64/bin/` 下的 `cmake.exe`、`cmake-gui.exe` 和 `.work/ninja/ninja.exe`。脚本先初始化无编译器项目。搜索 `show`，勾选 `SHOW_DETAILS`，依次点 Configure、Generate，再关闭。脚本核对阶段输出和 `build.ninja` 中的 `desktop_result` 目标，项目保留在 `build-extra/gui-*/`。

### 单独检查绘制

两种探针都需要显式构建，不能用默认回归代替：

```bash
cmake --build build-extra --target engcopybits gui_digits
build-extra/engcopybits --local
build-extra/ntemu run --ephemeral --root rootfs build-extra/gui_digits.exe
```

`engcopybits` 在宿主侧检查光栅操作的真值表，不需要显示。`gui_digits.exe` 用于观察数字字形、右对齐和裁剪；检查时记录字体、DPI 和实际画面。

## 定位显示问题

- **看不到窗口**：先查实际 server 的环境和 `ntemu` 同目录下的 `ntdisplay`。在真实 X 桌面直接运行上面的 `gui_baseline.py --display x11 --control`（去掉 `xvfb-run -a`）。用 `xprop -root _NET_CLIENT_LIST` 找托管窗口，再按 XID 查 `_NET_WM_NAME`、`WM_CLASS`、`WM_TRANSIENT_FOR` 和 `_NET_WM_STATE`。`_NET_WM_PID` 指向显示宿主，不是 guest；菜单可能不在托管列表中。
- **有窗口但不响应或空白**：用 `ntemu exec --log 2 --trace gui.log notepad.exe` 跟踪默认配置下的程序，按 HWND 对照取消息、窗口过程、`WM_NCPAINT`、`WM_PAINT` 和 `BeginPaint`/`EndPaint`。USER32/GDI32 有用户态快路径，缺少某条系统调用不代表没有调用对应 API。
- **原生 Wayland 协议**：在终端运行 `NTEMU_DISPLAY=wayland WAYLAND_DEBUG=client build/ntemu run --ephemeral --root rootfs notepad.exe`。检查 `ack_configure`、`attach`、`damage`、`commit` 和缓冲区释放。
- **缩放闪烁或卡顿**：分开记录 guest 绘制、宿主提交和实际完成。X11 有 Present 时按完成事件调度，不假定固定 60 Hz；排除跳过帧后比较完成时间与帧序号。XWayland 完成事件不等于物理扫描输出，仍需实际拖动观察。
