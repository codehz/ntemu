# Windows 桌面程序路线图

目标是在 Linux 上运行未经修改的 x64 Windows 桌面程序。保留微软 DLL 的窗口过程、控件逻辑和资源格式，补齐它们依赖的 NT / Win32k 语义。按用户能完成的任务验收，不以进程存活、窗口映射或系统调用数量代替交互结果。

**维护约定：** 后续桌面开发在同一变更中同步本文的阶段状态、验收证据和缺口。保留原编号，提前实现的能力归到对应验收项；区分 headless、宿主显示实测和人工验收。阶段完成不等于覆盖全部 API。

## 基础与约束

- P1–P6：会话、命名空间、窗口站、桌面、USER 对象、消息队列及基础绘制。跨进程共享状态归 server 管理。
- P7–P8：参考 RAIL 解耦桌面与宿主显示。顶层窗口独立投影，不创建承载整个 NT 桌面的宿主窗口。子控件保留在 NT 窗口树。XWayland 支持 DPI、输入和窗口管理，按 Present 完成事件调度，不固定刷新率。
- P9 使用真实 rootfs、专项 guest 和原版应用交叉验证。`make gui-baseline` 用于定位启动差异；窗口可见、像素呈现和业务成功分别判断。
- 独立 headless 差分：`make build/engcopybits` 后用 `build/engcopybits --local` 穷举 ROP4 真值表；传入可信的 26100.9444 `win32kfull.sys` 路径则另测 32bpp 复制、重叠、行填充，并用 `EngBitBlt` 分别对照纯色和偏移图案画刷的 256 种 ROP3 与 65,280 种不同前背景组合。仅工具加载 SYS，不代表窗口显示验收。
- 同一探针逐像素检查 `EngTransparentBlt` 色键、`EngAlphaBlend` 预乘合成、`EngGradientFill` 水平矩形渐变和 `EngStretchBlt` 2 倍放大，覆盖目标区域外和行尾保护像素。
- 原生裁剪实验：向 `EngCopyBits` 和 `EngBitBlt` 传入矩形或含水平、垂直空隙的多带区域，核对复制与 XOR。另测带行填充的 24bpp 复制、垂直渐变、非整数放缩和双线程独立位图；不等同于共享 DC 并发或完整 Region 管理。
- 32bpp guest 光栅操作：`user_blit` 回读底向上 DIB 图案快照、画刷原点、MERGECOPY、掩码 XOR/PATCOPY 和重叠 XOR；`user_gdi` 覆盖单色图案反色。差分覆盖像素算法，不等同于穷举所有 guest DC、裁剪和位深组合。另测原生水平镜像 2 倍放大。
- 原生 ABI 探针：`XLATEOBJ_cGetPalette` 分别读取 RGB565 源和 RGB888 目标掩码；`CLIPOBJ` 四方向分批枚举同一区域，并按原图核对四方向裁剪重叠复制。
- `EngCopyBits` 与 guest 共用的 DIB 转换算法逐字节对照：RGB565、RGB555、BGR24 与 XRGB8888 双向转换，1/4/8bpp 按颜色表展开，覆盖非对齐起点和行填充。`user_blit` 回读单色自定义表、16 位 BI_RGB 和 BI_BITFIELDS 输入及 555 输出；可映射的 DIB section 仍限 32bpp。
- 量化：以 12 组含重复色、等距色和随机色的调色板逐项对照原生 32³ 逆表与索引输出。`user_blit` 验证 `GetDIBits` 的 8 位回读；返回固定 3:3:2 颜色表，并非 Windows 系统调色板。
- `EngStretchBlt` 模式 3：横纵尺寸 1–256、镜像和裁剪逐像素对照；`user_blit` 检查缩小、镜像和负步长多段裁剪自复制。未覆盖 HALFTONE。
- `user_blit` 检查 XRGB 色键与混合高字节；`user_gradient` 回读正反顶点、裁剪、横纵矩形渐变。另与原生引擎对照常量和预乘 Alpha、低位非零的 COLOR16 渐变。不支持三角网格渐变。
- `EngLineTo` 与 `EngStrokePath` 的 560 条整数线段对照显示 Cairo 有 288 条不同；非旋转单像素实线改用独立算法，`user_gdi` 检查半像素取舍和终点排除。`EngFillPath` 矩形与 Cairo 一致，三角形相差 8 像素；仍保留 Cairo 的复杂几何绘制，未覆盖曲线、宽笔及任意多边形。

**P8 窗口状态与显示**：窗口位置、样式、父子关系和显隐提交后再协调输入、旧区域重绘和宿主窗口。焦点和激活窗口按同一桌面一次读取。宿主窗口身份、配置修订和像素缓冲代次仍分别管理。

Headless：`user_position`、`user_paint`、`user_dialog`、`user_queue`、`user_seamless`、`user_shape`、`user_dpi`、`user_dpi_pmv2` 通过。Xvfb `resize_x11.py` 检查 96、144、192、288 DPI 预览和最终帧；隔离 Sway `make wayland-dpi` 检查跨屏 DPI、点击和悬停。未做实体桌面人工验收。

## 已建立的能力

| 阶段 | 已验证范围 |
|---|---|
| P9.0 | rootfs、系统类和真实 PE 启动基线 |
| P9.1 | USER32 系统类、FNID、共享 ABI、部分 WinSxS 激活 |
| P9.2 | 消息过滤、计时器、回调重入、基础 US 键盘布局 |
| P9.3 | 系统颜色与指标、光标、图标、字体度量及 DIB 基础 |
| P9.4 | DC、裁剪与保存恢复、位图混合、字体与字形；CMake GUI Configure / Generate |
| P9.5 | 提前接入对话框、原版 Edit、焦点、guest 间剪贴板和菜单；记事本保存与重开。已修复弹出菜单重复绘制、级联菜单丢失父窗 |
| P9.6 | Static、Button、复选框和单选组的显示、点击、通知与子类化；`user_controls`、`user_position` |

P9.4 字体基线：默认 rootfs 包含 Segoe UI 常规、粗体、中文和符号字体及 `TextShaping.dll`。`user_font`、`user_enumfont`、`user_glyph` 和原生控件测试在 headless 下运行，不替代桌面应用的视觉验收。

GDI 文字使用 rootfs 中的原版 `DWrite.dll`。同一 `NTEMU_SERVER` 下的应用按需共享一个字体宿主；不同 server 独立。`make user-font-host` 在 headless 下检查并发绘制、客户端退出、宿主异常退出后沿用已选字体及空闲回收。中断时正在执行的请求可能失败，下次使用时重新连接。

`dwrite` 覆盖字体文件、系统字体集合、五档字号的 GDI 兼容度量与灰度字形，`user_glyph` 区分主字体缺字与实际绘制回退。普通文字在水平和垂直方向均使用灰度抗锯齿，保留 GDI 字宽和对齐；不启用 ClearType 子像素混合。`user_glyph` 检查微软雅黑 UI 的 H 横竖笔画边缘，单色位图和指定不抗锯齿的文字保留二值覆盖。

同一会话中的窗口可复用已绘制的文字。`user_glyph` 检查跨批次的中英文、代理对、逐字纵横间距、右对齐及旋转后的字形增量；`make user-font-host` 对照不同进程在缓存回收前后的字形像素。`python3 tests/user_font_host.py --bench build/ntemu` 可测首次及跨进程重绘 256 个汉字的耗时。

DirectWrite 切换后，Xvfb 启用主题检查 192 DPI 中文注册表编辑器路径栏和列表、96 DPI 记事本菜单与状态栏、CMake GUI 的 Qt 控件和 `gui_digits` 四列数字。数字 0–9 结尾的 `00:00:00` 在 96 DPI 的测量和布局宽度均为 42 像素。未作实体桌面人工验收。

## M1：基础桌面交互

### P9.7 对话框与模态交互（基础交互通过，视觉验收未完成）

| 项目 | 验收条件 |
|---|---|
| a 基线 | 对照 `user_dialog`、原版 MessageBox 和 Winver，区分创建、绘制、输入与退出 |
| b 对话框过程 | 标准与扩展模板、WM_INITDIALOG、DLGPROC 数据、EndDialog 返回值 |
| c 键盘导航 | Tab / Shift+Tab、方向键、默认按钮、Enter / Esc 和焦点变化 |
| d 控件 | 按 ID 查询、单选分组、命令来源及通知 |
| e 模态 | 禁用 owner 期间阻止输入，嵌套退出逐层恢复启用、激活与焦点，不误启用已禁用窗口 |
| f 应用 | MessageBox 鼠标及键盘选择返回正确结果；Winver 内容完整且能正常关闭 |

`user_dialog` 在 headless 下覆盖标准及扩展模板、默认按钮、Tab / Shift+Tab、方向键切换单选按钮、两层模态焦点与激活恢复、释放捕获和已禁用 owner。原版 `MessageBoxW(MB_OKCANCEL)` 通过 Enter、Esc 和投递鼠标按下/释放分别返回 IDOK、IDCANCEL、IDOK。默认按钮文字按当前中文环境提供，其他语言未验收。

原版 `winver.exe` 在 Xvfb 中显示镜像自带的 Windows 横幅、产品名称、版本及 OS 内部版本号、版权、许可链接和确定按钮，点击确定后退出码为 0。静态文本和链接使用对话框底色，控件可由同线程父窗口指定颜色。`user_branding` 在 headless 下检查本地化产品名、版权和横幅的透明背景与前景。实际 XWayland 高 DPI 尚未验收。

### P9.8 输入、插入光标与剪贴板（Xvfb、原生 Wayland 与 XWayland 基础交互通过）

Windows 仍枚举单一美式 HKL；扫描码、左右修饰键、字符转换和键盘状态由 `user_layout` 验证。宿主按键使用 XKB，支持死键组合与按住重复。`user_shortcut` 覆盖插入光标位置、显隐、替换、闪烁间隔及 guest 跨进程剪贴板；`user_dialog`、`user_queue` 回归通过。

**Xvfb 自动验收**：原版记事本在 `us(intl)` 下用右 Shift、锐音死键和长按 b 输入并保存 `Aébbbbbbb`。逐帧比较显示 1×23 插入光标随输入移动，失焦停止闪烁，重新激活后恢复。开启 `NTEMU_X11_CLIPBOARD=1` 后，从宿主粘贴 `中文🌐 abc` 一次只插入一份；追加 X、全选复制，宿主回读与保存的 UTF-8 文件一致。宿主替换剪贴板后，鼠标拖选再复制也得到 `中文🌐 abcX`，关闭退出码为 0。

**原生 Wayland 实测**：在 KDE Wayland 开启 `NTEMU_WAYLAND_CLIPBOARD=1`，记事本粘贴宿主文本 `Wayland 中文🌐` 并保存，追加小写 x 后全选复制。宿主回读与 UTF-8 文件一致。

**宿主输入法实测**：沿用设备已有的 Fcitx5 `wowtype`，不修改系统配置。原生 Wayland（`NTEMU_WAYLAND_IME=1`）和 XWayland（`NTEMU_X11_XIM=1`）均在原版记事本中输入 `nihao`，空格选词后保存的内容恰为 `你好`。仅接收宿主提交的文字，不覆盖 guest 内联预编辑、上下文删除或 Windows IMM/TSF。

**实际 XWayland 验收**：KDE 3840×2160、200% 缩放，Xft.dpi 为 192。输入 `你好` 后粘贴 `XWayland 中文🌐`，保存及全选复制均得到 `你好XWayland 中文🌐`。用鼠标拖选开头两个汉字，画面高亮和宿主回读均为 `你好`。点击关闭后退出码为 0。地球符号显示为缺字方框，文本数据未丢失。

两种后端的宿主共享均默认关闭，仅共享 Unicode 文本，含终止符最多 29,500 个 UTF-16 码元。自定义位图插入光标、分数缩放、多显示器及用户人工视觉体验未验收。

### P9.9 编辑与选择控件（基础交互通过）

`user_controls` 在原版 Edit 上覆盖鼠标定位、多行换行、撤销和只读，使用 66,000 个 UTF-16 码元验证跨 64K 的选区及滚动到末行。原版 ListBox 覆盖单选、多选，以及程序设置不通知、鼠标选择发送 `LBN_SELCHANGE` 的区别。

多行 Edit 按当前字体的左右悬伸量自动留白。中文字体可按本地化族名选择。`user_font` 对照 Win11 的字宽与字高，`user_common6 --edit` 在 headless 下检查换字体和显式调整边距后的格式矩形、字符定位与插入光标。原生 32 像素 em 的微软雅黑字高 41 像素、左侧留白 5 像素；其他字体和字号不使用固定缩进。

实际 XWayland 200% 缩放下，`user_controls --preview` 显示多选列表的两行同时高亮。选择操作由 guest 发送鼠标消息，未做宿主手动拖选验收。

`user_controls` 还验证 ListBox 子类转发、Owner Draw 测量和两项像素回读，以及在 `LBN_SELCHANGE` 内销毁控件时 `WM_DESTROY`、`WM_NCDESTROY` 的顺序。

`user_scroll` 覆盖负下限、页大小与位置钳制、横纵拖动、捕获和释放、跟踪位置、键盘和双轴滚轮。`user_combo` 验证可编辑组合框的文本、选择同步、下拉、方向键确认和关闭通知。两者的 `--interactive` 模式可在实际桌面复验：拖动滑块并滚轮，或编辑后展开列表选 Beta，按 Esc 结束。默认提取 Marlett 字体用于控件箭头。

实际 KDE XWayland 200% 缩放验收：横纵滑块拖动和滚轮均改变位置，组合框鼠标选项后下拉列表关闭并更新编辑框。未将这些结果外推到所有主题和 DPI。

## M2：经典桌面应用

### P9.10 菜单与快捷键（基础交互通过）

`user_menu` 覆盖 400 ms 悬停展开、跨层移动、Alt/F10、方向键、助记键和逐层退出。验证菜单初始化时增项、勾选与禁用，进入、初始化、选择、关闭和退出通知，右键、Apps 与 Shift+F10 上下文菜单，以及捕获被其他窗口接管后取消跟踪。`user_shortcut` 验证嵌套菜单与快捷键联动，包括初始化回调禁用命令、禁用上级和移除菜单项。

按命令插入菜单项时，若找不到指定命令，新项追加到当前菜单末尾。原版注册表编辑器的“收藏夹”可列出并打开已收藏的项。`user_menu` 覆盖初始化时动态插入与选择、已有子菜单命令前插入，以及缺失命令不能按位置删除。

X11/XWayland 和原生 Wayland 下，菜单所属窗口失焦时取消整条菜单链，释放鼠标捕获。Wayland 合成器关闭菜单弹窗时也退出跟踪。`user_menu` 覆盖菜单打开后取消窗口激活、释放捕获及销毁弹窗；该用例不代替宿主桌面的跨程序切换验收。

菜单展开时单击菜单外的子控件或标题栏按钮，同一次点击即可退出菜单并操作目标。`user_menu` 检查 F10 菜单栏模式下按下与释放的顺序和关闭命令；`tests/menu_x11.py` 在 Xvfb 96/192 DPI 下检查下拉菜单、右键菜单外的子窗口点击和单击关闭。不代表跨宿主应用或实体桌面人工验收。

实际 KDE XWayland 200% 缩放下，`user_menu --interactive` 悬停 Edit → Zoom 后父菜单保持可见，空闲观察 12 秒显示宿主 PID 未变，跨层点击执行 In。F10 展开后可见勾选和灰色菜单项，方向键、Alt+E 和右键菜单均能执行命令，探针正常退出。

`make check` 的 `menu_position` 使用 144/192 DPI 双屏逻辑矩形，覆盖负坐标、工作区边界、屏幕接缝、对齐和子菜单反向展开。此为定位算法回归，不代表实际多屏、分数缩放或用户人工视觉验收。

经典菜单栏和弹窗共用系统菜单字体、颜色与文字度量，快捷键靠右排列，键盘导航显示助记键，分隔线不再占整行。`user_menu` 覆盖中文与窄字符宽度、`&` 转义、分隔线和级联边界命中。Xvfb 96/192 DPI 下原版中文注册表编辑器、记事本均注册 LPK（`0x0f`），F10、Down 展开菜单；已检查截图。未启用 UxTheme 菜单样式，尚未做本轮真实桌面人工验收。

菜单栏、弹出菜单按目标 DPI 的中文系统菜单字体单元高度垂直居中，中文标题与快捷键共用基线。主题菜单项不含底部的额外分隔行，客户区起点不变。`user_menu --pixels` 在 headless 192 DPI 下检查菜单项矩形、底部两行和文字纵向位置；`--pixels-dark` 检查暗色分隔行。此项不代替实体桌面人工验收。

Xvfb 合成窗口下检查了 96、192 DPI 原版中文记事本的空白文档和输入后的起笔位置。192 DPI 下菜单底部有两行不同的浅灰色，空文档光标从客户区左侧第 5 像素偏移处开始，高 41 像素。

经典平面弹窗四周保留 1 个逻辑像素的轮廓和 2 个像素的菜单底色。高亮和点击范围不含边框，级联首行与父菜单触发行对齐。`user_menu` 检查首尾项与窗口边界、跨框悬停及子菜单定位。

### P9.11 经典记事本（编辑与文件往返通过）

使用默认提取的原版记事本和 Windows 文件对话框，不使用宿主文件选择器。Xvfb 从空白输入英文、粘贴中文，验证全选、复制、粘贴和撤销；转到第 3 行插入 `x`，查找 `def` 并替换为 `yes`。另存至 Documents，关闭后用新实例的“文件 → 打开”进入该目录，输入不含扩展名的文件名，默认文本过滤器补齐 `.txt`。回读 `abc中文`、`yes`、`xg` 三行，与磁盘 UTF-8（无 BOM、CRLF）一致。修改后 Alt+F4 出现未保存提示，Esc 保留改动。

**文件 → 新窗口**：新实例不再自动打开终端或继承控制台。`console` 用同一份程序分别链接图形和控制台子系统，覆盖默认启动、新建及隐藏控制台请求、显式附加和管道重定向。

KDE XWayland 200% 缩放下，从菜单打开上述文件，追加 `q`，同一进程再次调出“另存为”保存副本并正常退出。已验证文件名输入和确认路径；目录列表及部分工具栏、组合框初始绘制仍有空白或黑块，未验收鼠标浏览全部 Shell 命名空间、独立 IFileDialog 客户端或用户人工视觉体验。

字体入口可显示字体、样式、字号和预览；打印入口仍报错，未发送打印任务。`user_control`、`user_combo`、`user_position`、`user_paint`、`user_shortcut` 分别覆盖文件行定位、组合框几何、延迟布局、重叠与零尺寸窗口绘制、跨进程文本格式转换。

**状态栏**：中文系统使用微软雅黑 UI，末段延伸至调整手柄，不额外画竖线。原版记事本通过光标位置通知更新行列号。`user_metrics` 检查字体和区域标志，`user_shortcut` 在 headless 下检查隐藏光标移动、相同位置去重、线程与进程过滤、跨线程通知和回调内注销。Xvfb 合成窗口在 96、192 DPI 下检查多行输入、键盘定位和鼠标点击后的状态栏；不含实体桌面人工验收或进程内 DLL 钩子。

## M3：通用桌面应用

### P9.12 公共控件（基础交互与 Regedit 键值往返通过）

`user_common`、`user_common6` 在 Xvfb 分别验证默认 COMCTL32 v5 和嵌入清单激活的 WinSxS v6，检查 DLL 主版本、类初始化与创建、ImageList 增删、TreeView 展开和 Unicode 选择通知、ListView/Header 列宽与行选择。两版还覆盖 Toolbar 按钮状态、StatusBar 分区文本、Tooltip 文本更新、TabControl 选择、ProgressBar 与 TrackBar 范围，以及无活动主题时的系统颜色回退。

**截断文本提示**：`user_common6` 在 headless 下检查原版 TreeView 和 ListView 的截断标签。`user_timer` 和 `user_paint` 覆盖计时器和重绘消息的屏幕坐标，`user_dialog` 和 `user_shape` 覆盖模态切换时的前台窗口和窗口移动后的区域回读。Xvfb 与 Sway headless（96 DPI）下用原版 Regedit 验证：移入截断的键名或值名显示完整文字，停留和行内微移时保持显示，移出收起，再移入仍可见。未作实体桌面人工验收。

**Xvfb**：在独立 rootfs 副本清除旧的 Regedit 布局，预置 `HKCU\P912Test` 下的 `Marker` 字符串。原版 Regedit 展开当前用户树、切换键并刷新列表，拖动首列加宽 54 像素，在“编辑字符串”中将 `start` 改为 `xvfb912`。退出后独立 guest 回读一致，重开恢复窗口大小、列宽和选中项。`user_position`、`user_paint`、`user_glyph` 回归覆盖窗口布局、滚动重绘、DC 所属窗口和字形映射。

**实际 KDE XWayland（3840×2160，200%）**：折叠再展开当前用户树，在 Control Panel 与测试键间切换，拖宽首列，打开属性并改为 `desk912`。点击确定后列表同步，关闭退出码为 0，独立 guest 回读一致。

Xvfb 和实际 KDE XWayland 200% 缩放下，Regedit 地址栏、树和列表恢复经典凹边，窗格之间显示系统底色，不再有连续黑带。`user_gdi` 回读边框两侧颜色，验证重绘不覆盖客户区内容。

带标题栏的可调整大小主窗口恢复旧布局时，若保存的外框容不下客户区，则使用默认尺寸，无需删除 Regedit 的 `View`。`user_position` 覆盖极小初始窗口、零尺寸恢复和正常布局保留。

Regedit 可从旧布局的窄树窗格拖动分隔条，拖动时显示可擦除的预览线，松开后按新宽度重绘，并清除原列表表头在分隔条处的残影。`user_queue` 验证消息排队后鼠标移动不改变原坐标，`user_gdi` 验证图案反色两次还原原像素。

Regedit 左树的计算机、文件夹和右侧列表的字符串、数值图标使用 Windows 原版资源。旧 rootfs 除 `SystemResources/imageres.dll.mun` 外还需补齐 `System32/imageres.dll`。`user_icons` 覆盖彩色图标创建、位图副本释放、缩放绘制和重复销毁，`user_blit` 覆盖 4 位和 8 位调色板位图。Xvfb 与 KDE XWayland 检查两侧图标，未逐项人工验收所有值类型。

32 位图标的半透明边缘按覆盖率与背景混合，避免浅色背景上出现粉绿杂边。`user_icons` 无头回读白底上的透明、半透明像素，并检查单独绘制图像时保留原始颜色。

**UxTheme 首个里程碑（独立会话、离屏按钮）**：默认使用经典模式。运行 `NTEMU_THEME=1 build/ntemu notepad.exe` 即可启用内置主题发布者，无需另启程序。开关只在新建 server 时读取，同一 `NTEMU_SERVER` 的所有应用共享设置；要并行比较两种模式，请指定不同的 socket 路径。只有交互应用首次请求 USER 共享映射时才等待主题就绪，普通 CLI 不等待，加载失败或超时（15 秒）则继续使用经典模式。发布者不阻止 server 空闲退出。

**P6 宿主控制面**：系统服务、PE 服务、字体、主题和显示宿主统一管理生命周期，保留各自的通信与恢复策略。Headless 下暂停主题发布者，`hello.exe` 仍输出 `hello world`；终止发布者后，等待中的 `user_theme.exe --classic` 正常回退。`host_lifecycle`、`service_pe`、`user-theme`、`user-font-host`、`server_orphan` 通过。此项不涵盖宿主显示后端和实体桌面人工验收。

`make user-theme` 使用同镜像 x64 UxTheme 10.0.26100.9444、Aero 和中文 MUI；旧 rootfs 需要重新提取主题资源。离屏测试覆盖默认经典模式、首个应用自动启用、两个 v6 客户端同时打开 BUTTON、读取背景类型与文字色、绘制普通、悬停、按下、禁用和默认按钮，以及最后一个应用退出后的自动清理。

96 DPI、80×24、32 位自顶向下 DIB，底色 `0xffd0d0d0`。Windows 26300.10251 的 SSH 会话没有活动主题；对照值来自在 Windows GDI 回放原版 DLL 生成的五条绘制流及源位图，不是 Windows 交互会话的独立 UxTheme 截图。Xvfb 使用 `NTEMU_DISPLAY=x11 xvfb-run -a make user-theme`，仍然回读离屏像素，不代表宿主可见窗口或人工视觉验收。尚未覆盖运行中应用热切换、完整 Themes 服务、通用 API Hook、菜单和非客户区样式。

**UxTheme 公共控件**：`make user-theme` 在主题发布期间另跑 `user_common6 --aero`，覆盖按钮按窗口禁用与恢复主题、Explorer 树视图、列表与表头。原版 v6 对话框的 Button 和 Static 使用与 Edit、ComboBox 相同的按需类注册路径。Xvfb 96 DPI 检查注册表编辑器的树、值列表与表头，以及记事本的编辑区、状态栏和查找对话框。菜单、标题栏和滚动条仍有经典绘制路径，不代表完整主题桌面或实体显示器人工验收。

**UX5 标准控件与滚动条**：v6 清单下的 ListBox 和 ScrollBar 支持按需注册。主题活动时窗口滚动条使用原版 UxTheme 绘制，保留 USER32 的滚动范围、捕获和跟踪；未启用主题仍使用经典路径。`user_common6 --aero` 检查独立滚动条位置和列表选中项。Xvfb 96/192 DPI 检查原版注册表编辑器和记事本的窗口、滚动条及查找对话框，不代表真实桌面人工验收。

**UX6 会话主题切换**：`make user-theme` 用会话内的控制事件切换经典模式、恢复 Aero、停止发布，检查同一进程父子窗口的主题变更、重新打开 BUTTON、五种状态像素及停用回退。Xvfb 使用同一个记事本查找窗口检查切换前后外观。仅在已装载的 Aero 和经典模式之间切换，不是 SCM 托管的完整 Themes 服务或任意样式文件热替换。

**UX7 菜单和非客户区**：活动主题下使用原版 MENU 与 WINDOW 部件绘制菜单栏、弹窗、选中项、分隔线、勾选及子菜单标记、标题栏、边框与系统按钮。保留菜单文字、快捷键、命中区域和经典回退。Xvfb 在 96/192 DPI 检查原版记事本和注册表编辑器的菜单展开及窗口装饰；不含 DWM 合成、阴影或实体桌面人工验收。

**UX8 个性化**：`NTEMU_THEME=1 NTEMU_COLOR_MODE=dark build/ntemu notepad.exe` 启用深色主题。启动时 `NTEMU_COLOR_MODE=light|dark|high-contrast` 优先于注册表；单设配色不会启动主题发布者。`Software\Microsoft\Windows\CurrentVersion\Themes\Personalize` 的 `AppsUseLightTheme` 控制应用配色，`SystemUsesLightTheme` 控制窗口装饰；`Control Panel\Accessibility\High Contrast` 的 `Flags` 低位优先启用高对比度并停用 Aero。发布者监听 HKCU 的配色变化，应用随后异步刷新。

深色窗口使用原版 UxTheme 沉浸式偏好、Explorer 树和列表、DarkTheme 控件及 `DarkMode::Menu` 弹窗。`make user-theme` 检查原版按钮、窗口授权、应用覆盖、同窗口通知和既有画刷的像素变化。Xvfb 在 96/192 DPI 验证运行中的记事本切换，区别于实体桌面验收。

**UX8 动态强调色**：内置发布者监听模拟 HKCU `Software\Microsoft\Windows\DWM\AccentColor`（DWORD，AABBGGRR）。文本选区和系统菜单高亮跟随强调色，文字按亮度选择黑白；删除值恢复当前模式默认色。高对比度保留专用黄底黑字，退出后使用最新强调色。Xvfb 在 96/192 DPI 检查记事本选区和查找窗口禁用按钮文字。未改写 `.msstyles` 中固定颜色的图像资源。

**UX8 沉浸式颜色与高 DPI**：模拟 HKCU `Software\Microsoft\Windows\CurrentVersion\Explorer\Accent` 下有完整的 32 字节 `AccentPalette` 时，使用原版 UxTheme 的 `ImmersiveSystemAccentDark1`（浅色应用）和 `ImmersiveSystemAccentLight1`（深色应用）选择选区资源，缺失时沿用 DWM 强调色。高对比度仍使用专用配色。Xvfb 在 96/192 DPI 验证选区切换及 Aero 标题按钮和滚动条箭头的居中图符，不改写主题文件。

**UX8 BUTTON 多 DPI 位图**：浅色和深色单选框、复选框按绘制尺寸在原版 96/192 DPI 位图间选择，缺少对应资源时保留 UxTheme 的选择。选中状态跟随会话强调色，禁用项和高对比度不重着色。Xvfb 在 96/192 DPI 检查记事本查找对话框；不代表全部主题类或实体显示器验收。

**UX8 非客户区局部重绘**：原版控件自行绘制主题边框后，默认窗口过程只更新剩余区域。`user_gdi` 与 `user_scroll` 在 headless 下检查经典全边框、空区域、分离区域和双轴滚动条保护；不代表实体桌面验收。

**UX8 经典顶层窗口**：无主题时使用系统色渐变标题栏、立体边框和原版 USER32 标题按钮，保留原有客户区尺寸。按住按钮拖出再释放可取消；点窗口图标、右击标题栏或按 Alt+空格打开系统菜单。菜单中的移动、大小支持方向键、Enter 确认与 Esc 取消。X11 和 Wayland 根据窗口边缘和四角显示宿主缩放光标。

**UX8 Basic 顶层窗口**：启用主题后，标准窗口使用 Aero 的非合成 `WINDOW` 样式和原版标题文字、窗口图标。系统按钮支持悬停、按下、拖出取消，左上角图标可打开系统菜单。Aero 没有深色 `WINDOW` 资源，深色模式使用系统色底和原版按钮。`user_seamless --aero` 在 headless 下检查激活与失活、客户区保护、按钮命中与释放；Xvfb 检查窗口外观与鼠标反馈。不包含 DWM 合成、阴影和实体桌面人工验收。

浅色 Basic 窗口的两个上角在合成桌面上透出后方内容，仍可从透明处拖动缩放。最大化、经典边框和应用自定义窗口区域不套用圆角。`tests/resize_x11.py --basic` 在 Xvfb 检查两角透明度、矩形命中与缩放预览，`tests/resize_wayland.py --basic` 在隔离 Sway 检查显示效果。无合成器的 X11 不显示透明效果，未做实体桌面人工验收。

**UX8 可选合成边框（CF0–CF13）**：`NTEMU_THEME=1 NTEMU_FRAME=composited` 为标准顶层窗口和对话框启用平面标题栏、浅深色按钮、细描边及四角裁剪。透明侧边、底边和圆角保留原有矩形命中、客户区及子窗口布局。最大化不裁圆角；显式区域、分层窗口不叠加轮廓。未开启主题仍为经典，单开主题或无合成器的 X11 为 Basic，高对比度优先。此选项不宣告 DWM API 可用，不含阴影和背景模糊。

CF9–CF12 对照 Win11 26100.9278 的 uDWM 和 200% 记事本截图：默认描边为 40% 不透明的 `#757575`，按 DPI 取整（200% 为 2 像素），平铺时不透明。仅在 DWM 开启强调色边框时使用激活强调色。标题栏使用 Mica 浅深色回退色 `#F3F3F3`、`#202020`，不采样壁纸；失活文字保留 40% 前景色。普通图标后留 5 DIP，按钮取自原版 Aero 的 DWMWindow 图集，缺失时用程序化符号。8 DIP 窗口半径和 46 DIP 普通按钮宽度仍是近似值。

CF13：`tests/windows_frame.py` 供活动 Win11 桌面测量。`make user-theme` 检查 headless 模式选择、PMv2 浅深色最大化图形、按钮命中和客户区保护。`tests/resize_x11.py --composited` 在 Xvfb 加合成器检查预乘描边、八方向输入和预览，`--fallback` 检查无合成器回退；`tests/resize_wayland.py --composited` 在隔离的 Sway headless 检查窗口大小、圆角和输入。原版记事本、注册表编辑器在 Sway headless 检查缩放预览和重绘。未验收实体显示器、XWayland 窗口管理器或真实多屏。

**UX8 最大化边框**：经典、Aero Basic 和 composited 顶层窗口最大化后，标题栏与系统按钮贴顶，左右和底部不再为缩放边框留白。菜单、滚动条和显式客户区凹边仍占用各自空间，还原后恢复原有边框与缩放热区。`user_seamless` 在 headless 检查三种模式的客户区、边缘像素和按钮命中；`resize_preview` 覆盖多档 DPI 的菜单、滚动条与凹边。`tests/resize_x11.py` 在 Xvfb 检查外窗尺寸不变时最大化与还原的边缘像素。未做实体桌面人工验收。

系统菜单随 Windows 界面语言显示，保留原版菜单的助记键和快捷键。各窗口独立保存应用对菜单的修改，重置后重新加载语言资源。`user_menu` 在 headless 下逐项对照原版菜单，并检查助记键、重置和销毁；`user_seamless` 检查边框像素、命中、捕获和系统命令。Xvfb 在 96/192 DPI 检查拖出取消、弹出菜单和关闭；`tests/resize_x11.py` 对比调整大小前后各边的亮边与暗边。语言资源实测为简体中文，未做实体桌面验收与跨屏缩放。

**UX8 局部窗口 DC**：`user_gdi` 在 headless 下检查嵌套负坐标窗口的区域交集、排除和句柄生命周期。应用移除或恢复自己的裁剪不会扩大系统可见区域。

**UX8 编辑框边框与重绘**：Win11 在 96、144、192 DPI 下的 `SM_CXEDGE`、`SM_CYEDGE` 和 `AdjustWindowRectExForDpi` 客户边缘均为每侧 2 像素。`user_dpi` 与 `user_dpi_pmv2` 检查客户区，`user_paint` 检查边框失效、合并、取消及立即更新。`user_common6 --aero` 检查原版 Edit 的只读、焦点、禁用和主题切换。

`make user-theme` 在 headless 下检查浅深色 PMv2 编辑框的客户区与边框像素（96、144、192 DPI）。Xvfb 在 96/192 DPI 下检查原版注册表编辑器“编辑字符串”，只读框保留灰色底线，焦点框显示蓝色底线，不代表实体显示器人工验收。

**UX8 窗口图符**：Xvfb 96/192 DPI 下用注册表编辑器验证标题按钮、滚动条方向箭头与“编辑 → 新建”子菜单箭头。192 DPI 优先使用 Aero 的 26×26 标题按钮、20×20 滚动条箭头和 19×18 菜单箭头资源，按原布局缩放；未提供多档图像的部件继续使用原图。未做实体桌面验收。

**UX8 菜单勾选标记**：浅色和深色 Aero 菜单按目标 DPI 选择原生勾选和单选圆点图像，在标记栏内居中，不拉伸到整格。`make user-theme` 离屏逐像素核对 192 DPI 下可用、禁用两种状态与原版 32×32 图像。Xvfb 检查原版注册表编辑器“查看 → 地址栏”，不代表实体显示器人工验收。

**UX8 菜单布局**：Aero 菜单栏文字在菜单项内居中，弹窗分隔线跨过勾选列、两端等距，连续分组不再逐行下移。Xvfb 下对照原版注册表编辑器“查看”菜单，192 DPI 时分隔线两端各留 15 像素。`user_menu` 分别检查经典与 Aero 的菜单项边界、点击和级联定位。不代表实体显示器人工验收。

**UX8 菜单主题资源**：`make -s menu-audit` 离屏枚举本镜像浅色与深色 MENU 的部件、状态、颜色、尺寸、边距和各档位图，覆盖 96、120、144、168、192、240、288、384 DPI。除传统部件外，Aero 还提供带独立九宫格边距的 26、27 号部件。此命令检查本地主题资源，并非原生 Windows 桌面截图。

**UX8 Win11 菜单外观**：主题弹窗边框和浅色菜单栏按钮按 DPI 缩放，分隔线按主题留白居中并保留单像素线。浅深色弹窗使用原版圆角菜单项，勾选标记不再叠加旧方块；禁用、悬停和普通文字分别取对应状态。深色菜单栏沿用深色菜单项，避免继承浅色背景。Xvfb 检查原版注册表编辑器与记事本。

**UX8 合成菜单外框**：`NTEMU_THEME=1 NTEMU_FRAME=composited` 下，标准下拉菜单、右键菜单、系统菜单及级联子菜单使用 4 DIP 小圆角和原主题描边。保留菜单布局、矩形命中与捕获；不增加阴影、模糊或背景透明度。经典、Basic、高对比度及无合成器的 X11 保持方角。

`resize_preview` 检查多档 DPI 的边框与透明角，`user_menu` 在 headless 192 DPI 检查 Basic 和合成模式的浅深色菜单原始像素。Xvfb 加合成器和隔离 Sway headless 在 96、144、192 DPI 检查原版注册表编辑器或记事本的浅深色菜单，X11 另检查系统菜单、右键和级联菜单、悬停重绘与方角回退。尚未做实体显示器人工验收。

**UX8 Wayland 菜单边框**：菜单尺寸取整时在右边框和底边框内侧调整留白，不加粗或削薄描边，菜单项与点击范围不变。`resize_preview` 覆盖奇数尺寸、缩小及局部重绘。隔离 Sway headless 在 192 DPI 检查原版注册表编辑器的“文件”和“查看”菜单；未做实体显示器验收。

**UX8 分数缩放**：X11 会话不指定 `NTEMU_X11_DPI` 时跟随根窗口 `Xft.dpi` 的实时变化，显式指定则固定。每显示器感知窗口收到 DPI 变更并按目标尺寸选择原版图符，固定 DPI 窗口由显示端重新缩放。Xvfb 在 120、144、168 DPI 验证窗口重绘和同一窗口往返切换；这是单个 X11 桌面的全局缩放，不代表同时使用不同 DPI 的实体显示器。

**UX8 多档预加载与按需补载**：即使只连接 96 DPI 输出，主题发布者也请求原版 Aero 的 200% 资源。窗口移到高 DPI 输出后，客户端按需导入选中的共享图集，返回低 DPI 时重新选用低档。Xvfb 验证同一窗口从 96 到 192 DPI 并返回；Sway headless 验证跨虚拟输出移动，不代表实体显示器验收。

**UX8 公共控件图符**：Aero 按目标 DPI 选用树的展开和折叠箭头、列表分组按钮和表头排序箭头。`make user-theme` 离屏逐像素比对原版图像，覆盖 Explorer 树的浅深色、普通与悬停状态，以及 125% 和 150% 档位。Xvfb 下检查原版注册表编辑器的树窗格，200% 时使用 32×32 帧而非放大 16×16 帧；不代表实体桌面人工验收。

**UX8 高倍缩放**：支持 250%、300%、400%（240、288、384 DPI）选择原版主题位图；缺少对应尺寸时缩放可用资源。菜单箭头按目标窗口 DPI 居中，避免在系统与窗口 DPI 相同时拉满整格。Xvfb 与 Sway headless 比较同一主题窗口的渲染，不代表实体显示器验收。

**UX8 真实应用布局**：可调整大小的顶层窗口在应用请求调整尺寸时遵守 `WM_GETMINMAXINFO` 的跟踪尺寸约束，`user_position` 检查上下限和客户区通知。Xvfb 与 Sway headless 在 300% 下检查原版注册表编辑器、记事本和通用文件对话框。测试时需确保活动输出而非仅根窗口有足够的像素容纳控件。

**UX8 连续调整窗口大小**：应用重绘期间合并后续尺寸。Wayland 和 X11 在新画面完成前保留上一帧，普通带标题栏的窗口保持按钮和边框大小，其他窗口临时缩放。应用恢复绘制后用实际内容替换预览。`tests/resize_wayland.py`（Sway headless）和 `tests/resize_x11.py`（Xvfb）暂停 `user_seamless`，在放大和反向缩放时检查画面像素，恢复后检查最终画面；不能代替实体桌面的高刷新率目视验收。

**UX8 通用文件对话框**：在有内容的 Windows 目录检查文件夹名、日期、类型和工具栏背景。`user_file_dialog` 独立验证原版“打开”和“另存为”取消时返回 FALSE、扩展错误为 0 且所有者重新启用。当前经典记事本在查询扩展错误之前就会自行显示 `FileDialog` 提示，不拦截应用提示。

**UX8 目录浏览**：Xvfb 与 Sway headless 在 300% 下检查原版工具栏彩色图标、中文列标题、列表行文件夹图标和双击进入文件夹。已有 rootfs 需补提取 `Windows/System32/zh-CN/propsys.dll.mui`。完整 Shell 命名空间、远程 COM 与实体桌面未验收。

**UX8 文件预览**：Xvfb 与 Sway headless 在 300% 下用原版“打开”对话框检查工具栏、文本和程序图标，以及大图视图中的 JPEG、BMP、PNG 内容缩略图。已有 rootfs 需按提取清单补齐 `thumbcache.dll`、图标和图像编解码组件。未验收视频及第三方预览处理程序。

**UX8 视图菜单**：在 300% 的 Xvfb 和 Sway headless 上从原版“打开”工具栏展开视图菜单，切换图标、列表、详细信息和平铺，重新展开检查当前视图的单选圆点与自动排列的复选标记。键盘可用助记键选择；重复助记键循环高亮，回车确认，Esc 取消。未做实体桌面验收。

**UX8 图标排列**：同线程窗口的样式变更通知控件重新布局。`user_position` 检查变更前后的可见样式和应用修订。经典文件对话框初始化时按 Shell 选中的 `ComDlgLegacy` 文件夹偏好恢复图标排列。Xvfb 与 Sway headless 在 300% 下检查超大图标、关闭自动排列后的单图标拖动、网格吸附及同目录跨进程位置恢复；未验收跨窗口文件拖放或实体桌面。

**UX8 成组移动**：经典多选文件对话框在手动排列下按同一位移移动选中图标，网格模式按整组吸附。Xvfb 200% 与 Sway headless 300% 检查同目录文件重命名、排序变化和跨进程 DPI 恢复。文件标识不可用时仍按显示名匹配；未验收硬链接歧义和实体桌面。

**UX8 实时目录**：Xvfb 200% 和 Sway headless 300% 检查对话框打开期间的新增、删除、重命名，以及同卷跨目录移动后在手动排列视图恢复位置。未验收跨卷复制或实体桌面。

**UX8 文件夹切换与拖放**：Xvfb 和 Sway headless 检查进入子目录、返回上级后的自动刷新，以及同一桌面两个经典文件对话框之间的文件移动；Xvfb 检查 Ctrl 拖动复制。通过 Shell `IDataObject` 的 `CF_HDROP` 传递本地文件选择，不覆盖同名文件。虚拟文件及实体桌面未验收。

**UX8 原生 OLE**：`user_ole` 检查原版 `RegisterDragDrop`、重复注册、撤销和重新注册。经典文件对话框使用 `DoDragDrop` 捕获鼠标，手动排列视图在拖出列表时切换。通过原版 COM 代理向第三方应用交付 Shell `IDataObject`。

**UX8 原生拖放循环**：`user_ole` 覆盖消息专用窗口接管、释放和销毁时的鼠标捕获。Xvfb 和 Sway headless 检查按住鼠标进入独立进程目标、悬停、离开并切换到 Windows 7-Zip 25.01，确认“添加到压缩包”后核对解压内容和原文件。Xvfb 检查 Esc 取消。未验收实体桌面及宿主原生应用互拖。

**UX8 拖放命中与光标**：Xvfb 100% 和 Sway headless 300% 检查复制、移动、禁止放置三种光标及切换到 7-Zip 后的文件交付；Xvfb 另检查松键后恢复原光标。Wayland 按合成器实际指向的窗口和窗口内位置选择目标，不依赖宿主顶层窗口与 Windows 桌面排列一致。仅限同一模拟桌面内的文件拖放，未验收实体桌面。

**UX8 宿主文件拖放**：`NTEMU_HOST_DRAG=1` 单独开启本地普通文件复制。Xvfb 100% 和 Sway headless 300% 检查 GTK 3 应用与原版经典文件对话框双向拖放、带空格和中文的文件名及落盘内容，并检查 GTK 拖入 Windows 7-Zip。未验收实体桌面、目录、虚拟文件及任意 Windows 应用作为拖出源。

**UX8 下拉箭头**：Xvfb 与 Sway headless 在 300% 下对照“查找范围”“文件名”“文件类型”和工具栏视图选择按钮，检查箭头尺寸和位置。

Regedit 右侧值列表的 16×16 图标按 32 位显示色深选择，不再优先使用同尺寸的 16 色版本。`user_icons` 覆盖同尺寸 4/8/32 位资源选择和不同尺寸的匹配。

未指定字体的对话框按中文版 Windows 11 的默认单位布局（96 DPI 下 8×16），消息框使用微软雅黑 UI，编辑框保留字符外伸余量。`user_dialog` 检查默认按钮尺寸及消息框交互，`user_metrics` 检查系统字体选择、焦点框及插入符宽度。非 96 DPI 的布局按比例推算，System 位图字体仍用替代字体绘制。

**对话框度量基线**：`make user-dlu` 在独立 headless 会话对照 96、120、144、168、192 DPI。原生 Win11 同一隐藏模板在 96 DPI 的客户区为 441×179，窗口为 457×218；其余档位用 `AdjustWindowRectExForDpi` 与等效像素字号的 `GetTextMetricsW` 对照，不是切换实体显示器。五档固定标题窗口的左/上内缩分别为 8/31、9/38、11/45、12/52、13/58；9 pt Microsoft YaHei UI 的上升/下降分别为 13/4、16/4、19/5、22/6、25/6。隐藏窗口未取得 DWM 可见边界。

固定标题窗口和可缩放窗口使用相同的外框留量，只有可缩放窗口提供拖动边缘。`user_dlu` 检查五档 DPI 下模板映射等于客户区、窗口原点和大小与 `AdjustWindowRectExForDpi` 互逆；菜单栏按系统高度占位，弹出菜单行高不变。

`user_dlu` 对照五档微软雅黑 UI 行高，`user_font` 和 `user_enumfont` 检查不同字号及字体的行距和基线。此前 Xvfb 下启用主题，原版注册表编辑器“编辑字符串”在 96/192 DPI 的客户区分别为 441×179、882×326。DirectWrite 的 GDI 兼容模式不保证与 Windows GDI 逐像素相同，未作实体桌面人工验收。

主题按钮在鼠标移到相邻按钮、对话框空白处或窗口外时恢复原样。`user_common6 --aero` 在 headless 下检查浅色和深色按钮反复移入、移出的状态；Xvfb 下检查原版注册表编辑器“编辑字符串”的确定和取消按钮。未验收实体桌面。

`user_class`、`user_icons`、`user_menu` 覆盖窗口类属性、窗口大小图标的独立替换、帮助 ID、菜单数据与子菜单关系、菜单项矩形。`user_shortcut` 检查按键状态，`user_metrics` 核对非标准 DPI 的备用消息字体及滚轮参数。共享系统图标仍按资源 ID 缓存，不区分尺寸；类扩展区只提供每窗口最多 72 字节的只读零值，未支持 SetClassLong。以上不代表宿主标题栏图标已同步。

Regedit 在 `HKCU\Console` 下拖动 11 行列表的列分界时，连续移动不再逐点积压；松手保留最终列宽。Xvfb 检查快速拖动和落点，KDE XWayland 200% 检查表头与内容对齐，不代表已验收所有刷新率下的流畅度。

Regedit 树窗格内容超出可见范围时显示窗口滚动条，支持点击箭头、翻页和拖动滑块；折叠后内容放得下时收回滚动条。`user_scroll` 覆盖双轴同时显示和隐藏后客户区恢复，Xvfb 与 KDE XWayland 检查原版树窗格。

经典窗口滚动条在长列表中可从中间拖到首行和最后一页；按住箭头时按钮下沉，移出、移回和松开时切换外观。`user_scroll` 在无边框子窗中覆盖十万级范围的首尾位置、拖动提交和按钮像素变化，`--interactive` 提供同一滚动条供桌面复验。

窗口横纵滚动条由原版 USER32 跟踪。空闲、悬停和拖动时均由 UxTheme 绘制箭头、轨道和滑块；外观随系统主题资源变化。主题不可用时使用经典绘制。独立 ScrollBar 控件仍走原有窗口过程。`user_scroll` 检查双轴拖动、翻页、长按、取消及客户区保护。`make user-theme` 检查普通和 v6 清单下的双轴及拖动中间帧，不代替人工验收。

主题滚动条在指针移入或拖动时显示方向箭头，移回客户区后恢复收窄状态。高 DPI 下滑块两侧留白和圆角随滚动条宽度缩放。`user_scroll` 在拖动中检查两端箭头。

主题滚动条箭头按按钮可用空间居中显示，单屏 200% 下使用原版 20×20 图符。`make user-theme` 在 headless 下检查 96 至 384 DPI 八档浅深色四方向的原图像素、局部裁剪及 96/192 DPI 窗口悬停与移出。Xvfb 192 DPI 下原版 Regedit 树窗格的悬停上箭头与 Aero 原图合成结果逐像素一致；不代表实体多屏人工验收。

高 DPI 下横纵滑块按轨道厚度选择 Aero 位图，不随滚动范围和可见页大小改变粗细。Xvfb 在 192 DPI 检查 Regedit 树窗格底部及右侧滑块；不代表过渡动画或实机逐像素验收。

长列表的主题滑块至少占一个方向按钮的长度。移入、拖动和移出只改变粗细，不改变滑块长度；双轴重绘不会临时改变窗口样式。`user_scroll` 检查滑块边缘的抓取、半程和端点位置；Xvfb 在 192 DPI 检查 Regedit 双轴悬停和拖动。

经典滚动条默认使用浅色点阵轨道，两侧不再多出凹边。`user_scroll` 检查独立控件和窗口内置滚动条在横纵两个方向上的点阵是否延伸到两侧边缘，以及滑块移开后原位置的点阵是否恢复。

Regedit 的滚轮跟随指针所在窗格，不改变键盘焦点。在 `HKCU\Console` 中，左树有无水平滚动条时，右侧列表均可用滚轮和滑块浏览；切到内容不足一页的子键后，右侧滚轮不会横移左树。`user_scroll` 校验窗口滚动范围、页大小和位置回读。

Regedit 可从 `HKLM\SOFTWARE\Classes` 和 `HKEY_CLASSES_ROOT` 继续展开子键。`registry` 验证仅枚举子键的句柄可查询键名和句柄标签，但不能读取或枚举值。

范围限进程默认清单与经典主题回退，未验收动态激活上下文切换、完整主题外观或人工视觉体验。滚动采用受影响区域重绘，未覆盖移动子窗。

### P9.13 第三方应用（五项基础工作流通过）

**PuTTY 0.85**：`python3 tests/putty_gui.py /path/to/putty.exe`。在配置页选择 Raw 并填写回环地址和脚本打印的端口。Xvfb 与 KDE XWayland 分别在终端读到 `6173` 和 `1796`，按提示输入并回车，宿主收到正确数字和行结束符，程序正常退出。`winsock` 覆盖同时订阅读取与接受连接时的通知，`user_control` 覆盖 ANSI 控件标题和限长文本回读。未验证 SSH 登录、完整 ANSI 代码页或原生 Wayland 输入。

**Xvfb**：`python3 tests/sevenzip_gui.py /path/to/7zFM.exe` 使用 Windows 7-Zip 25.01，保留同目录的 7z.dll 与 7zG.exe。进入 ZIP 的 nested 目录，F5 解压到 Z: 测试目录，返回文件夹并点击“添加”，在子进程中创建 7z。解压文件和宿主 `7z` 从新包读取的成员均与原始 65,537 字节一致。工具栏可见按钮轮廓，`user_blit` 覆盖单色掩码两种复制方向、偏移和越界；未验收完整配色与所有光栅操作。

**7-Zip 数字右边缘**：`make build/gui_digits.exe` 后在 rootfs 运行该探针（Esc 退出）。用 8 pt `MS Shell Dlg` 对比 `00:00:00` 至 `00:00:09` 的左对齐、右对齐无裁剪、右对齐有裁剪和 `SS_RIGHT`。Xvfb 96/192 DPI（guest 96 DPI，宿主 1×/2×）检查末位笔画，不放宽控件边界。

`tests/cmake_gui.py` 勾选 `SHOW_DETAILS` 后 Configure、Generate 均输出 ON，Ninja 文件包含 `desktop_result`。Regedit 将独立 rootfs 下 `HKCU\X184Test\Marker` 从 `start` 改为 `xvfb184`，新 guest 和重开的窗口均读到新值。`tests/notepad_gui.py` 保存 `desktop` 后在新实例中重开，磁盘内容一致。

**实际 KDE XWayland（3840×2160，200%）**：7zFM 浏览 ZIP 并解压，另行启动 `7zG.exe a -ad` 在“添加到压缩包”对话框确认创建 7z，两份数据校验通过。未复现 Xvfb 中从主窗工具栏直接启动子进程的完整操作。CMake GUI 两个阶段输出及 Ninja 目标检查通过；记事本保存、重开 `desktop`；Regedit 将隔离 HKCU 测试键的 `Marker` 从 `start` 改为 `desk913`，退出后新 guest 回读一致。以上为宿主自动操作，非人工视觉验收。

### P9.14 稳定性与性能（持续）

验证多应用与多线程并行、进程退出及 USER/GDI 资源回收、窗口销毁重入和显示宿主恢复。测量空闲 CPU、内存、传输背压及高刷新率呈现；在 XWayland 实测多显示器、分数缩放、最大化还原、连续拖动和长时间交互。

### P9.15 原生 DPI 缩放（里程碑 B：X11 单屏静态 DPI）

`dpiAwareness` 优先于 `dpiAware`，未声明的程序默认不感知 DPI。按创建线程的上下文区分窗口；同一个桌面允许 96 DPI 兼容窗口和原生分辨率窗口共存。非客户区、菜单、滚动条、系统字体和输入按窗口密度处理，应用指定的 MM_TEXT 像素不再额外放大。

`user_dpi`、`user_dpi_pmv2` 覆盖启动 DPI、线程切换、窗口上下文、矩形虚拟化和绘图。Xvfb 96、120、137、144、168、192 DPI 两种探针通过。192 DPI 下同样请求 288×192，宿主分别为 576×384 和 288×192；截图中绿色竖线分别为 2 和 1 像素。原版中文注册表编辑器在 192 DPI 下检查了调整尺寸、文件菜单、列表选择及 DWORD 编辑对话框，未提交注册表值修改。

`user_dpi_pmv2` 在 192 DPI 下覆盖记事本的保存方式：切到 96 DPI 坐标反复读取和恢复窗口位置，窗口大小和位置保持不变。

实际 XWayland 用户人工验收通过，基本符合预期。共享系统图标仍按资源标识缓存，未验证每种图标都有高分辨率资源。

### P9.16 动态 DPI（里程碑 C）

原生 Wayland 将窗口绘制像素与合成器逻辑尺寸分开，按输出变化通知 Per-Monitor 窗口。PMv2 子树先自下而上通知 `WM_DPICHANGED_BEFOREPARENT`，再向顶层发送带建议矩形的 `WM_DPICHANGED`，最后自上而下通知 `WM_DPICHANGED_AFTERPARENT`。嵌套窗口过程按目标窗口切换 DPI 上下文，返回后恢复调用者。

原生 Wayland 下，窗口尺寸换算为整数逻辑尺寸时，取整差额只在右边缘和下边缘处理。例如 200% 缩放时，奇数宽高的字体对话框和 `winver` 不再因多出一列或一行而整窗拉伸。`make wayland-dpi` 在隔离 Sway 中检查 287×191 窗口首次显示及鼠标悬停局部重绘后的横纵单像素线和右下角颜色。

`make wayland-dpi` 用隔离 Sway headless 双屏检查 96 → 192 → 144 → 96 DPI 的缓冲区、逻辑尺寸、点击坐标及三层窗口消息顺序，并以未声明感知的窗口作对照。此测试不代表实体多屏视觉验收。X11 仍使用全屏统一 DPI；Wayland 缺少顶层窗口全局位置，不能保证建议矩形的屏幕原点与合成器一致。
