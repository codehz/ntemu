# ntemu 架构路线图

目标是让一个 Windows 应用退出、阻塞或更换显示后端时，其他进程仍观察到一致的 NT 状态。先确定状态由谁提交、何时可见、失败后谁释放，再调整实现和目录。本文的 P0–P9 是架构阶段，与[服务](services-roadmap.md)和[桌面](desktop-roadmap.md)的功能编号独立。

## 目标架构

```mermaid
flowchart TB
    PE[原版 PE 与 Microsoft DLL] --> ABI[SUD / NT ABI / Callback]
    ABI --> Local[进程内 VM、句柄缓存、异步 IO]
    ABI --> Client[Kernel Client]
    Local --> Client
    Client <-->|有类型的消息和 fd| R[Kernel Server reactor]
    R --> K[进程、对象、共享文件、ALPC]
    R --> U[Session USER]
    R --> H[Host Supervisor]
    K <-->|ALPC| S[SCM、EPM、系统服务]
    R --> W[文件 worker / Registry worker]
    W --> Root[安装根与 Registry Owner]
    U --> D[显示投影与 ntdisplay]
    Local <-->|直接通道| F[字体宿主]
    K --> N[ntsync]
    Local --> N
```

保留原生 x86_64 执行、每线程 SUD、按导出名绑定系统调用、独立 Linux 进程、`SOCK_SEQPACKET`、`SCM_RIGHTS`、共享映射和 `/dev/ntsync`。这些边界服务于正确性和故障隔离，不是安全沙箱。逻辑模块不必各起一个进程。

| 作用域 | 权威状态与写者 | 观察者及寿命 |
|---|---|---|
| Installation | canonical root 的 Windows 文件、Registry Owner 的持久配置 | 同根多实例共享；不共享运行中的服务 PID |
| Instance | server 的进程/线程 ID、对象、Job、共享模式、端口、服务监督 | socket 只负责寻址；实例退出不删除安装状态 |
| Session | 窗口站、桌面、窗口、队列、输入、CSR、主题 | 0 为服务、1 为交互；不等于账户或实例，不假定已支持任意登录会话 |
| Process / Thread | client 的 VM、PEB/TEB、句柄缓存、回调、APC、异步请求 | syscall 层验证 guest 地址，发起进程排空请求，server 不解引用 guest 地址 |
| Object | server 决定共享引用、命名、可传递句柄、最后引用释放 | 本地槽、逻辑引用、C++ 对象及 fd 的寿命分别管理 |
| Projection | USER 提交逻辑状态；共享 WND、宿主窗口和像素是派生视图 | Windows 布局固定；宿主事件重新进入 USER 仲裁 |
| Service | SCM 管理运行状态，RPC runtime 管理 association，字体和显示宿主管理专用资源 | 监督启动和停止，不在 reactor 执行服务业务 |

## 实施与验收

从 `96af04e` 的行为出发。按阶段独立验证、提交；新增失败场景先记录现象，未确定的 Windows 语义用同版本原版程序对照，不用推断修改兼容行为。切换构建、显示和策略时使用新 `NTEMU_SERVER`，持久化隔离另用 `NTEMU_ROOT`。协议不兼容时显式失败，不杀旧实例、不重放有副作用的请求。回退以完整提交为单位，在新实例启动对应构建，不改已有 hive 和 journal。

### P0 · 固定行为基线

覆盖线程退出后立即等待 mutex、IO 取消与关闭、Job 异常退出、跨进程复制/移动/槽位复用、同 root 多实例和 USER 共享投影。以 CRT-free guest 的输出、退出码、完成包数和 server 退出统计为证，不用日志里是否出现 syscall 判断 fast path。按需观测进程/线程、用户及内核引用、未物化句柄、未完成 IO/worker、宿主代次、队列深度与调度延迟。空闲退出和进程退出不是同一采样时刻。

启用 `-DNTEMU_SUITES=system` 后，`ctest --test-dir build -L '^architecture-baseline$'` 在独立 headless 实例中检查退出、句柄、IO、窗口与 CSR。`NTEMU_SERVER_STATS` 仅在显式启用时逐进程采样；`ref_mismatches` 逐对象对账，`process_refs` 与 `kernel_pins` 分开计数，`staged` 不计作已物化句柄。`registry-cold` 标签另验同根共享与恢复。

### P1 · 唯一的退出提交

合并主动退出、远程终止、Job、pidfd、断开和未 attach 创建失败。区分保留、运行、请求终止、排空、退出可见和对象销毁。退出码只提交一次，先遗弃 mutex 再唤醒线程等待者；客户端停止提交、排空本线程 IO 再释放栈，异常死亡不等待客户端参与。释放进程引用后才唤醒进程等待者。验证 `sync_edge`、`thread`、`overlapped`、`process_shutdown`、`job`、`job_limits`，检查其他 issuer 仍可工作。

### P2 · 实例与协议契约

分离传输、双端共享的请求/回复 codec 和领域 API；保留操作号及字段顺序。区分本地句柄、server object ID、NT PID/TID、宿主 PID、Session 和连接代次。长度、状态、附带 fd 一起验收，短回复不能解成成功。先覆盖进程创建与 attach、对象与句柄，再按操作组迁移。建立 root、实例、协议和 ABI 身份校验；测试同根双 socket、路径别名、异根同 socket 拒绝、异根双实例独立及 `extra.registry-cold`。

### P3 · 对象与句柄

依赖 P1/P2。ObjectStore 持有对象和逻辑引用，区分进程引用与内核 pin；进程句柄索引负责发布、复制、继承、ALPC 安装、物化、撤销和关闭。保留本地 epoch 快路，失败不暴露半安装槽，不重复释放。对象管理器决定何时回收，子系统执行最终清理。验证 `ob_remote`、`ob_counts`、`transfer`、`alpc`、`alpc_async`、`io_remote` 和共享 IOCP 存活。

### P4 · IO 受理与完成

依赖 P1/P3。保留 io_uring、AFD、管道、目录和范围锁后端，区分拒绝、即时完成、挂起，不能从 NT_SUCCESS 单独推断受理。统一 IOSB、event、文件事件、APC、IOCP 策略，保留低位抑制和仅即时成功跳过通知。取消不是终态，最后关闭须排空。以 `file`、`overlapped`、`winsock`、`iocp`、`io_remote` 验证；UDP 截断 warning 的通知规则须经 Windows 对照才能变更。

### P5 · Reactor 响应性

依赖 P2/P3。普通回复使用有界非阻塞投递，拥有排队 fd，连接失效时释放。仿照 RegistryWorker，把慢宿主文件操作移出 reactor，按连接代次丢弃迟到结果。由 reactor 串行仲裁分享、预留和提交，覆盖或删除前检查冲突，失败撤销预留。验收慢文件未返回时无关进程仍能创建对象和使用定时器，并验证 `file`、`security`、`range_wait`、`pipes`、`io_remote`、断开与 delete-on-close。

### P6 · 主身份和宿主监督

依赖 P1/P2。进程主身份由创建策略决定，普通子进程继承父进程主身份；SCM 管理关系与 Session 独立。验证服务创建普通子进程时 TokenUser、TokenSessionId、PEB、活动控制台和 SCM 关系。统一宿主启动代次、ready、deadline、pidfd 和回收；保留 ALPC、字体直接通道、显示协议各自的数据面。主题失败须回退且不阻碍无关应用。检查 `guest.service_pe`、`extra.host-lifecycle`、`extra.server-orphan`、`extra.user-theme`、`extra.user-font-host`。

### P7 · Windows ABI Profile

将当前 Win11 x64 的 PEB/TEB、KUSER、CSR、USER/GDI 布局和回调编号与领域模型分开。保留大小、偏移断言及组件版本限制，不用 OS build 推断所有 DLL 的版本。验证 `smoke`、`csr`、`user_layout`、`user_callback`、`user_dc`；不把单一 profile 当作其他 Windows 版本的兼容证据。

### P8 · USER 提交与显示投影

依赖 P6/P7。按 Position、Style、Parent、Visibility、DPI、Focus、Paint、Destroy 迁移。会话协调器提交窗口变化，驱动共享表、输入、消息、重绘和显示；focus/active 一次观察。保持 Windows 固定布局，不要求原版 DLL 理解私有序列号；窗口变化、显示映射、显示 revision 与 surface generation 各有语义。验证 `user_position`、`user_destroy`、`user_dpi_pmv2`、`user_paint`，分开记录 headless、隔离 X11/Wayland 和实体桌面验收。

### P9 · 构建边界

在上述行为稳定后收敛依赖：公共基础、ABI 和 wire 不引用进程或 server 实现；client 不引入 server 私有类；共享内核不依赖 guest 引导，Session 不依赖显示后端。把本地句柄操作移出公共层，公共时间与启动契约脱离 boot。使用 CMake 和单配置 Ninja，保留单层核心源目录，按实际 include 生成依赖，检查增量构建和显式测试依赖。用 CTest 验收 `host.layers`、烟测及受影响调用方，保留无显示宿主构建方式。
