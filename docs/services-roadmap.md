# ntemu 用户态服务开发路线图

**状态：P0–P4 已实施并通过验证。** 原生宿主通过普通 ALPC 提供 SCM、EPM 和 WinHTTP，合并并发冷启动请求，空闲后排空退出；代理配置按进程隔离，PAC 下载不阻塞 SCM 查询。验证基于 `931a7b2`，使用 `make test`、`make check`、`tests/baseline.sh`、`tests/host_lifecycle.sh`、`tests/server_orphan.sh`、`tests/proxy_isolation.py` 和 `tests/pac_scm.py`。

**P5.1–P5.4 已接入独立 PE、统一状态、非阻塞激活及默认空闲停服。P6 已迁移 LSA，移除进程内 LRPC 路径。P7.1–P7.3 已接入 CSR Session 共享节和客户端 ABI 回归。** 运行状态按实例隔离，安装配置按 root 共享。跨实例删除标记协调、显式持久模式和关机入口尚未实现。P7.4、P7.5 和 P8 按应用需求启动。

## 1. 目标与边界

首个交付目标是让两个 Windows 应用通过原版 `rpcrt4.dll` 和普通跨进程 ALPC，访问同一个独立运行的服务宿主。两个应用查询 `WinHttpAutoProxySvc` 时，应得到相同且可打开、可等待的 NT 进程对象；慢速 PAC 请求不应阻塞发起异步调用的线程，也不能阻塞其他应用查询 SCM。最后一个应用退出后，按需启动的宿主不能让模拟实例永久驻留。

选择 **Linux 原生 C++ 宿主 + kernel server 管理的 NT 进程身份**。按身份复用宿主，只有身份、生命周期、阻塞或故障隔离要求不同时才拆进程。服务实现可以替换，客户和系统调用层不应知道对端是原生宿主还是 PE。

- 不把 DNS、PAC、SCM 业务放进 kernel server 的事件循环。它只管理共享对象、通信、进程和引导生命周期。
- 不增加服务专用 Unix socket 协议。原生宿主和 PE 服务使用相同的 NT 端口命名空间及 ALPC 消息语义。
- 不以启动原版 `services.exe`、`svchost.exe` 或完整 Windows 开机流程为前提。不把原生宿主伪装成已映射 PE、具有完整 PEB/TEB 的进程。
- 进程隔离用于状态共享、调度和故障处理，不构成安全沙箱。首批不自动执行安装镜像中列出的服务程序。

## 2. 迁移起点

| 当前入口 | 已有能力 | 需要改变的行为 |
|---|---|---|
| [nt_ipc.cpp](../src/syscalls/nt_ipc.cpp) `alpc_connect`、`exchange` | 普通端口可经 `client().ipc` 跨进程通信 | 内置名称优先被截获；普通路径拒绝 `RequiredServerSid` 等要求，部分信息类只交给本地端口 |
| 原 `local_rpc.cpp` 的 `LocalRpcPort` | NDR32 bind、请求分发、回复队列、IOCP 通知、安全上下文 | 按函数指针特判异步能力；调用者线程执行 handler 后才投递通知；LSA 逻辑与传输混合 |
| [scm_rpc.cpp](../src/services/scm_rpc.cpp) `scm_rpc` | 打开管理器、打开服务、关闭、查询状态 | 只认识 `WinHttpAutoProxySvc`，context 表按调用进程保存，运行状态固定，PID 来自调用者 |
| [epm_rpc.cpp](../src/services/epm_rpc.cpp) | 返回 WinHTTP 的本地端点 tower | 静态映射与实际监听端口的生命周期无关 |
| [winhttp_rpc.cpp](../src/services/winhttp_rpc.cpp)、[pac.cpp](../src/net/pac.cpp) | 代理决策和独立 `ntpac` worker | 调用线程同步读管道并等待 worker；共享宿主后不能沿用首个应用的环境作为所有调用者的配置 |
| [csr.cpp](../src/services/csr.cpp) | CSR 共享节和启动期请求 | 独立于普通 LRPC；迁移涉及映射地址、捕获缓冲区和启动依赖 |

基线回归入口为 [ALPC guest 用例](../tests/guest/alpc.c) 和 [测试驱动](../tests/run.sh)。现有 ALPC 用例不能代替对真实 Windows RPC 客户端、宿主退出和多客户共享状态的验证。

## 3. 分层与状态归属

```mermaid
flowchart TD
    A[Windows 应用及系统 DLL] --> R[rpcrt4.dll]
    R --> N[NtAlpc 系统调用]
    N --> K[Kernel server: 端口、队列、等待、IOCP]
    K <--> H[原生宿主: KernelClient ALPC 适配层]
    H <--> L[LRPC 消息与 RPC association]
    L --> S[SCM]
    L --> E[EPM]
    L --> W[WinHTTP]
    W --> P[ntpac worker]
    S --> G[现有注册表接口]
    K <--> X[后续 Windows PE 服务]
```

| 状态 | 唯一所有者 | 生命周期与约束 |
|---|---|---|
| NT PID/TID、进程对象、端口名称、等待和完成通知 | kernel server | 按 server 实例隔离；Linux PID、NT PID、本地 handle、server object ID 不可互换 |
| 引导宿主启动记录 | kernel server | 按实例、宿主组及必要的 Session 标识去重；使用启动代次隔离旧进程的迟到通知 |
| 客户端缓冲区和句柄表 | 对应客户进程 | syscall 层验证地址及长度、捕获输入、回填结果；异步操作不保留裸 guest 指针 |
| RPC binding、调用、context handle | 宿主 RPC runtime | 归属 association，不等同于某个线程或单条 ALPC 消息；最后一个关联连接断开时执行 rundown |
| 服务定义 | 已安装 Windows 的注册表 | 通过现有注册表接口读取；同一 canonical root 可跨 server 共享配置，不共享运行中 PID |
| 运行状态、依赖、服务与宿主关系 | SCM | 每实例一份；进程退出驱动状态变化，运行状态不写回服务配置 |
| 接口到端点的映射 | EPM | 按接口、版本、协议序列和注册者记录；监听成功后注册，宿主退出或注销后撤销 |

### 模块与接口约束

- `src/syscalls/nt_ipc.cpp` 保留 NT ABI 和地址空间处理。建议在 `src/ipc/` 提取不依赖 `Call`、`gp<>` 的 listen、accept、receive、reply 操作，复用 `KernelClient` 和既有 IPC 动作。
- `src/rpc/` 负责 LRPC bind、request、response、fault、NDR32 和 context rundown。服务注册项描述 endpoint、interface UUID/version、transfer syntax 和 dispatch。一个端点可以发布多个接口，一个宿主可以承载多个服务。
- `src/services/` 保留各服务编解码，增加宿主入口和 SCM 状态管理。调用上下文传入可信调用者身份、association、请求标识、opnum、输入范围、输出上限和取消状态；服务不读取调用者的虚拟地址。输入只在约定生命周期内借用，跨线程排队时移交消息所有权。
- `src/server/` 管理引导进程的预留、attach、退出和回收，不解析 NDR。新增内部操作时同步修改 `src/common/protocol.hpp`、`src/client/kernel_client.cpp`、`src/server/server.cpp` 及对应分发文件；保留既有操作编号，核对字段顺序、长度和 fd 所有权。内部 kernel 协议与 Windows RPC wire format 分开演进。
- 新源文件保持 `src/*.cpp` 或 `src/*/*.cpp` 深度。引入新目录时检查 Makefile 的头文件搜索路径。

## 4. 实施顺序与验收门槛

各阶段独立提交、独立验证。前一阶段的验收是切换下一条生产路径的条件。先验证普通 ALPC，再引入系统进程，最后迁移业务，避免同时调试三层协议。

### P0：建立行为基线

1. 用两个独立 guest 分别调用 `OpenSCManagerW`、`OpenServiceW`、`QueryServiceStatusEx` 和 `CloseServiceHandle`。记录调用者 PID、返回 PID、服务类型、状态、错误码和必要缓冲区大小。把当前 PID 差异记为待修复现象，不固化为期望值。
2. 捕获首批 RPC 的绑定接口、请求 opnum、长度、同步/异步方式、连接应答和完成顺序。覆盖空代理、显式代理、PAC 成功和失败，使用可控的本地资源，不依赖公网或桌面环境。
3. 记录冷启动、首次连接、热请求往返和退出后进程数作为比较基线。区分 guest API 调用耗时与实际工作完成耗时。

**验收：** 能独立重现 SCM 状态查询、EPM 查找、WinHTTP 请求和宿主退出场景；标明哪些调用实际经过原版 DLL，哪些只验证 NT 传输。不要假定所有 Windows 版本都按固定顺序调用三个接口。

### P1：让普通 ALPC 承载 LRPC 所需语义

1. 对照 `NtAlpcSetInformation`、`NtAlpcCreateSecurityContext`、`NtAlpcDeleteSecurityContext` 和普通端口的消息属性处理，补齐完成端口关联、completion key、连接应答、上下文传递和释放。关联前已有消息与关联后新消息都要可见。
2. 异步发送在请求被接受后返回，服务端回复到达时才生成相应完成通知。按端口、消息 ID 和调用上下文配对；并发请求可以乱序完成。缓冲区不足时报告所需长度，保留可重取的回复，避免重复通知或重复交付。
3. 回复、超时、取消、断连和关闭竞争时，一个请求只能进入一个终态。回收队列、引用、传递的句柄和共享视图。等待由现有唤醒机制驱动，不在 server 线程中同步等待对端。
4. 对服务端身份要求使用已注册进程的可验证身份。未实现的 SID 校验或 impersonation 明确返回不支持，不能把请求中的声明当成已验证身份，也不能用内置名称绕过检查。

**验收：** 使用普通命名端口和两个真实进程，覆盖同步往返、异步连接、先发后关联、乱序回复、短缓冲重取、取消与回复竞争、服务端异常退出。延迟回复期间客户端能继续执行，其他端口仍有进展。传输层不依赖任何服务函数指针。

### P2：启动具有 NT 身份的原生宿主

参考 [进程创建](../src/syscalls/nt_create_process.cpp) 的 `spawn_child_host`、[服务端进程处理](../src/server/handle_process.cpp) 的 `CreateProcess`、`AttachProcess`、`SetProcessReady` 和 [程序入口](../src/main.cpp) 的 `--child`。复用对象分配、启动凭据、退出监视和失败清理，不复用面向普通应用的父进程继承策略。

1. 增加内部系统进程启动路径，例如 `ntemu --system-process services`。只允许 server 预留的宿主类型与实例匹配后 attach。宿主独立建表，不继承触发请求者的 Job、控制台、标准句柄或任意 fd。原生入口初始化必要的 client、线程和路径上下文，不进入 PE loader。
2. 为首次连接设计按需引导：普通端口查找未命中且名称属于已配置的引导端点时，由 server 合并并发启动请求，异步等待端点发布；其他名称保留普通查找结果。引导表只包含启动归属，不保存接口 UUID、opnum 或业务 handler。宿主自身初始化不得递归等待同一引导请求。
3. 分开记录进程已 attach、进程初始化完成、端口可接受连接、服务报告运行。启动失败或超时要唤醒全部等待者、释放预留对象并撤销部分注册；以启动代次过滤旧回复。退出通过现有进程监视路径处理，不能把中间 fork 的退出当作宿主退出。
4. [server.cpp](../src/server/server.cpp) 当前两处 idle 判断依赖 `conns.empty()`，已有客户断开后的宽限约为 300 ms。统一计算外部保活需求；系统宿主不能自保活，但不能把所有内部连接一概忽略。[注册表 owner/peer](../src/server/registry_worker.cpp) 仍可能为其他 server 提供服务，必须保留其独立保活条件。

```mermaid
stateDiagram-v2
    [*] --> Absent
    Absent --> Starting: 首个引导请求
    Starting --> Starting: 合并并发请求
    Starting --> Ready: 必需端点已监听
    Starting --> Absent: 失败或超时并清理
    Ready --> Idle: 外部需求归零
    Idle --> Ready: 宽限期内有新客户
    Idle --> Draining: 宽限期结束
    Draining --> Absent: 宿主退出或超时回收
    Ready --> Absent: 宿主异常退出并断开旧连接
```

进入 `Draining` 后到达的新请求等待旧代清理，再启动新代；不能连接到正在撤销的端口。停止接收新工作后，限时完成或取消在途请求，并回收子 worker。宿主失去所属 server 时必须退出，不自动连接另一个实例。

**验收：** 并发冷启动只产生一个宿主；应用可以枚举、打开和等待对应 NT 进程。触发者先退出不影响其他客户。覆盖 attach 前失败、监听失败、运行中退出、空闲边界重连、server 意外退出、同 root 不同 server 的注册表 peer 保活。无应用且无其他保活需求时，无残留宿主或 worker。

### P3：提取服务端 LRPC runtime

1. 从 `local_rpc.cpp` 提取 bind 和消息解析，按实际消息长度、接口版本、transfer syntax 和 opnum 校验。初期只协商已支持的 NDR32。集中验证变长数组、UTF-16 计数、对齐、指针引用和输出容量，保留各接口专用布局。
2. 将传输失败的 `NTSTATUS`、RPC fault 和业务返回的 Win32 错误或 HRESULT 分层处理。拒绝不支持的绑定或方法，不制造成功响应。保持调用 ID 与 ALPC 消息 ID 各自独立。
3. 用 association 管理 context 类型、权限和存活期。显式关闭与断连 rundown 只能释放一次；断连后遗留的 context 不得被另一个客户或重启后的宿主接受。先验证 `rpcrt4.dll` 的连接复用行为，再决定 association 分组键。
4. 调度使用有界队列，慢任务与控制请求分离。服务锁只保护状态变更，不跨网络访问、worker 等待或向客户发送回复持有。队列饱和时返回可观察的失败，不无限创建线程或进程。

**验收：** 原版客户端可经普通 ALPC 完成 bind 和真实 RPC 往返。覆盖错误版本、未绑定调用、截断输入、错误 context 类型、跨客户误用、断连回收、重启后旧 context 无效；单个坏请求不影响下一次合法调用。

### P4：切换 SCM、EPM 和 WinHTTP

SCM、EPM 和 WinHTTP 分别由 LocalSystem、NetworkService、LocalService 承载。SCM 报告的 WinHTTP 进程应与实际处理请求的宿主一致。

| 端点 | 迁移内容 | 关键断言 |
|---|---|---|
| `\RPC CONTROL\NTSVCS` | 保留 SCM opnum 0、6、15、16、40、64 的线格式；从运行记录读取服务类型、状态、PID 和权限 | 两个客户看到同一运行宿主，PID 不等于任一调用者；未知服务、权限不足和短缓冲错误不退化 |
| `\RPC CONTROL\EPMAPPER` | 从实际监听记录构造现有 tower，匹配接口版本和本地协议序列 | 返回的端点能连接；退出后没有过期注册；不能把其他接口映射到 WinHTTP |
| `\RPC CONTROL\NTEMU-WINHTTP` | 保留方法 0 的请求及结果编码；将 PAC 和桌面代理工作移交受限 worker | 慢请求不阻塞 SCM；正常、失败、取消和断连均有确定结果，子进程被回收 |

**代理配置是切换前置条件。** [proxy.cpp](../src/net/proxy.cpp) 读取环境变量。先区分请求显式设置、调用进程环境和桌面会话配置。保留现有优先级；需要调用者环境时，在客户初始化时按进程登记最小必要配置，由可信调用者身份索引，不修改 Windows NDR 消息，也不复制完整环境。验证两个并行应用设置不同代理时互不污染。无法等价表达的设置必须在切换前明确支持范围。

**验收：** 两个应用同时使用 SCM 与代理服务；以受控延迟的 PAC 验证另一个应用可在 PAC 释放前完成 SCM 查询。终止宿主后旧进程句柄变为可等待完成、旧连接失败、新连接可启动新宿主，旧请求不自动重放。删除三个已迁移端点的本地注册及专属异步分支。

### P4a：复用宿主，缩小本地路径

1. 端点声明服务类型和执行策略，索引只用于查表和发布位图。公共端口消息布局归 IPC 层，宿主和 server 不依赖本地服务头文件。
2. `DNSRESOLVER` 与 EPM 共用 NetworkService。只迁移网络信息、适配器配置查询，不引入缓存或新进程。验证 IPv4、IPv6、多适配器、配置变化及两个端点共存；若发现查询阻塞 EPM，再隔离工作队列。
3. 将 `LSASSPIRPC` 的 NDR 处理从传输层分离，保留调用者分配和释放语义。核对用户名格式、SSPI 目录和短缓冲区，暂不改变端口所有者。

### P5：按需服务运行时

兼容应用可观察的 Windows 契约，不复刻开机流程。原生 SCM 通过注册表 API 管理配置和访问权，kernel server 只提供进程、端口、等待和引导机制。区分原生实现、真实 PE 和仅配置三类服务；允许查询不等于允许执行，不虚构运行状态。基础设施按需引导，内置服务按能力激活，第三方 PE 显式启动；不扫描执行镜像中的自动启动项。

1. **P5.1 独立 PE。** `tests/service_pe.sh` 在隔离 root 验证配置修改、LocalSystem 无参数启动、原版调度器注册、状态报告、权限检查、停止及延迟删除。
2. **P5.2 统一状态。** 按服务名记录状态、管理句柄数和删除标记。宿主提供进程身份与代次，端点提供监听证据，不能把任一宿主存活等同于全部服务就绪。查询、枚举和删除使用同一状态；共享宿主内停止一项不能终止其他服务。
3. **P5.3 非阻塞激活。** 合并同代启动，异步等待后端就绪、失败或超时；等待期间其他客户仍能查询 SCM。区分显式重复启动与按需加入，不重放管理操作；旧代退出不能覆盖新代状态。
4. **P5.4 实例生命周期。** 同 root 共享安装配置，运行状态和 PID 属于 server，句柄属于 association。验证跨实例修改、删除与运行中配置快照，不能用另一实例的 PID。默认最后一个普通应用退出后给予宽限期并有序停止服务，不因启动者单独退出而中止其他客户；持久模式须显式选择并提供关机入口。
5. **P5.5 应用驱动扩展。** 第三方 PE 优先支持显式依赖、循环和失败传播；原生后端声明实际执行依赖，不照搬镜像依赖树。按客户端需要扩展状态通知、参数和账户。服务组排序、复杂触发及失败恢复策略不是前置条件。

```mermaid
stateDiagram-v2
    [*] --> STOPPED
    STOPPED --> START_PENDING: 启动请求通过检查
    START_PENDING --> RUNNING: 服务报告就绪
    START_PENDING --> STOPPED: 启动失败或超时
    RUNNING --> STOP_PENDING: 接受停止控制
    STOP_PENDING --> STOPPED: 服务报告停止
    RUNNING --> STOPPED: 宿主异常退出
    STOP_PENDING --> STOPPED: 宿主退出并记录原因
```

**验收：** A 创建并启动服务，B 观察相同 PID 和状态、停止并删除，最后一个管理句柄关闭且服务停止后完成删除。覆盖并发冷启动、启动挂起时独立查询、异常退出及重启、同 root 不同 server 和实例回收。重启只保留配置。未使用服务的应用不应启动额外宿主。

### P6：迁移 LSA 并删除本地 LRPC 路径

`LSASSPIRPC` 与 SCM 共享 System 宿主。`LsaCall` 的两个字符串由接收端在消息交付时分配为一块私有内存，不使用与端口同寿命的共享视图。`tests/guest/lsa.c` 验证释放 RPC 消息后指针仍有效、`LsaFreeReturnBuffer` 可释放整块内存及用户名短缓冲区行为。不将本地 SSPI 目录视为完整认证服务。

**验收：** 所有 LRPC 端点迁出后删除 `LocalRpcPort`、`local_rpc::connect/is_local/exchange` 及本地专用 context、IOCP 分支。普通 Windows 对端与内置宿主经过同一 ALPC 路径，syscall 层不再识别具体 RPC 服务名称或方法。

### P7：完善 CSR Session 语义和客户端 ABI

不新增常驻 CSR 进程。kernel server 持有 Session 对象；客户端适配 Windows ABI，负责映射、指针和本进程的激活上下文。控制台仍由 ConDrv 和 console host 管理。

1. **P7.1 行为基线。** 记录最小 PE、USER32 和子进程启动实际调用的 API、连接视图与回复语义；区分通知、查询和有副作用的操作。
2. **P7.2 共享状态。** 每个实例的 Session 只发布一份只读 `SharedSection` 和一个 `ApiPort`。验证并发启动、首个客户退出后再连接、不同实例隔离；按名称打开和 USER32 使用同一底层对象，不要求客户虚拟地址相同。
3. **P7.3 客户端适配。** 校验连接参数、消息长度、接收容量和嵌套指针；区分传输错误与 API 返回值。按实际调用契约保留必要通知，未知操作不应伪造有效输出。
4. **P7.4 按应用补齐行为。** `tests/guest/console.c` 覆盖控制台继承、新建、隐藏、分离、显式重定向、成员枚举、动态附着和释放；`tests/guest/console_ctrl.c` 验证控制事件广播和进程组定向。`tests/console_tty.py` 通过伪终端验证 Ctrl+C 广播、行读取中断及关闭输入处理后的字符传递。无显示环境不验证图形终端。
5. **P7.5 条件复评。** 只有真实客户要求可查询的 CSR 进程、双端 LPC 视图与 capture buffer、独立阻塞任务或 GUI Session 协调时才重评原生宿主。届时须处理不同映射基址、早期启动依赖、异常退出及已有映射寿命，不以运行原版 `csrss.exe` 为目标。

### P8：按应用依赖评估服务 DLL

仅在真实工作负载需要时评估特定 `ServiceDll` 的最小 PE 宿主、共享进程及故障隔离。记录缺失的 Token、Session、命名对象、驱动和启动事件；不以运行原版 `svchost.exe` 或 `services.exe` 为交付目标。

## 5. 验证、诊断和切换纪律

- **用例组织：** CRT-free 客户端与测试服务放在 `tests/guest/`，注册到 `tests/run.sh`。并发场景用事件或管道控制启动、阻塞和退出顺序，使用有界等待，不以固定睡眠推断成功。多实例测试分别覆盖同 root 不同 server 和不同 root；临时配置不写入用户安装目录。
- **可观测性：** 在已有日志等级下记录实例、宿主组、启动代次、NT PID、端点、association、消息 ID、opnum、状态、排队耗时与处理耗时。不要记录启动凭据、完整环境、PAC 内容或包含用户信息的 URL。比较 P0 的冷启动、热请求和退出资源基线，检查持续请求后 fd、context、队列和 worker 是否回落。
- **验证顺序：** 每项变更先运行对应 guest 场景，记录实际输出、退出状态及失败路径；阶段合并前执行 `make test`、`make check` 和 `git diff --check`。Windows 文件由用户提供，使用 `--root` 或 `NTEMU_ROOT` 指定路径。缺少镜像时明确标注未验证项。
- **切换与恢复：** 每个端点在同一实例内只能有一个所有者。旧路径只服务未迁移端点；已切换端点启动失败时显式报错，不回退到进程内响应，不重放有副作用的 RPC。按可独立回退的提交划分阶段；回退时停止旧实例并使用匹配版本的 client/server，持久化测试使用可丢弃的隔离 root。
- **文档同步：** 每阶段只把已经过验证的能力写入 [syscalls.md](syscalls.md) 和 [gaps.md](gaps.md)。以 P4 作为首个可交付里程碑，以 P5 的独立 Windows 服务闭环和 P6 的特殊路径清除作为后续完成标准。
