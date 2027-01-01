# 用户态服务

判断一个服务能否使用，先区分三件事：**注册表里有配置、端口已监听、服务已报告运行**。打开服务句柄不会启动服务。

默认使用 Windows 11 的 `services.exe`。升级时重新提取安装根并使用新的实例和 socket。原版 SCM 按实例注册表自动启动服务；固定 RPC 端口只连接已发布的服务，不回退到内置 SCM。用同一实例的 `sc.exe queryex <服务名>` 核对状态和 PID。

新实例配置本地账户时结束安装镜像的 OOBE 和系统安装状态，并把 NSI、Dnscache、Dhcp 加入 `EarlyStartServices`，不改变启动类型或依赖。原版 SCM 自动启动这些服务。`WinHttpAutoProxySvc` 则由 WinHTTP 客户端请求启动，不是 RPC 接口触发器。

SystemEventsBroker 与 DcomLaunch 共用宿主。`dab.dll` 维护端点触发器索引；EPM 未命中时通过实时 ETW 发布匹配事件，DAB 通过 WNF 通知 SCM，服务自行登记端点。桌面客户端首次访问 SCM 时等待早期自动启动阶段，Session 0 服务可以提前连接。[原版 SCM 测试](../tests/native_scm.py)覆盖 KeyIso 两个接口分别冷启动、非触发接口、服务停止和宿主回收。

精简安装根中，若后台代理的 RPC 触发器指向的所有服务 DLL 均未安装，`BackgroundModel\Brokers` 的镜像视图不公布该对象。服务配置、触发器和权限保持不变。固定接口 `NTSVCS` 和 `DNSRESOLVER` 使用客户端协议端点信息。服务创建、修改显示名、启停、删除及共享宿主见[独立服务](../tests/service_pe.sh)和[共享服务](../tests/guest/shared_svchost.sh)测试。

## 内置 SCM

需要对照旧行为时，在启动独立 server 前设置 `NTEMU_NATIVE_SCM=0`，使用单独的实例和 socket。内置 SCM 不扫描镜像中的自动启动项。下文的按需启动和恢复策略仅适用于此模式。

[架构概览](architecture.md)介绍进程分工；NT LPC/ALPC 的具体限制见[系统调用](syscalls.md)。下文只讨论客户端能用的服务及其生命周期。

## 按端点找服务

Windows DLL 通过原版 `rpcrt4.dll` 发起本地 RPC（`ncalrpc`）。下表端点都位于 `\RPC CONTROL\` 下。原生宿主按身份复用；Windows LSASS 和受管 PE 服务独立运行。模拟的 NT 身份不提供 Linux 安全隔离。端点、接口版本和执行方式以[端点表](../src/host/host.hpp)为准。

| 端点 | 宿主身份 | 可用范围 |
| --- | --- | --- |
| `NTSVCS` | LocalSystem | [SCM 管理接口](../src/services/scm_rpc.cpp)和受管 PE 服务的[调度器接口](../src/services/service_control.cpp) |
| `LSASSPIRPC` | LocalSystem | 原版 `lsass.exe` 加载 `lsasrv.dll` 和 `sspisrv.dll`，接收 SSPICLI 的本地 RPC 调用 |
| `LSAPOLICYLOOKUP` | LocalSystem | 同一个 `lsass.exe` 发布的策略查询接口。模拟器没有域控制器，不提供域登录 |
| `LSARPC_ENDPOINT` | LocalSystem | 同一个 `lsass.exe` 提供本机 LSA 策略，供独立工作站初始化使用 |
| `SAMSS LPC` | LocalSystem | 镜像 `samsrv.dll` 提供本地 SAMR 账户查询和管理。仅在该进程确实发布端口时可用 |
| `EPMAPPER` | NetworkService | 原版 `RpcEpMap.dll` 和 `rpcss.dll` 在同一 `svchost.exe -k RPCSS -p` 中处理本地端点注册、解析、COM 对象解析和 OLE 窗口属性。服务不对外提供远程 RPC |
| `DNSRESOLVER` | NetworkService | 直接连接或通过 EPM 解析时由 SCM 启动 `Dnscache`。原版 `dnsrslvr.dll` 发布固定端口，处理 DNS 配置、查询与缓存。端口归属与 DNSAPI 要求的服务 SID 分别核验 |
| 动态 LRPC 端点 | LocalService | `WinHttpAutoProxySvc` 由镜像的 `svchost.exe` 运行。显式 PAC 使用 Windows 下载器和独立的低完整性脚本进程；[宿主代理适配](../src/net/proxy_adapter.cpp)只处理调用进程的代理选择，不运行脚本。见[网络](network.md) |
| 动态 `LRPC-*`（NSI） | LocalService | 首次解析 NSI 接口时由 SCM 启动 `svchost.exe`，原版 `nsisvc.dll` 自行注册端点。仅返回运行中服务进程拥有的监听端口，没有固定端点或内置替代服务 |

PE 服务也可以用 `RpcEpRegisterW` 和 `RpcEpUnregister` 发布和撤销本地端点。支持无对象 UUID 的 NDR32 `ncalrpc` 绑定，按接口和版本精确匹配，返回一个存活端点。登记者必须拥有监听端口，端口关闭或进程退出后原登记失效，同名新端口需要重新登记。不能覆盖表中的保留接口。

本地 RPC 查找不到已登记端点时，SCM 从实例的 `Services\<服务名>\TriggerInfo` 读取按接口 UUID 启动的网络端点触发器。只匹配启动操作、RPC 接口子类型和完整 UUID；带对象 UUID 的复合条件不匹配无对象的请求。服务必须实际登记请求的接口版本，SCM 报告的运行进程必须持有该端点。KeyIso 的两个触发接口都能冷启动服务，第三个接口只在服务运行时可用。

### LRPC 请求如何分发

普通 ALPC 承载跨进程请求，没有进程内 `LocalRpcPort` 回退。kernel server 管理端口、队列和进程，不解码服务方法。LSASS 的请求由 Windows RPC 运行时分派。对原生宿主，[宿主循环](../src/host/host.cpp)接受连接、收发消息并处理延迟回复；[LRPC 编解码](../src/rpc/lrpc.cpp)检查消息长度、类型、接口和语法；[关联分发](../src/rpc/association.cpp)根据绑定和方法号选择处理函数。服务按支持的 NDR32 布局解码，不意味着任意 RPC 接口或传输语法都能使用。

SCM 的 RPC 上下文属于各自的关联（association），不是 NT 对象句柄。显式关闭或断连会释放上下文；不能把它交给其他客户或带到重启后的宿主。定位失败时分开看 ALPC 传输状态、RPC 绑定或调用错误，以及回复中的业务错误码。传输成功不等于服务操作成功。

## SCM 能管理什么

[服务配置](../src/services/service_config.cpp)来自实例的 Windows 注册表；[运行记录](../src/services/service_runtime.cpp)由各 server 的 SCM 按服务名维护，包含状态、PID、启动代次、管理句柄计数和删除标记。显式使用同一个 `NTEMU_INSTANCE` 时，多个 server 共享服务配置但不共享运行状态。做创建、修改或删除实验应使用[独立实例](usage.md#实例隔离)。

- **管理和查询**：可打开和关闭管理器及服务、查询配置、查询状态和进程信息、分页枚举，以及按权限[创建、修改、标记删除](../src/services/service_management.cpp)。不解析间接显示名资源。删除后新打开会失败；服务停止且最后一个服务句柄释放后才完成删除。删除标记不跨实例协调。
- **原生服务**：支持无参数启动端点表中有服务名的后端。等待端点发布时 SCM 仍能处理其他查询。状态依据对应端点和宿主代次，不只看同身份进程是否存在。
- **受管 PE 服务**：支持显式无参数启动 `SERVICE_WIN32_OWN_PROCESS` 和 `SERVICE_WIN32_SHARE_PROCESS`。设置 `SvcHostSplitDisable=1` 的共享服务按 `svchost` 组、启动选项和内建账户复用进程，各自注册、报告状态并接收控制；停止一个服务不会断开其他服务的调度器。支持 LocalSystem、LocalService 和 NetworkService。禁用服务不能启动，未支持的依赖返回 `ERROR_SERVICE_DEPENDENCY_FAIL`。
- **svchost**：系统目录中的原版 `svchost.exe` 根据 `-k` 组、`-p` 选项和可选的 `-s` 服务名加载 `Parameters\ServiceDll`。服务必须在注册表对应的 Svchost 组内。SCM 按 `DependOnService` 启动依赖，`RpcSs` 需要 `RpcEptMapper` 和独立的 `DcomLaunch`；`Afd` 和 `nsiproxy` 由内核设备提供。旧安装需重新提取包含 `svchost.exe`、`RpcEpMap.dll`、`rpcss.dll`、`nsisvc.dll`、`dnsrslvr.dll`、`dnsext.dll` 的模板并使用新实例。
- **DcomLaunch**：可经 SCM 显式启动，由 LocalSystem 服务宿主加载镜像中的 `rpcss.dll`，监听本地 `actkernel`。旧模板需重新提取。启动该服务不等于启用完整的 COM 激活。
- **Dhcp**：原版 `dhcpcore.dll`、`dhcpcore6.dll` 和 `umpdc.dll` 需要新安装模板和实例。服务启动不代表支持动态配置网络接口。
- **服务状态等待**：`WaitServiceState` 可以等待已打开服务的状态变化，服务启动和停止期间仍能从其他进程查询状态。
- **LSASS**：首次访问 LSA 初始化事件或 LSA、SAM 端点时，在 Session 0 启动镜像程序，不走 SCM 服务分派。检查子系统初始化事件及监听端口的实际所有权。安装镜像缺少组件时没有宿主安全包目录作为后备。服务端访问检查使用调用方令牌；不提供完整的 Windows 审计日志。
  每个实例由 Session 0 登录客户端通过原版 `LogonUserW` 完成 LocalService、NetworkService 的服务登录及本地 Administrator 的交互登录。服务启动时使用对应的 LSASS 签发令牌，应用及其子进程使用桌面身份。登录失败时不启动应用。
- **KeyIso**：由 Session 0 已运行的原版 `lsass.exe` 加载 `keyiso.dll`。SCM 通过 LSASS 的安全服务调度器启动和停止 KeyIso，停止服务不会退出 LSASS。需要安装模板包含 `keyiso.dll`、`ncryptprov.dll` 及其依赖，更新模板后请使用新实例。服务已运行不代表支持所有密钥操作。
  KeyIso 与客户端之间的同登录内存保护只在同一个 ntemu server 内有效。目前每个 server 只有一个桌面登录，不支持同一账户的多个独立登录会话。
- **限制**：不支持同一进程合并多个服务、驱动启动、自定义账户密码、额外启动参数或 Windows 服务状态变更通知。能枚举服务不代表已安装其 DLL 和全部依赖，也不代表任意原生端点都接受停止控制。

## 宿主启动与退出

1. **冷启动**：连接已知引导端点或请求原生激活时，[server 进程管理](../src/server/handle_process.cpp)按身份合并并发启动，预留 NT 进程并[派生宿主](../src/server/spawn_host.cpp)。内部 `--system-process` 入口校验并附着到所属实例，不走 PE 加载器；受管 PE 则走 `--child`。这些不是手工启动服务的命令。
2. **就绪**：进程附着、初始化完成、发布监听端点和 SCM 状态是不同的判断点。两个应用在同一实例查询运行中的 WinHTTP，应看到同一个可打开、可等待的宿主 **NT PID**，不是任一客户的 PID，也不是 Linux PID。
3. **故障**：启动失败或超时会结束等待；宿主异常退出使旧连接失效，后续连接可触发新一代启动。不能沿用旧上下文，也不要假定之前的管理请求会自动重放。宿主失去所属 server 后退出。
4. **空闲**：启动者单独退出不会中断其他客户。最后一个普通应用退出并经过宽限期后，[server 事件循环](../src/server/server.cpp)安排受管服务停止、宿主排空和超时回收。系统宿主本身不会使 server 永久驻留；为同一持久实例其他 server 服务的注册表 owner 有独立保活条件。没有显式持久服务模式或配套关机入口。

## CSR：启动期的另一条路径

CSR 不经过 LRPC 或 SCM。每个 kernel server 分别为 Session 0 和 1 保留 `\Windows\ApiPort` 和 `\Sessions\1\Windows\ApiPort`。首次连接按需启动该会话的 [LocalSystem 原生宿主](../src/host/csr_host.cpp)。连接信息中的 PID 指向可打开、可等待的 NT 进程，不是 Linux PID。没有执行镜像内的 `csrss.exe`。

`SharedSection` 是 [Session 的只读静态节](../src/services/csr_section.cpp)，不会随首个客户或宿主退出而销毁。LPC 连接视图则属于单次连接。原版 ntdll 在发送前已转换捕获指针，宿主按[连接视图](../src/services/csr_capture.hpp)检查范围和偏移。`ClientConnect` 登记模块，USER 共享表由客户端映射；BaseSrv 创建通知校验已有子进程，不再创建进程。控制台仍由 ConDrv 和 console host 处理。

启动时应用直接解析 EXE 清单并应用 DPI 声明。显式 `CreateActCtxW` 由 CSR 异步解析，客户端映射独立的只读结果。两者共用 [WinSxS 绑定规则](../src/memory/sxs.cpp)；缺失必需依赖时不生成部分上下文，缺失可选依赖不阻止构建。未知 API 的 `ReturnValue` 是 `STATUS_NOT_SUPPORTED`，与传输错误不同。

宿主异常退出会使旧端口断开；新连接可启动下一代宿主。不会重放请求或替换 DLL 缓存的旧端口，已启动的应用可能需要重新启动。

## 按症状定位

构建、CTest 套件和筛选方式见[测试](testing.md)。先记录调用 API、错误码、实例和 root，再选择对应场景；仅有一条可选接口探测失败的日志不足以判定根因。

| 症状 | 先检查 | 回归入口 |
| --- | --- | --- |
| Win32 启动或 USER32 连接失败 | `--log 3` 中的 `[csr]`，区分连接、传输、API 结果与本地映射 | `guest.csr`、[跨客户 Session 与宿主重启](../tests/csr_session.py) |
| 端口能连但调用失败 | bind 接口版本、语法、方法号、上下文所属关联 | `host.lrpc_codec`、`guest.lrpc_host`、`guest.lsa` |
| 服务可见但启动失败或删除未完成 | 配置类型、账户、依赖、调度器注册、状态和未关闭句柄 | [独立 PE 服务](../tests/service_pe.sh) |
| PID 不一致、宿主未退出或意外重启 | 是否同一 server、端点代次、其他客户及注册表 peer | [宿主生命周期](../tests/host_lifecycle.sh)、[server 异常退出](../tests/server_orphan.sh) |
| 多应用代理串用或 PAC 等待期间 SCM 卡住 | 调用进程配置和代理 worker，区分端点解析与代理执行 | [代理隔离](../tests/proxy_isolation.py)、[PAC 与 SCM 并发](../tests/pac_scm.py) |
