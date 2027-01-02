# 用户态服务

判断一个服务能否使用，先区分三件事：**注册表里有配置、端口已监听、服务已报告运行**。打开服务句柄不会启动服务。

服务管理器是 Windows 11 的 `services.exe`，运行在 Session 0。升级时重新提取安装根并使用新的实例。用同一实例的 `sc.exe queryex <服务名>` 核对状态和 PID。缺少服务组件时没有备用实现。

新实例配置本地账户时结束安装镜像的 OOBE 和系统安装状态，只向镜像的 `EarlyStartServices` 追加 NSI 和 Dnscache。原版 SCM 仍按镜像的启动类型和依赖关系启动 `Dhcp`，它可能在登录期间就已运行。`WinHttpAutoProxySvc` 依赖 `Dhcp` 和 Dnscache，由 WinHTTP 客户端请求启动，不是 RPC 接口触发器。已有实例保留原来的早期启动列表。

SystemEventsBroker 与 DcomLaunch 共用宿主。`dab.dll` 维护端点触发器索引；EPM 未命中时通过实时 ETW 发布匹配事件，DAB 通过 WNF 通知 SCM，服务自行登记端点。桌面启动先等待 LSASS 初始化和登录，再等待 SCM 早期自动启动阶段完成；Session 0 服务可以提前连接。[原版 SCM 测试](../tests/native_scm.py)覆盖 KeyIso 两个接口分别冷启动、非触发接口、服务停止和宿主回收。

精简安装根中，若后台代理的 RPC 触发器指向的所有服务 DLL 均未安装，`BackgroundModel\Brokers` 的镜像视图不公布该对象。服务配置、触发器和权限保持不变。固定接口 `NTSVCS` 和 `DNSRESOLVER` 使用客户端协议端点信息。服务创建、修改显示名、启停、删除及共享宿主见[独立服务](../tests/service_pe.sh)和[共享服务](../tests/guest/shared_svchost.sh)测试。

## 服务与端点

客户端经 `rpcrt4.dll` 发起本地 RPC。下表中的固定端口位于 `\RPC CONTROL\`，只能连接到实际发布端口的进程。[端口归属与访问权限](../src/server/handle_ipc.cpp)按监听对象和当前令牌核验。共享服务宿主可同时持有多个服务 SID。模拟的 NT 身份不提供 Linux 安全隔离。

| 端点 | 所属进程 | 用途 |
| --- | --- | --- |
| `NTSVCS` | `services.exe` | 服务管理和服务调度器 |
| `LSASSPIRPC`、`LSAPOLICYLOOKUP`、`LSARPC_ENDPOINT`、`SAMSS LPC` | `lsass.exe` | 本地登录、SSPI、策略和 SAM；不提供域控制器 |
| `EPMAPPER` | RpcSs 与 RpcEptMapper 的共享宿主 | 本地 RPC 登记、解析和 COM 对象解析 |
| `actkernel` | DcomLaunch | 按 `LocalServer32` 启动桌面用户的进程外 COM 服务端 |
| `LSMApi` | LSM（Local Session Manager） | 本地会话管理；协议 47，需重新提取包含 `lsm.dll`、`sysntfy.dll` 和 `wmsgapi.dll` 的安装根并使用新实例 |
| `IUserProfile2` | ProfSvc | 原版 `userenv.dll` 加载和卸载交互用户配置文件 |
| `DNSRESOLVER` | Dnscache | DNS 查询和缓存 |
| `EVENTLOG` | EventLog（LocalService） | 本机传统事件日志与 Windows Event Log 查询 |
| 动态 `LRPC-*` | NSI、WinHttpAutoProxySvc 等 | 由服务向 EPM 登记；代理策略和 PAC 见[网络](network.md) |

原版 ProfSvc 由 SCM 按镜像配置自动启动，依赖 RpcSs。安装模板需包含完整的 `Users\Default`、`profsvc.dll` 和 `profsvcext.dll`。可用 `sc.exe qc ProfSvc` 和 `sc.exe queryex ProfSvc` 核对配置与状态。登录客户端通过 `LoadUserProfileW` 加载用户配置文件，再用 `CreateEnvironmentBlock` 生成桌面环境。多个 `exec` 共享一次登录；关机时先注销用户，再通知 SCM 关闭服务。

Windows 事件日志由原版 `wevtsvc.dll` 管理。重新提取安装模板并新建实例，等 `sc.exe queryex EventLog` 报告 `RUNNING` 后，在同一实例执行 `wevtutil.exe el`、`wevtutil.exe gl Application` 或 `wevtutil.exe qe Application /rd:true /c:5 /f:xml`。日志保存在实例的 `C:\Windows\System32\winevt\Logs` 下。精简模板不包含所有提供程序的本地化消息资源。

本机应用可用原版 `EvtSubscribe` 订阅 Application 通道，按 XPath 只接收匹配的新事件。推送模式在回调内用 `EvtRender` 读取事件；拉取模式先用 `EvtNext` 读到 `ERROR_NO_MORE_ITEMS`，再重置并等待信号事件，每次收到通知后重复此流程。用 `EvtClose` 取消订阅，不影响其他订阅。

跨进程续订时，应用用 `EvtCreateBookmark(NULL)` 创建书签，处理完每条事件后在事件句柄仍有效时调用 `EvtUpdateBookmark`，再用 `EvtRenderBookmark` 标志将书签渲染为 XML 并保存。重启后用 `EvtCreateBookmark(xml)` 恢复书签，传给带 `EvtSubscribeStartAfterBookmark | EvtSubscribeStrict` 的 `EvtSubscribe`。推送和拉取都会从书签之后补收匹配记录，再继续接收实时事件。严格模式要求书签对应的记录仍在日志中。

[事件日志测试](../tests/eventlog.py)（`extra.eventlog`）覆盖传统 `ReportEventW` 与 `ReadEventLogW`、[实时推送与拉取](../tests/guest/event_subscribe.c)、WinHttp Operational 清单事件、XPath 查询、导出与冷启动读回。未覆盖完整 Security 审计、远程日志收集或事件查看器。

本机 WMI 使用原版 `Winmgmt` 服务。重新提取安装模板并创建新实例，使用与系统注册表同一镜像的 `System32\wbem\Repository`，不要把运行中实例的仓库复制回模板。`sc.exe queryex Winmgmt` 查看宿主状态；[WMI 测试](../tests/wmi.py)（`extra.wmi`）在首次登录和冷重启后分别通过 `IWbemLocator` 连接 `ROOT`，用 WQL 枚举命名空间并读取 `ROOT\CIMV2` 的 `Win32_Process` 类定义。

动态查询 `SELECT ProcessId,ParentProcessId,SessionId,Name FROM Win32_Process` 由 `WmiPrvSE.exe` 中的原版 `cimwin32.dll` 执行。返回当前实例的 NT 进程而非 Linux 进程。可在同一实例运行 `build/tests/wmi.exe` 与 `ntemu ps` 对照；每次查询重新枚举，已退出的客户端不会留在下一次结果中。

`extra.wmi` 还通过 `IWbemServices::ExecMethod` 调用 `Win32_Process.Create` 启动测试子进程，用返回的 `ProcessId` 构造 `Win32_Process.Handle` 实例路径，调用 `GetOwner` 核对本机域和调用者账户，再调用 `Terminate`，检查指定的退出码以及后续枚举中该 PID 已消失。

`build/tests/wmi.exe --services` 用 WQL 枚举 `Win32_Service` 的 `Name`、`State`、`ProcessId` 和 `Started`，并通过 `Win32_Service.Name="NtemuRestart"` 调用 `StartService` 和 `StopService`。枚举会加载 `System32\tscfgwmi.dll` 及其依赖；旧模板需重新提取并创建新实例。

在独立测试实例中运行，需同目录的 `scm_restart.exe`。客户端只操作本次新建的按需启动服务，停止后删除注册。`extra.wmi` 对照原版 SCM 的状态和 PID，检查 Session 0 服务进程正常退出，并在冷重启后重复验证。

桌面启动等待控制台登录登记完成。内嵌登录客户端保留原版 LSASS 签发的交互令牌，连接控制台后通过系统通知向原版 LSM 登记。`guest.session` 从 LocalSystem 服务调用 `WTSEnumerateSessionsW` 和 `WTSQuerySessionInformationW`，核对 `Services`、活动 `Console`、桌面登录用户名和无效会话。仅覆盖本机控制台，不包含远程桌面或完整 Winlogon。

同一桌面登录中的进程可以用 `CLSCTX_LOCAL_SERVER` 激活已注册的类。[进程外 COM 测试](../tests/guest/com_local.c)使用原版 `CoRegisterClassObject`、`CoResumeClassObjects` 和 `CoCreateInstance`，通过 `IStream` 读回服务端 PID 和对象序号，并检查撤销后返回 `REGDB_E_CLASSNOTREG`。

`guest.com_local.sta` 在两个 STA 之间调用 `IStream::CopyTo`。服务端在注册类工厂的线程上运行消息泵；客户端同步等待期间，目标流的 `Write` 必须重入原调用线程。

`guest.com_local.cold` 不预启动进程。客户端在实例注册表 `HKLM\Software\Classes\CLSID` 下写入带引号的 `LocalServer32` 路径，首次激活由原版 DcomLaunch 启动服务端，再次激活复用该进程。默认使用当前控制台的桌面调用者身份，不支持从 AppContainer 冷启动桌面服务器。

`guest.com_local.runas` 和 `guest.com_local.runas-network` 用 `AppID\RunAs` 配置 `NT AUTHORITY\LocalService` 或 `NT AUTHORITY\NetworkService`。这类 `LocalServer32` 是 Session 0 的普通进程，不需要创建 SCM 服务。`guest.com_local.runas-missing` 验证不存在的账户返回 `CO_E_RUNAS_LOGON_FAILURE`。不支持指定用户名、密码的启动。

`guest.service_pe` 从具备 `SeTcbPrivilege` 的 LocalSystem 服务查询 `WTSQueryUserToken`，与桌面客户端核对用户 SID 和登录 LUID；普通桌面调用者不能取得该令牌。`guest.com_local.runas-interactive` 验证 `AppID\RunAs="Interactive User"` 在已登录的控制台会话启动并复用进程。

`guest.com_local.restricted` 和 `guest.com_local.restricted_service` 使用 `CreateRestrictedToken` 创建写受限客户端。冷启动的 `LocalServer32` 进程保留调用者的限制 SID，客户端和服务端均可读取但不能写入 `HKCU\Software`。激活服务时，服务仍以 SCM 配置的账户运行，客户端调用前后的写入限制不变。

`guest.com_local.low` 验证低完整性、无包且不带限制 SID 的调用者冷启动同样为低完整性的桌面服务器。`guest.com_local.low-service` 验证允许低完整性执行的 AppID：服务继续使用 SCM 的系统账户，调用前后客户端都不能写入中完整性的用户配置。

`guest.com_local.container` 和 `guest.com_local.lpac` 使用原版 `CreateAppContainerToken` 为未打包的客户端创建包令牌。LPAC 退出 ALL APPLICATION PACKAGES 授权，并显式请求 `lpacCom`、`registryRead` 和 `lpacIdentityServices`。服务的 AppID 向该包 SID 授予本地启动、激活和访问权限，执行标签为低。测试核对包身份、服务 PID、重复调用和客户端写入限制。不包含 MSIX 安装或包内服务器激活。协议 45 需要新 server。

`guest.com_local.surrogate` 将类登记为 `InprocServer32`，并把对应 AppID 的 `DllSurrogate` 设为空字符串。指定 `CLSCTX_LOCAL_SERVER` 时由原版 `System32\dllhost.exe` 承载 DLL；测试核对宿主路径、桌面登录和连续两次激活的进程。旧模板请重新提取并新建实例。

`guest.com_local.service` 将 CLSID 关联到 AppID，在 AppID 的 `LocalService` 值中指定服务名。桌面客户端首次激活时由原版 SCM 按需启动 Session 0 的服务。测试核对 SCM 报告的 PID、两次调用的账户 SID、登录 ID 和序号，再通过 SCM 停止服务并检查类已撤销。

`LocalService` 是注册表值名，不指定服务的运行账户。启用服务 SID 的独立进程服务可以使用 LocalSystem、LocalService 或 NetworkService；后两种账户分别由 `guest.com_local.localservice` 和 `guest.com_local.networkservice` 验证。

`guest.com_local.shared` 通过两个独立的 AppID 按需启动同组的两个 LocalSystem 服务。两个类工厂在同一个原版 `svchost.exe` 内运行；第一个服务停止并撤销类工厂后，第二个仍能在原进程中创建新对象。

DirectWrite 通过 `\BaseNamedObjects\FontCachePort` 直接连接 LocalService 下的 `FontCache`，不是经 EPM 解析的 RPC 服务。安装根需要 `System32\FntCache.dll`。新实例初始化时会把桌面账户加入本地 `BUILTIN\Users`，以满足监听端口的访问权限。升级旧实例时重新提取模板并指定新的 `--instance`；仅重编译不会更新已有实例的 SAM、文件或自动启动配置。

原版 `Themes` 服务在 LocalSystem 下监听 `\ThemeApiPort`。安装模板需要 `System32\themeservice.dll`，更新模板后使用新实例。`sc.exe queryex Themes` 显示运行只表示服务已启动，不表示交互桌面已启用 Aero。桌面主题选择见[桌面指南](desktop.md)。

新实例沿用镜像的自动启动配置，控制台登录时由同版本的 `UXInit.dll` 登记主题会话。只有明确禁用 Themes 才跳过主题初始化。手动启动（`demand`）即使服务尚未运行也可以加载 Aero，单独停止服务不会卸载已发布的样式。

在同一持久实例中选择启动类型，**下次冷启动生效**。以下命令用于已停止的实例；若运行时正在运行，改用 `exec`，然后关闭并重启该实例。

```bash
ntemu run --instance DIR sc.exe qc Themes
ntemu run --instance DIR sc.exe config Themes start= disabled  # 下次登录使用经典模式
ntemu run --instance DIR sc.exe config Themes start= auto      # 下次登录恢复默认
```

LSASS 独立启动。登录客户端通过 `LogonUserW` 完成内建服务账户和桌面 Administrator 登录。SCM 启动 PE 服务时使用其真实主令牌或 LSASS 签发的服务令牌。KeyIso 由已运行的 `lsass.exe` 加载，停止 KeyIso 不会退出 LSASS。同登录内存保护限同一个 server。

## 服务配置和生命周期

同一运行时的客户端共用一个 SCM。通过服务管理 API 创建和修改服务，不要依靠直接改写注册表刷新运行中的服务数据库。配置保存在[实例](usage.md#实例隔离)注册表，冷启动可以读回。同一实例不能同时运行两套 SCM。要查询当前会话而非另开一次运行，用 `ntemu exec --profile NAME sc.exe queryex 服务名` 或改用 `--instance DIR`。

`svchost.exe` 根据服务组、账户和 `Parameters\ServiceDll` 加载 DLL，允许符合条件的服务共享进程。停止一个服务不意味着整个宿主退出。`WaitServiceState` 使用 Windows 发布的 WNF 状态。`DeleteService` 标记删除；服务停止且最后的引用释放后才能重新使用名称。

对于[软件驱动](testing.md#软件驱动)，用 `CreateServiceW` 指定 `SERVICE_KERNEL_DRIVER`、`SERVICE_DEMAND_START` 和 Windows 路径（如 `C:\Windows\System32\drivers\driver_files.sys`）。`StartServiceW` 由原版 SCM 代为加载，客户端需要服务的 `SERVICE_START` 权限，无需自行启用 `SeLoadDriverPrivilege`。用 `QueryServiceStatusEx` 查询驱动状态，不要等待用户态服务 PID。关闭设备句柄后通过 `ControlService(SERVICE_CONTROL_STOP)` 卸载，再用 `DeleteService` 删除注册。

[进程监管](../src/server/handle_process.cpp)区分进程附着、监听端口、早期自动启动完成和单个服务的就绪状态。SCM 异常退出时回收该代 worker，不重放旧 RPC 请求。应用应重新打开失效的句柄。

共享运行时不会在最后一个桌面程序退出后自动停止。用 `ntemu shutdown --profile NAME` 或 `ntemu shutdown --instance DIR` 显式关机；`run` 则在一次运行结束时收尾。关机时 server 向 SCM 的控制台处理函数投递 `CTRL_SHUTDOWN_EVENT`，Windows 负责通知接受关机控制的服务。关机等待有上限；超时或进程异常时强制回收。启用 [systemd 用户套接字](usage.md#systemd-用户套接字激活)后，下次连接可启动新运行时，这与 Windows 服务的按需启动是两回事。

## CSR：启动期的另一条路径

CSR 不经过 LRPC 或 SCM。每个 kernel server 分别为 Session 0 和 1 保留 `\Windows\ApiPort` 和 `\Sessions\1\Windows\ApiPort`。首次连接按需启动该会话的 [LocalSystem 原生宿主](../src/host/csr_host.cpp)。连接信息中的 PID 指向可打开、可等待的 NT 进程，不是 Linux PID。没有执行镜像内的 `csrss.exe`。

`SharedSection` 是 [Session 的只读静态节](../src/services/csr_section.cpp)，不会随首个客户或宿主退出而销毁。LPC 连接视图则属于单次连接。原版 ntdll 在发送前已转换捕获指针，宿主按[连接视图](../src/services/csr_capture.hpp)检查范围和偏移。`ClientConnect` 登记模块，USER 共享表由客户端映射；BaseSrv 创建通知校验已有子进程，不再创建进程。控制台仍由 ConDrv 和 console host 处理。

启动时应用直接解析 EXE 清单并应用 DPI 声明。显式 `CreateActCtxW` 由 CSR 异步解析，客户端映射独立的只读结果。两者共用 [WinSxS 绑定规则](../src/memory/sxs.cpp)；缺失必需依赖时不生成部分上下文，缺失可选依赖不阻止构建。未知 API 的 `ReturnValue` 是 `STATUS_NOT_SUPPORTED`，与传输错误不同。

宿主异常退出会使旧端口断开；新连接可启动下一代宿主。不会重放请求或替换 DLL 缓存的旧端口，已启动的应用可能需要重新启动。

## 按症状定位

构建、CTest 套件和筛选方式见[测试](testing.md)。先记录调用 API、错误码、实例和 root，再选择对应场景；仅有一条可选接口探测失败的日志不足以判定根因。

| 症状 | 先检查 | 回归入口 |
| --- | --- | --- |
| Win32 启动或 USER32 连接失败 | `exec --log 3 --trace csr.log` 的 `[csr]`，区分连接、传输、API 结果与本地映射 | `guest.csr`、[跨客户 Session 与宿主重启](../tests/csr_session.py) |
| 端口能连但调用失败 | bind 接口版本、语法、方法号、上下文所属关联 | `host.lrpc_codec`、`guest.lrpc_host`、`guest.lsa` |
| 服务可见但启动失败或删除未完成 | 配置类型、账户、依赖、调度器注册、状态和未关闭句柄 | [独立 PE 服务](../tests/service_pe.sh) |
| PID 不一致、宿主未退出或意外重启 | 是否同一 server、端点代次、其他客户及注册表 peer | [宿主生命周期](../tests/host_lifecycle.sh)、[server 异常退出](../tests/server_orphan.sh) |
| 多应用代理串用或 PAC 等待期间 SCM 卡住 | 调用进程配置和代理 worker，区分端点解析与代理执行 | [代理隔离](../tests/proxy_isolation.py)、[PAC 与 SCM 并发](../tests/pac_scm.py) |
