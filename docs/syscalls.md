# NT 系统调用覆盖情况

下表按 `src/*/nt_*.cpp` 的 `NTSYS(...)` 注册名分组，与 Windows 11 x64 Build 26300 的 ntdll 导出对照。
源码注册名、DLL 导出和实际绑定的服务是三个不同集合。例如，源码有 `NtQueryValueKeyEx`，但该镜像的 ntdll 没有此导出。

- 用 `./build/ntemu --log 1 tools/hello.exe` 查看当前镜像的 `[syscall] ntdll.dll` 统计。`src/runtime/syscall.cpp` 只统计可识别服务号的 `Nt*` stub，再按名称匹配 handler。
- `win32u.dll` 在映射时单独绑定，不计入 ntdll 统计。USER32/GDI32 支持基础窗口、消息分派、DC 和软件绘图。
- 未绑定的服务由 `dispatch_syscall` 返回 `STATUS_NOT_IMPLEMENTED`（每个服务首次触发时在 `--log >= 1` 下提示一次）。
- “已实现”只表示存在 handler；各分组中仍标注为占位的 handler 仍是固定返回值实现。

## 已实现

### 文件、设备与 Section

- `NtClose` `NtCreateFile` `NtOpenFile` `NtReadFile` `NtWriteFile`
- `NtCopyFileChunk`：普通磁盘文件按显式偏移复制，内联完成并通知事件；不支持 oplock key。
- `NtCreateNamedPipeFile`：基础管道创建、读写与对端关闭，见 `tests/guest/pipes.c`。
- `NtFlushBuffersFile` `NtFlushBuffersFileEx` `NtCancelIoFile`
- `NtCancelIoFileEx`：提交取消后返回，原请求独立完成；调用方须等到通知后再重用缓冲区。达到挂起请求上限时，新请求返回 `STATUS_INSUFFICIENT_RESOURCES`，已提交请求仍可取消。
  取消与正常完成并发时，原请求仍可成功。最终状态发布前已写入传输字节数；事件唤醒与 IOCP 包对应同一份完成结果。
- `NtLockFile` `NtUnlockFile`：磁盘文件支持共享和独占字节范围锁。要求立即失败时冲突返回 `STATUS_LOCK_NOT_GRANTED`；否则同步等待或异步挂起。解锁或持锁进程退出后唤醒可获锁请求，异步等待可取消。
- `NtQueryInformationFile` `NtSetInformationFile`：磁盘文件和管道的完成端口关联由同一打开实例的跨进程副本共享。替换关联不改变已挂起请求的端口及完成键。
  重命名替换检查目标的删除共享权限。独立打开保留各自的文件位置，`FileNameInformation` 随同一路径的重命名更新。可撤销删除未决；被替换的旧句柄关闭时不会删除新文件。
- `NtQueryAttributesFile` `NtQueryFullAttributesFile` `NtQueryVolumeInformationFile`
- `NtQueryInformationByName`：FileStatInformation / FileStatBasicInformation；`NtSetInformationObject`：继承与保护关闭标志。
- `NtNotifyChangeDirectoryFile` `NtNotifyChangeDirectoryFileEx`：普通和扩展记录、子树相对路径、名称与元数据过滤、取消和溢出重枚举。跨批次移动可能拆成删除与新增；已删除对象的扩展元数据不完整。大小和写入过滤共用修改事件。
  目录在监听树内移动后使用新相对路径，移出后停止报告其子项。支持跨进程变更、可警报等待中的 APC、IOCP 及最后句柄关闭时取消异步通知。
- `NtQueryDirectoryFile` `NtQueryDirectoryFileEx` `NtDeviceIoControlFile` `NtFsControlFile`
- `NtCreateSection` `NtCreateSectionEx` `NtOpenSection` `NtMapViewOfSection` `NtMapViewOfSectionEx`
- `NtUnmapViewOfSection` `NtUnmapViewOfSectionEx` `NtQuerySection` `NtExtendSection` `NtAreMappedFilesTheSame`

说明：目录枚举支持常用的目录信息类（Directory/Full/Both/Names/IdBoth/IdFull/IdExtd），
按句柄缓存首次查询的 `FileName` 搜索表达式，并支持重启扫描、单条返回以及 kernelbase
使用的 DOS 通配符字符（`<`、`>`、`"`）。

### 内存与地址空间

- `NtAllocateVirtualMemory` `NtAllocateVirtualMemoryEx` `NtFreeVirtualMemory`
- `NtProtectVirtualMemory` `NtQueryVirtualMemory` `NtFlushVirtualMemory` `NtFlushInstructionCache`
- `NtReadVirtualMemory` `NtReadVirtualMemoryEx` `NtWriteVirtualMemory`
- `NtGetWriteWatch` `NtResetWriteWatch` `NtLockVirtualMemory` `NtUnlockVirtualMemory`
- `NtSetInformationVirtualMemory`

### 进程、线程与令牌

- `NtCreateJobObject` `NtOpenJobObject` `NtAssignProcessToJobObject` `NtIsProcessInJob` `NtTerminateJobObject`
- `NtQueryInformationJobObject` `NtSetInformationJobObject`：活动进程限制、嵌套继承、脱离、最后句柄关闭终止、进程列表与完成端口通知。未支持 CPU 和内存配额。
  活动进程上限按保留的每一级 Job 检查。显式脱离需要允许 `BREAKAWAY_OK`，`SILENT_BREAKAWAY_OK` 则自动脱离；未允许脱离的外层仍约束子进程。

- `NtCreateUserProcess` `NtCreateThreadEx` `NtOpenProcess` `NtOpenThread`
- `NtTerminateProcess` `NtTerminateThread` `NtSuspendThread` `NtResumeThread`
- `NtGetContextThread` `NtSetContextThread` `NtContinue` `NtContinueEx` `NtRaiseException`
- `NtQueryInformationProcess` `NtSetInformationProcess` `NtQueryInformationThread` `NtSetInformationThread`
- `NtGetCurrentProcessorNumber` `NtGetCurrentProcessorNumberEx`
- `NtOpenProcessToken` `NtOpenProcessTokenEx` `NtOpenThreadToken` `NtOpenThreadTokenEx`
- `NtQueryInformationToken` `NtAdjustPrivilegesToken` `NtDuplicateToken` `NtAdjustGroupsToken` `NtPrivilegeCheck` `NtAccessCheck`
- `NtAccessCheckByType`：无对象类型列表的普通 ACE 检查。
- `NtSetThreadExecutionState`

支持本进程主令牌、模拟令牌复制和 `ThreadImpersonationToken` 设置与撤销；有效线程伪令牌优先查询模拟身份。`NtImpersonateThread` 不支持。`NtRaiseException` 已接入 x64 用户态异常分发，
由 `tests/guest/seh.c` 和 `unhandled.c` 覆盖恢复与未捕获退出。
主线程、新线程和工作线程分别保留栈空间并提交栈顶。逐页探栈移动保护页并更新 `TEB.StackLimit`，耗尽时分发 `STATUS_STACK_OVERFLOW`。普通保护页首次访问分发 `STATUS_GUARD_PAGE_VIOLATION`，随后恢复原保护。

### 同步、等待与事件

- `NtCreateEvent` `NtOpenEvent` `NtSetEvent` `NtResetEvent` `NtClearEvent` `NtPulseEvent` `NtQueryEvent`
- `NtCreateMutant` `NtOpenMutant` `NtReleaseMutant` `NtQueryMutant`
- `NtCreateSemaphore` `NtOpenSemaphore` `NtReleaseSemaphore` `NtQuerySemaphore`
- `NtWaitForSingleObject` `NtWaitForMultipleObjects` `NtSignalAndWaitForSingleObject`
- `NtWaitForAlertByThreadId` `NtAlertThreadByThreadId` `NtAlertThreadByThreadIdEx`：支持本进程地址等待和唤醒。
- `NtDelayExecution` `NtYieldExecution` `NtAlertThread` `NtAlertResumeThread` `NtTestAlert`：支持同进程警报和可警报等待。
- `NtQueueApcThread` `NtQueueApcThreadEx` `NtQueueApcThreadEx2`：同进程普通用户 APC；不支持预留对象或特殊标志。
- `NtCreateTimer` `NtOpenTimer` `NtSetTimer` `NtSetTimerEx` `NtCancelTimer` `NtQueryTimer`：命名、手动/自动复位、周期与设置线程 APC；不支持唤醒系统或随时钟调整重算绝对期限。

### 系统信息、时间、区域设置与对象目录

- `NtQuerySystemInformation` `NtQuerySystemInformationEx` `NtSetSystemInformation`
- `NtQuerySystemTime` `NtQueryPerformanceCounter` `NtQueryTimerResolution` `NtSetTimerResolution`
- `NtAllocateLocallyUniqueId` `NtQueryDefaultLocale` `NtSetDefaultLocale`
- `NtQueryDefaultUILanguage` `NtQueryInstallUILanguage` `NtSetDefaultUILanguage`
- `NtInitializeNlsFiles` `NtGetNlsSectionPtr` `NtGetMUIRegistryInfo`
- `NtOpenDirectoryObject` `NtCreateDirectoryObject` `NtCreateDirectoryObjectEx` `NtQueryDirectoryObject`
- `NtCreateSymbolicLinkObject` `NtOpenSymbolicLinkObject` `NtQuerySymbolicLinkObject`

对象名称按目录逐级解析，默认区分大小写，支持 `OBJ_CASE_INSENSITIVE`、目录句柄相对名称、链接重解析和循环检测。`Local` 指向进程会话的 `BaseNamedObjects`，`Global` 指向根下的 `BaseNamedObjects`。服务会话 0 直接使用根目录，交互会话 1 使用 `\Sessions\1`。非永久目录在最后一个句柄关闭且子项释放后回收。
- `NtDeletePrivateNamespace` `NtDisplayString` `NtFlushProcessWriteBuffers`
- `NtQueryLicenseValue` `NtQuerySystemEnvironmentValueEx` `NtSetSystemEnvironmentValueEx`
- `NtApphelpCacheControl` `NtManageHotPatch` `NtIsUILanguageComitted`
- `NtQuerySecurityObject` `NtQuerySecurityAttributesToken`

### 注册表

同一 Windows 根目录下，不同 server 可以共用注册表。已连接的注册表 peer 会使 owner 在本地客户退出后继续运行。

- `NtOpenKey` `NtOpenKeyEx` `NtOpenKeyTransacted` `NtOpenKeyTransactedEx` `NtCreateKey` `NtCreateKeyTransacted`
- `NtDeleteKey` `NtDeleteValueKey` `NtSetValueKey` `NtQueryValueKey` `NtQueryValueKeyEx`
- `NtEnumerateKey` `NtEnumerateValueKey` `NtQueryKey` `NtRenameKey` `NtQueryMultipleValueKey` `NtFlushKey`
- `NtNotifyChangeKey` `NtNotifyChangeMultipleKeys` `NtSetInformationKey` `NtSetSecurityObject`
- `NtCreateRegistryTransaction` `NtOpenRegistryTransaction` `NtCommitRegistryTransaction` `NtRollbackRegistryTransaction`
- `NtLoadKey` `NtLoadKey2` `NtLoadKeyEx` `NtUnloadKey` `NtUnloadKey2` `NtSaveKey` `NtSaveKeyEx` `NtRestoreKey` `NtReplaceKey`

原始 `SYSTEM`、`SOFTWARE`、`SAM`、`SECURITY`、`DEFAULT` 和用户 hive 以只读 mmap 方式按需查询。
server 按 canonical root 管理共享 RegistryTree，guest 修改写入稀疏内存 overlay，并使用
`<root>/.ntemu/registry/registry.log` 保存校验过的二进制变更记录和 snapshot。`NtFlushKey` 等待日志同步，
原始 Windows hive 不会被修改。`CurrentControlSet` 作为链接解析到 `Select\Current` 选定的控制集。
键句柄可复制和继承。通知支持同步等待、异步 event/APC、子树过滤和一个从键。`NtSetInformationKey` 支持写入时间。
WOW64 处理 Software、Classes 及常用共享例外；用户 Classes 可来自 `UsrClass.dat`，HKCR 合并由 Win32 层处理。
注册表与磁盘文件按打开时的有效令牌检查权限，不追溯修改已授予的句柄。支持固定用户 SID、可调整的组和特权、所有者、普通允许/拒绝 ACE、通用权限映射、`MAXIMUM_ALLOWED` 与对象/容器继承。磁盘文件通过 Linux 扩展属性保存描述符。未支持 SACL 与条件 ACE；模拟器不提供宿主隔离。
注册表事务在提交时一次发布；其他写入会使并发事务冲突。事务内不支持通知和 hive 操作，不提供通用 KTM。
动态挂载仅在会话内有效；保存需要空目标文件，恢复限 overlay 键，替换限动态挂载并要求备份路径不存在。

### CSR / ALPC

`GetConsoleProcessList` 枚举当前控制台附着的 NT 进程 ID，缓冲区不足时返回所需元素数。继承控制台的子进程与父进程互相可见，新建或隐藏控制台独立枚举；分离进程没有控制台列表。

`AttachConsole` 支持 `ATTACH_PARENT_PROCESS` 或同实例的活动 NT PID。`FreeConsole` 释放当前附着，`AllocConsole` 分配独立隐藏控制台，不启动原版 `conhost.exe`。已附着时不能重复分配或附着。

`GenerateConsoleCtrlEvent` 支持同一控制台内广播 Ctrl+C、Ctrl+Break，以及按 `CREATE_NEW_PROCESS_GROUP` 组 ID 定向发送 Ctrl+Break。非零组 ID 不投递 Ctrl+C。处理器在独立 Windows 线程上运行；`SetConsoleCtrlHandler` 的忽略标志和默认处理由原版 KernelBase 处理。

终端输入启用 `ENABLE_PROCESSED_INPUT` 时，即使没有挂起的读取，Ctrl+C 也会广播控制事件。正在等待输入的 `ReadConsoleW` 丢弃未完成行，成功返回零字符并设置 `ERROR_OPERATION_ABORTED`。关闭处理模式后 Ctrl+C 作为字符 `0x03` 读取。此行为针对终端输入字节，不转发外部 `kill -INT`。

每个 NT 会话独立持有只读 `SharedSection` 和 `ApiPort`。CSR 在客户侧处理 USER32 连接、创建子进程通知和 SxS 激活上下文查询，不运行独立 CSR 进程。短接收缓冲区返回 `STATUS_BUFFER_TOO_SMALL` 并报告所需字节数，不执行请求；未支持的 API 通过回复的 `ReturnValue` 报错。

系统服务运行在非交互会话 0，普通程序默认进入活动控制台会话 1，控制台的创建与分离不改变会话。交互会话默认桌面为 `WinSta0\Default`。支持窗口站和桌面的创建、打开、枚举、查询、绑定及 `STARTUPINFO.lpDesktop` 选择；窗口站绑定到进程，桌面绑定到线程。尚不支持动态登录、切换输入桌面和完整安全描述符检查。

线程可用 `PeekMessageW` 建立队列，接收同会话其他线程或进程通过 `PostThreadMessageW` 投递的消息。支持按编号过滤、非移除查看、`GetMessageW` 阻塞读取、`WM_QUIT`、`WaitMessage`、`GetQueueStatus` 和 `MsgWaitForMultipleObjectsEx`（含等待全部、可警醒等待及已查看输入）。支持空菜单和 `WM_TIMER` 分派回调，不含定时器调度。

可注册 Unicode 窗口类，创建顶层窗口、子窗口与 `HWND_MESSAGE` 消息窗口，处理创建及销毁回调、发送和投递窗口消息、枚举和查找窗口、查询与修改窗口属性。跨线程同步发送允许被调用线程回发消息。跨进程不提供通用指针参数封送。交互桌面的可见顶层窗口在 X11/XWayland 或 Wayland 上独立呈现；子窗口在所属顶层窗口内绘制，桌面与消息窗口不映射。支持矩形失效、`WM_PAINT`、基础非客户区和键鼠消息。X11 还支持窗口区域、分层窗口全局透明度与颜色键、主显示器相对坐标。

`NTSVCS`、`EPMAPPER`、`DNSRESOLVER` 和 `NTEMU-WINHTTP` 使用原生宿主的普通 ALPC 端口。SCM 使用 LocalSystem，EPM 与 DNS 配置查询共用 NetworkService，WinHTTP 使用 LocalService。EPM 按本代监听记录匹配接口和版本，可解析 SCM 和 DNS 端点。WinHTTP 的环境代理按调用进程隔离，等待本地 PAC 下载期间其他客户仍可查询 SCM。

`LSASSPIRPC` 与 SCM 共用 LocalSystem 宿主。`GetUserNameExW` 按调用进程身份返回名称，不使用宿主身份。SSPI 目录中的名称和说明位于调用进程的一块私有内存中，释放 RPC 消息后仍然有效，使用 `LsaFreeReturnBuffer` 一次释放。此端点不提供完整 LSASS 认证。

`NtAlpcConnectPortEx` 对服务端安全描述符仅支持一条无条件允许 `READ_CONTROL | PORT_CONNECT` 的 ACE。按监听进程身份或已发布端点的服务 SID 匹配；DNSAPI 要求的 Dnscache SID 不授予同宿主的 EPM。普通 `NtAlpcConnectPort` 的 RequiredServerSid 仍只匹配进程身份。

COM 本地解析器支持同一用户的动态 LRPC 端点，要求端点所属进程与注册者一致。`LSAPOLICYLOOKUP` 支持本地账户域查询。OLE 窗口注册限定同桌面的窗口所有者，撤销或销毁窗口后不再提供目标引用。

SCM 通过 `CurrentControlSet\Services` 读取服务配置。支持 `OpenServiceW`、`QueryServiceConfigW`、`QueryServiceStatus[Ex]` 和 `EnumServicesStatus[Ex]W` 的本地查询。配置存在不表示已启动：仅已发布的内置服务端点报告运行和实际宿主 PID。打开 `WinHttpAutoProxySvc` 仍会按需启动代理宿主；枚举不会启动服务。

`StartServiceW` 支持以 `SERVICE_START` 权限无参数启动已实现的原生服务。重复启动返回 `ERROR_SERVICE_ALREADY_RUNNING`。同一 SCM 实例中的查询与枚举共享运行状态；运行宿主异常退出后，旧句柄可查询到停止、PID 为零和 `ERROR_PROCESS_ABORTED`，重新启动后指向新宿主。

本地 `CreateServiceW`、`ChangeServiceConfigW` 和 `DeleteService` 通过注册表保存配置；已标记删除的服务在停止且最后一个管理句柄关闭后删除。独立进程服务支持 LocalSystem、绝对 DOS 可执行文件路径、无参数、无依赖的按需启动。`StartServiceCtrlDispatcherW` 接收启动和停止控制，`RegisterServiceCtrlHandlerExW` 注册处理器，`SetServiceStatus` 报告状态，客户端用 `ControlService` 请求停止。`tests/service_pe.sh` 在临时 Windows 根目录验证这条路径。

同一 Windows 根目录的不同 server 共享服务配置，不共享运行状态或 PID。另一实例修改或删除配置不会终止本实例中已启动的 PE；原有句柄仍可查询运行状态，新打开按当前配置处理。删除标记和管理句柄计数只在本实例内协调。

启动者退出不会中止其他本地应用正在使用的服务。最后一个普通应用退出后有 300 毫秒重连宽限期，随后 SCM 向接受停止控制的独立 PE 发送 STOP，2 秒后强制回收尚未退出的服务进程，再关闭原生宿主。已开始的停止不会因重连撤销。其他 server 的注册表连接只保留注册表 owner，不保留其本地服务。

- `NtCreatePort` `NtConnectPort` `NtListenPort` `NtAcceptConnectPort` `NtCompleteConnectPort`
- `NtRequestPort` `NtRequestWaitReplyPort` `NtReplyPort` `NtReplyWaitReceivePort` `NtReplyWaitReceivePortEx`
- `NtAlpcCreatePort` `NtAlpcConnectPort` `NtAlpcConnectPortEx` `NtAlpcAcceptConnectPort` `NtAlpcSendWaitReceivePort` `NtAlpcCancelMessage` `NtAlpcDisconnectPort`
- `NtAlpcImpersonateClientOfPort`：仅同会话同用户的活动请求可取得标识级线程令牌，不支持跨身份模拟。
- `NtAlpcCreatePortSection` `NtAlpcDeletePortSection` `NtAlpcCreateSectionView` `NtAlpcDeleteSectionView`

同一 server 内支持双向请求、应答配对、等待超时及断开唤醒。ALPC 支持单句柄与共享视图属性；不支持传统 LPC 连接视图及完整安全上下文。CSR 初始化应答与通用端口传输分开处理。

### WNF

- `NtCreateWnfStateName` `NtDeleteWnfStateName` `NtDeleteWnfStateData`
- `NtUpdateWnfStateData` `NtQueryWnfStateData`
- `NtSetWnfProcessNotificationEvent` `NtSubscribeWnfStateChange` `NtUnsubscribeWnfStateChange`
- `NtGetCompleteWnfStateSubscription`

说明：当前在进程内维护一张 WNF 状态表，支持名称创建/删除、状态数据覆盖与查询以及
变更序号；支持进程内事件订阅和合并通知，不支持跨进程投递及名称信息查询。

### 对象、句柄与查询

- `NtDuplicateObject` `NtQueryObject`

`NtDuplicateObject` 支持进程内复制、`DUPLICATE_CLOSE_SOURCE`、`DUPLICATE_SAME_ACCESS` 和继承属性。
跨进程复制要求两端属于同一 server，双方真实进程句柄都具有 `PROCESS_DUP_HANDLE` 或 `GENERIC_ALL`，调用方可以是第三个进程。
可传递磁盘文件、管道、Section、事件、互斥体、信号量、计时器、IOCP、注册表键及注册表事务；不能借复制扩大注册表对象权限。
跨进程 `DUPLICATE_CLOSE_SOURCE` 支持暂存和已使用的句柄，受保护的源拒绝移动。稳定命中本地缓存时无需向 server 查询句柄。
`ObjectBasicInformation` 区分已领取的句柄和逻辑引用。暂存副本、查询本身和挂起 I/O 持有的文件及事件计入引用，不模拟 Windows x64 句柄表的批量引用偏置。映射视图保留后备存储，不延长 Section 名称的寿命。

`NtQueryObject` 支持基本信息、对象名、对象类型和句柄标志信息类。

### I/O 完成端口

- `NtCreateIoCompletion` `NtOpenIoCompletion` `NtQueryIoCompletion` `NtSetIoCompletion`
  `NtRemoveIoCompletion` `NtRemoveIoCompletionEx`：手动投递、深度查询、单包及批量提取、超时。
  支持可警报批量移除及文件关联；未实施工作线程并发配额。
- `NtCreateWaitCompletionPacket` `NtAssociateWaitCompletionPacket` `NtCancelWaitCompletionPacket`：
  支持事件、信号量和进程/线程结束通知，一次关联投递一次；不支持互斥体。
- `NtCreateTimer2` `NtSetTimer2` `NtCancelTimer2`：匿名计时器、重设与取消，支持线程池等待超时。
- `NtCreateWorkerFactory` `NtQueryInformationWorkerFactory` `NtSetInformationWorkerFactory`
  `NtReleaseWorkerFactoryWorker` `NtShutdownWorkerFactory` `NtWaitForWorkViaWorkerFactory`
  `NtWorkerFactoryWorkerReady`：当前进程内的线程池工作、等待和定时回调；不支持完整调度策略及 ALPC 延迟工作。

### 其余占位或部分实现

- `NtCreateEventPair`：返回未实现。
- `NtQuerySecurityAttributesToken`：本地令牌没有应用包身份或声明，枚举返回空列表，指定名称时返回 `STATUS_NOT_FOUND`。

## 未实现

以下名称存在于该 ntdll 导出表，但没有对应 `NTSYS` handler。按功能分组列出。

### 文件、目录、设备与管道

`NtCancelSynchronousIoFile` `NtCreateMailslotFile`
`NtDeleteFile` `NtNotifyChangeDirectoryFile`
`NtNotifyChangeDirectoryFileEx` `NtQueryEaFile`
`NtSetEaFile` `NtQueryQuotaInformationFile` `NtSetQuotaInformationFile`
`NtSetVolumeInformationFile` `NtReadFileScatter` `NtWriteFileGather` `NtSetInformationSymbolicLink`
`NtGetCachedSigningLevel` `NtSetCachedSigningLevel` `NtSetCachedSigningLevel2` `NtTranslateFilePath`
`NtSetSystemEnvironmentValue` `NtQuerySystemEnvironmentValue` `NtEnumerateSystemEnvironmentValuesEx`

### 注册表与 Atom

`NtAddAtom` `NtAddAtomEx` `NtDeleteAtom` `NtFindAtom` `NtQueryInformationAtom`
`NtCompactKeys` `NtCompressKey` `NtFreezeRegistry` `NtThawRegistry` `NtInitializeRegistry`
`NtLoadKey3` `NtUnloadKeyEx` `NtLockRegistryKey` `NtQueryOpenSubKeys` `NtQueryOpenSubKeysEx`
`NtSaveMergedKeys` `NtCreatePrivateNamespace` `NtOpenPrivateNamespace`

### 同步、等待、定时器与 APC

`NtAlertMultipleThreadByThreadId` `NtWaitForMultipleObjects32`
`NtCreateIRTimer` `NtSetIRTimer`
`NtCreateKeyedEvent` `NtOpenKeyedEvent` `NtReleaseKeyedEvent` `NtWaitForKeyedEvent`
`NtOpenEventPair` `NtSetHighEventPair` `NtSetLowEventPair` `NtSetHighWaitLowEventPair`
`NtSetLowWaitHighEventPair` `NtWaitHighEventPair` `NtWaitLowEventPair`
`NtSetEventBoostPriority` `NtSetEventEx`

### 进程、线程、Job、调试与 Worker

`NtCreateProcess` `NtCreateProcessEx` `NtCreateThread` `NtSuspendProcess` `NtResumeProcess`
`NtGetNextProcess` `NtGetNextThread` `NtCreateProcessStateChange` `NtCreateThreadStateChange`
`NtChangeProcessState` `NtChangeThreadState` `NtRaiseHardError` `NtSetDefaultHardErrorPort`
`NtCreateJobSet`
`NtCreateDebugObject` `NtDebugActiveProcess` `NtDebugContinue`
`NtQueryDebugFilterState` `NtSetDebugFilterState` `NtSetInformationDebugObject` `NtRemoveProcessDebug`
`NtWaitForDebugEvent` `NtCreateProfile` `NtCreateProfileEx` `NtStartProfile` `NtStopProfile`
`NtSetIntervalProfile` `NtQueryIntervalProfile` `NtPssCaptureVaSpaceBulk` `NtAcquireProcessActivityReference`

### 内存、物理页、Enclave 与分区

`NtAllocateUserPhysicalPages` `NtAllocateUserPhysicalPagesEx` `NtFreeUserPhysicalPages`
`NtMapUserPhysicalPages` `NtMapUserPhysicalPagesScatter` `NtAllocateReserveObject`
`NtCreateEnclave` `NtInitializeEnclave` `NtLoadEnclaveData` `NtTerminateEnclave` `NtCallEnclave`
`NtCreatePagingFile`
`NtCreateCpuPartition` `NtOpenCpuPartition` `NtQueryInformationCpuPartition`
`NtSetInformationCpuPartition` `NtManagePartition` `NtCreatePartition` `NtOpenPartition`
`NtReplacePartitionUnit`

### 对象、句柄与查询


### 安全、令牌与审计

`NtAccessCheckAndAuditAlarm` `NtAccessCheckByTypeAndAuditAlarm`
`NtAccessCheckByTypeResultList` `NtAccessCheckByTypeResultListAndAuditAlarm`
`NtAccessCheckByTypeResultListAndAuditAlarmByHandle`
`NtAdjustTokenClaimsAndDeviceGroups` `NtCompareObjects` `NtCompareSigningLevels` `NtCompareTokens`
`NtCreateLowBoxToken` `NtCreateToken` `NtCreateTokenEx` `NtFilterToken` `NtFilterTokenEx`
`NtImpersonateAnonymousToken` `NtImpersonateClientOfPort`
`NtPrivilegeObjectAuditAlarm` `NtPrivilegedServiceAuditAlarm` `NtQuerySecurityPolicy`
`NtRevertContainerImpersonation` `NtCloseObjectAuditAlarm`
`NtDeleteObjectAuditAlarm` `NtOpenObjectAuditAlarm`

### ALPC 与端口

`NtCreateWaitablePort` `NtReplyWaitReplyPort` `NtQueryInformationPort` `NtQueryPortInformationProcess`
`NtReadRequestData` `NtWriteRequestData`
`NtRegisterProtocolAddressInformation` `NtRegisterThreadTerminatePort` `NtSecureConnectPort`
`NtAlpcCreateResourceReserve` `NtAlpcDeleteResourceReserve` `NtAlpcCreateSecurityContext` `NtAlpcDeleteSecurityContext`
`NtAlpcImpersonateClientContainerOfPort` `NtAlpcOpenSenderProcess`
`NtAlpcOpenSenderThread` `NtAlpcQueryInformation` `NtAlpcQueryInformationMessage`
`NtAlpcRevokeSecurityContext` `NtAlpcSetInformation`

### IO 完成、IoRing、等待完成包与跨 VM 对象

`NtSetIoCompletionEx` `NtCreateIoRing` `NtSetInformationIoRing`
`NtQueryIoRingCapabilities` `NtSubmitIoRing` `NtAcquireCrossVmMutant` `NtCreateCrossVmEvent`
`NtCreateCrossVmMutant`

### 电源、时间、引导、驱动与系统调试

`NtPowerInformation` `NtGetDevicePowerState` `NtInitiatePowerAction` `NtSetSystemPowerState`
`NtIsSystemResumeAutomatic` `NtGetTickCount` `NtQueryAuxiliaryCounterFrequency`
`NtConvertBetweenAuxiliaryCounterAndPerformanceCounter` `NtSetSystemTime` `NtSetLdtEntries`
`NtQueryBootEntryOrder` `NtSetBootEntryOrder` `NtQueryBootOptions` `NtSetBootOptions`
`NtAddBootEntry` `NtDeleteBootEntry` `NtModifyBootEntry` `NtAddDriverEntry` `NtDeleteDriverEntry`
`NtModifyDriverEntry` `NtEnumerateBootEntries` `NtEnumerateDriverEntries`
`NtQueryDriverEntryOrder` `NtSetDriverEntryOrder` `NtSerializeBoot` `NtDisableLastKnownGood`
`NtEnableLastKnownGood` `NtFilterBootOption` `NtLoadDriver` `NtUnloadDriver` `NtSystemDebugControl`
`NtTraceControl` `NtTraceEvent` `NtVdmControl` `NtUmsThreadYield` `NtShutdownSystem`

### 事务、资源管理器与 Enlistment

`NtCreateTransaction` `NtOpenTransaction` `NtQueryInformationTransaction`
`NtSetInformationTransaction` `NtCommitTransaction` `NtRollbackTransaction` `NtCreateTransactionManager`
`NtOpenTransactionManager` `NtQueryInformationTransactionManager`
`NtSetInformationTransactionManager` `NtRollforwardTransactionManager` `NtRenameTransactionManager`
`NtRecoverTransactionManager` `NtCreateResourceManager` `NtOpenResourceManager`
`NtQueryInformationResourceManager` `NtSetInformationResourceManager` `NtRecoverResourceManager`
`NtGetNotificationResourceManager` `NtCreateEnlistment` `NtOpenEnlistment` `NtQueryInformationEnlistment`
`NtSetInformationEnlistment` `NtRecoverEnlistment` `NtPrepareEnlistment` `NtPrePrepareEnlistment`
`NtCommitEnlistment` `NtRollbackEnlistment` `NtReadOnlyEnlistment` `NtSinglePhaseReject`
`NtPrepareComplete` `NtPrePrepareComplete` `NtCommitComplete` `NtRollbackComplete`
`NtPropagationComplete` `NtPropagationFailed` `NtFreezeTransactions` `NtThawTransactions`
`NtEnumerateTransactionObject`

### WNF

`NtQueryWnfStateNameInformation`

### 其他

`NtDirectGraphicsCall` `NtDrawText` `NtMapCMFModule` `NtFlushWriteBuffer` `NtLockProductActivationKeys`
`NtPlugPlayControl` `NtMakePermanentObject` `NtMakeTemporaryObject` `NtAllocateUuids`
`NtSetUuidSeed` `NtFlushInstallUILanguage` `NtNotifyChangeSession` `NtOpenSession`

此处按导出名列出，不等于启动日志中的未绑定服务数。
