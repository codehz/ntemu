# NT 系统调用覆盖情况

以当前 `src/syscalls/*.cpp` 中注册的 `NTSYS(...)` handler 为准，对照 `rootfs/Windows/System32/ntdll.dll`
导出的 `Nt*` 服务（Windows 11 x64，Build 26300）。启动日志示例：

```text
[syscall] ntdll.dll: 488 services, 188 implemented
```

- `win32u.dll` 在映射时单独绑定，不计入下述 ntdll 数字。`NtGdiInit2` 和 `NtUserGetThreadState`
  仅提供控制台程序加载 GDI32/USER32 所需的初始化，不提供窗口或绘图服务。
- 该 ntdll 可识别服务：488 个；启动时绑定实现：188 个；其余由 `dispatch_syscall` 返回
  `STATUS_NOT_IMPLEMENTED`（每个服务首次触发时在 `--log >= 1` 下提示一次）。
- “已实现”只表示存在 handler；各分组中仍标注为占位的 handler 仍是固定返回值实现。

## 已实现

### 文件、设备与 Section

- `NtClose` `NtCreateFile` `NtOpenFile` `NtReadFile` `NtWriteFile`
- `NtCreateNamedPipeFile`：基础管道创建、读写与对端关闭，见 `tests/guest/pipes.c`。
- `NtFlushBuffersFile` `NtFlushBuffersFileEx` `NtCancelIoFile`
- `NtCancelIoFileEx`：提交取消后返回，原请求独立完成；调用方须等到通知后再重用缓冲区。达到挂起请求上限时，新请求返回 `STATUS_INSUFFICIENT_RESOURCES`，已提交请求仍可取消。
- `NtQueryInformationFile` `NtSetInformationFile`：含文件完成端口关联。
- `NtQueryAttributesFile` `NtQueryFullAttributesFile` `NtQueryVolumeInformationFile`
- `NtQueryInformationByName`：FileStatInformation / FileStatBasicInformation；`NtSetInformationObject`：继承与保护关闭标志。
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

- `NtCreateUserProcess` `NtCreateThreadEx` `NtOpenProcess` `NtOpenThread`
- `NtTerminateProcess` `NtTerminateThread` `NtSuspendThread` `NtResumeThread`
- `NtGetContextThread` `NtSetContextThread` `NtContinue` `NtContinueEx` `NtRaiseException`
- `NtQueryInformationProcess` `NtSetInformationProcess` `NtQueryInformationThread` `NtSetInformationThread`
- `NtGetCurrentProcessorNumber` `NtGetCurrentProcessorNumberEx`
- `NtOpenProcessToken` `NtOpenProcessTokenEx` `NtOpenThreadToken` `NtOpenThreadTokenEx`
- `NtQueryInformationToken` `NtSetInformationToken` `NtAdjustPrivilegesToken` `NtDuplicateToken`
- `NtImpersonateThread` `NtSetThreadExecutionState`

支持进程及有效线程伪令牌的基本查询。`NtRaiseException` 已接入 x64 用户态异常分发，
由 `tests/guest/seh.c` 和 `unhandled.c` 覆盖恢复与未捕获退出。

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
- `NtOpenSymbolicLinkObject` `NtQuerySymbolicLinkObject`
- `NtDeletePrivateNamespace` `NtDisplayString` `NtFlushProcessWriteBuffers`
- `NtQueryLicenseValue` `NtQuerySystemEnvironmentValueEx` `NtSetSystemEnvironmentValueEx`
- `NtApphelpCacheControl` `NtManageHotPatch` `NtIsUILanguageComitted`
- `NtQuerySecurityObject` `NtQuerySecurityAttributesToken`

### 注册表

- `NtOpenKey` `NtOpenKeyEx` `NtOpenKeyTransacted` `NtOpenKeyTransactedEx` `NtCreateKey` `NtCreateKeyTransacted`
- `NtDeleteKey` `NtDeleteValueKey` `NtSetValueKey` `NtQueryValueKey` `NtQueryValueKeyEx`
- `NtEnumerateKey` `NtEnumerateValueKey` `NtQueryKey` `NtRenameKey` `NtQueryMultipleValueKey` `NtFlushKey`
- `NtNotifyChangeKey`（当前支持异步 event 通知；同步等待、APC 与多键通知尚未实现）

原始 `SYSTEM`、`SOFTWARE`、`SAM`、`SECURITY`、`DEFAULT` 和用户 hive 以只读 mmap 方式按需查询。
server 按 canonical root 管理共享 RegistryTree，guest 修改写入稀疏内存 overlay，并使用
`<root>/.ntemu/registry/registry.log` 保存校验过的二进制变更记录和 snapshot。`NtFlushKey` 等待日志同步，
原始 Windows hive 不会被修改。`CurrentControlSet` 作为链接解析到 `Select\Current` 选定的控制集。
当前支持键和值查询、枚举、创建、重命名、写入、删除及常用 Key/Value 信息类。注册表事务、同步/APC 通知、
完整安全描述符检查、WOW64 视图和动态 hive 保存/恢复尚未实现。

### CSR / ALPC

- `NtConnectPort` `NtAlpcSendWaitReceivePort`

### WNF

- `NtCreateWnfStateName` `NtDeleteWnfStateName` `NtDeleteWnfStateData`
- `NtUpdateWnfStateData` `NtQueryWnfStateData`

说明：当前在进程内维护一张 WNF 状态表，支持名称创建/删除、状态数据覆盖与查询以及
变更序号；订阅和名称信息查询仍未实现。

### 对象、句柄与查询

- `NtDuplicateObject` `NtQueryObject`

说明：`NtDuplicateObject` 支持当前进程内的句柄复制、`DUPLICATE_CLOSE_SOURCE`、
`DUPLICATE_SAME_ACCESS` 和继承属性，并在复制时增加 server 对象引用；
跨进程目标暂返回 `STATUS_NOT_SUPPORTED`。`NtQueryObject` 支持基本信息、对象名、对象类型
和句柄标志信息类。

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
- `NtQuerySecurityAttributesToken`：返回 `STATUS_NOT_SUPPORTED`。

## 未实现

以下名称存在于该 ntdll 导出表，但没有对应 `NTSYS` handler。按功能分组列出。

### 文件、目录、设备与管道

`NtCancelSynchronousIoFile` `NtCopyFileChunk` `NtCreateMailslotFile`
`NtCreateSymbolicLinkObject` `NtDeleteFile` `NtLockFile` `NtUnlockFile` `NtNotifyChangeDirectoryFile`
`NtNotifyChangeDirectoryFileEx` `NtQueryEaFile`
`NtSetEaFile` `NtQueryQuotaInformationFile` `NtSetQuotaInformationFile`
`NtSetVolumeInformationFile` `NtReadFileScatter` `NtWriteFileGather` `NtSetInformationSymbolicLink`
`NtGetCachedSigningLevel` `NtSetCachedSigningLevel` `NtSetCachedSigningLevel2` `NtTranslateFilePath`
`NtSetSystemEnvironmentValue` `NtQuerySystemEnvironmentValue` `NtEnumerateSystemEnvironmentValuesEx`

### 注册表与 Atom

`NtAddAtom` `NtAddAtomEx` `NtDeleteAtom` `NtFindAtom` `NtQueryInformationAtom`
`NtCompactKeys` `NtCompressKey` `NtFreezeRegistry` `NtThawRegistry` `NtInitializeRegistry`
`NtLoadKey` `NtLoadKey2` `NtLoadKey3` `NtLoadKeyEx` `NtUnloadKey` `NtUnloadKey2` `NtUnloadKeyEx`
`NtLockRegistryKey` `NtNotifyChangeMultipleKeys` `NtQueryOpenSubKeys`
`NtQueryOpenSubKeysEx` `NtReplaceKey` `NtRestoreKey` `NtSaveKey` `NtSaveKeyEx`
`NtSaveMergedKeys` `NtSetInformationKey` `NtCreatePrivateNamespace` `NtOpenPrivateNamespace`
`NtCreateRegistryTransaction` `NtOpenRegistryTransaction` `NtCommitRegistryTransaction`
`NtRollbackRegistryTransaction`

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
`NtCreateJobObject` `NtCreateJobSet` `NtOpenJobObject` `NtAssignProcessToJobObject`
`NtIsProcessInJob` `NtQueryInformationJobObject` `NtSetInformationJobObject` `NtTerminateJobObject`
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

`NtAccessCheck` `NtAccessCheckAndAuditAlarm` `NtAccessCheckByType` `NtAccessCheckByTypeAndAuditAlarm`
`NtAccessCheckByTypeResultList` `NtAccessCheckByTypeResultListAndAuditAlarm`
`NtAccessCheckByTypeResultListAndAuditAlarmByHandle` `NtAdjustGroupsToken`
`NtAdjustTokenClaimsAndDeviceGroups` `NtCompareObjects` `NtCompareSigningLevels` `NtCompareTokens`
`NtCreateLowBoxToken` `NtCreateToken` `NtCreateTokenEx` `NtFilterToken` `NtFilterTokenEx`
`NtImpersonateAnonymousToken` `NtImpersonateClientOfPort` `NtPrivilegeCheck`
`NtPrivilegeObjectAuditAlarm` `NtPrivilegedServiceAuditAlarm` `NtQuerySecurityPolicy`
`NtSetSecurityObject` `NtRevertContainerImpersonation` `NtCloseObjectAuditAlarm`
`NtDeleteObjectAuditAlarm` `NtOpenObjectAuditAlarm`

### ALPC 与端口

`NtAcceptConnectPort` `NtCompleteConnectPort` `NtListenPort` `NtCreatePort` `NtCreateWaitablePort`
`NtReplyPort` `NtReplyWaitReceivePort` `NtReplyWaitReceivePortEx` `NtReplyWaitReplyPort`
`NtRequestPort` `NtRequestWaitReplyPort` `NtQueryInformationPort` `NtQueryPortInformationProcess`
`NtReadRequestData` `NtWriteRequestData`
`NtRegisterProtocolAddressInformation` `NtRegisterThreadTerminatePort` `NtSecureConnectPort`
`NtAlpcAcceptConnectPort` `NtAlpcCancelMessage` `NtAlpcConnectPort` `NtAlpcConnectPortEx`
`NtAlpcCreatePort` `NtAlpcCreatePortSection` `NtAlpcCreateResourceReserve` `NtAlpcCreateSectionView`
`NtAlpcCreateSecurityContext` `NtAlpcDeletePortSection` `NtAlpcDeleteResourceReserve`
`NtAlpcDeleteSectionView` `NtAlpcDeleteSecurityContext` `NtAlpcDisconnectPort`
`NtAlpcImpersonateClientContainerOfPort` `NtAlpcImpersonateClientOfPort` `NtAlpcOpenSenderProcess`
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

`NtGetCompleteWnfStateSubscription` `NtQueryWnfStateNameInformation`
`NtSetWnfProcessNotificationEvent` `NtSubscribeWnfStateChange`
`NtUnsubscribeWnfStateChange`

### 其他

`NtDirectGraphicsCall` `NtDrawText` `NtMapCMFModule` `NtFlushWriteBuffer` `NtLockProductActivationKeys`
`NtPlugPlayControl` `NtMakePermanentObject` `NtMakeTemporaryObject` `NtAllocateUuids`
`NtSetUuidSeed` `NtCallbackReturn` `NtFlushInstallUILanguage` `NtNotifyChangeSession` `NtOpenSession`

少数名称与其他功能域相关，以上分组按首次出现归档；未实现总数以差集为准。
