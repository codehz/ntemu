# 参考资料与本次会话查询记录

本文件整理实现 ntemu 时查阅/验证过的结构布局、Windows 加载器行为、来源链接和踩过的坑，避免后续重复查资料。

测试镜像：Windows 11 26H2 Business Editions 中文 x64 DVD
（`zh-cn_windows_11_business_editions_version_26h2_x64_dvd_74d48a06.iso`），
WIM 镜像 index 3 = Windows 11 Pro，build 26300，service pack build 9457。

## 来源链接

| 用途 | 来源 |
| --- | --- |
| 参考实现（整体思路、syscall 绑定、对象/文件/进程/CSR/ConDrv 处理） | [everettjf/PocketNT](https://github.com/everettjf/PocketNT/tree/ef04433ca376ee73414b379b02f6bca28b013930)，本次参考的提交 `ef04433` |
| PocketNT 架构说明 | [docs/architecture.md](https://github.com/everettjf/PocketNT/blob/ef04433ca376ee73414b379b02f6bca28b013930/docs/architecture.md) |
| PocketNT 启动/PEB/TEB/KUSER_SHARED_DATA | [kernel/src/boot.cpp](https://github.com/everettjf/PocketNT/blob/ef04433ca376ee73414b379b02f6bca28b013930/kernel/src/boot.cpp) |
| PocketNT seccomp/SIGSYS 与线程入口 | [kernel/src/trap.cpp](https://github.com/everettjf/PocketNT/blob/ef04433ca376ee73414b379b02f6bca28b013930/kernel/src/trap.cpp) |
| PocketNT SSN 绑定与分发 | [kernel/src/syscall.cpp](https://github.com/everettjf/PocketNT/blob/ef04433ca376ee73414b379b02f6bca28b013930/kernel/src/syscall.cpp) |
| PocketNT 地址空间模型 | [kernel/src/vm.cpp](https://github.com/everettjf/PocketNT/blob/ef04433ca376ee73414b379b02f6bca28b013930/kernel/src/vm.cpp)、[kernel/src/nt/vm.cpp](https://github.com/everettjf/PocketNT/blob/ef04433ca376ee73414b379b02f6bca28b013930/kernel/src/nt/vm.cpp) |
| PocketNT CSR SharedSection / ApiPort 替身 | [kernel/src/nt/csr.cpp](https://github.com/everettjf/PocketNT/blob/ef04433ca376ee73414b379b02f6bca28b013930/kernel/src/nt/csr.cpp) |
| PocketNT ConDrv/conhost 协议 | [kernel/src/nt/condrv.cpp](https://github.com/everettjf/PocketNT/blob/ef04433ca376ee73414b379b02f6bca28b013930/kernel/src/nt/condrv.cpp) |
| PocketNT 进程信息/Context/Token 处理 | [kernel/src/nt/process.cpp](https://github.com/everettjf/PocketNT/blob/ef04433ca376ee73414b379b02f6bca28b013930/kernel/src/nt/process.cpp) |
| PocketNT 系统信息/对象目录/NLS | [kernel/src/nt/system.cpp](https://github.com/everettjf/PocketNT/blob/ef04433ca376ee73414b379b02f6bca28b013930/kernel/src/nt/system.cpp) |
| PocketNT 文件/section 处理 | [kernel/src/nt/file.cpp](https://github.com/everettjf/PocketNT/blob/ef04433ca376ee73414b379b02f6bca28b013930/kernel/src/nt/file.cpp) |
| PocketNT NT 类型与状态码 | [kernel/src/nt.hpp](https://github.com/everettjf/PocketNT/blob/ef04433ca376ee73414b379b02f6bca28b013930/kernel/src/nt.hpp) |
| Windows 11 26H2 x64 `_KUSER_SHARED_DATA` 字段偏移 | [Vergilius Project](https://www.vergiliusproject.com/kernels/x64/windows-11/26h2/_KUSER_SHARED_DATA) |
| `_KUSER_SHARED_DATA.SystemCall`（0x308）等字段说明 | [NtDoc](https://ntdoc.m417z.com/kuser_shared_data)、[m417z/ntdoc](https://github.com/m417z/ntdoc/blob/main/descriptions/kuser_shared_data.md) |
| MS 官方 KUSER_SHARED_DATA 字段语义 | [MS Learn: KUSER_SHARED_DATA](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-kuser_shared_data) |
| x64 `PEB`/`TEB`/`RTL_USER_PROCESS_PARAMETERS` 布局（本机核对） | 本机 Wine 11.23 头文件 `/usr/include/wine/windows/winternl.h`（[上游 winternl.h](https://gitlab.winehq.org/wine/wine/-/blob/master/include/winternl.h)） |
| x64 `CONTEXT` / 段寄存器布局（本机核对） | 本机 `/usr/include/wine/windows/winnt.h`（[上游 winnt.h](https://gitlab.winehq.org/wine/wine/-/blob/master/include/winnt.h)） |
| 旧版 KUSER_SHARED_DATA 对照 | 本机 `/usr/include/wine/windows/ddk/wdm.h`（[上游 wdm.h](https://gitlab.winehq.org/wine/wine/-/blob/master/include/ddk/wdm.h)） |
| Windows 系统调用 stub / RVA 观察 | 本会话对 ISO 中 `Windows/System32/ntdll.dll`、`KernelBase.dll` 的 objdump 反汇编结果（build 26300.9457） |

## Windows x64 结构布局

### KUSER_SHARED_DATA（Win11 26H2，映射在 `0x7FFE0000`，一页）

字段顺序与偏移以 Vergilius Project 26H2 页面为准，ntemu 实际填充的字段：

| 偏移 | 字段 | ntemu 中的值 |
| --- | --- | --- |
| `0x004` | `TickCountMultiplier` | `0x0FA00000` |
| `0x008` | `InterruptTime`（KSYSTEM_TIME，12 字节） | host `CLOCK_BOOTTIME`，100ns |
| `0x014` | `SystemTime` | host `CLOCK_REALTIME` + 1601→1970 差值 |
| `0x020` | `TimeZoneBias` | 0（UTC） |
| `0x02C` | `ImageNumberLow` / `0x02E ImageNumberHigh` | `0x8664` |
| `0x030` | `NtSystemRoot[260]` | `C:\Windows` |
| `0x240` | `TimeZoneId` | 0 |
| `0x260` | `NtBuildNumber` | 26300 |
| `0x264` | `NtProductType` | 1 (`NtProductWinNt`) |
| `0x268` | `ProductTypeIsValid` | 1 |
| `0x26A` | `NativeProcessorArchitecture` | 9 (`PROCESSOR_ARCHITECTURE_AMD64`) |
| `0x26C` | `NtMajorVersion` / `0x270 NtMinorVersion` | 10 / 0 |
| `0x274` | `ProcessorFeatures[64]` | 置位 2,3,6,8,9,10,12,13,14,15,17,22,23,28,32,36,37,38,39,40 |
| `0x2D0` | `SuiteMask` | `0x110` |
| `0x2D6` | `CyclesPerYield` | 10 |
| `0x2D8` | `ActiveConsoleId` | 1 |
| `0x2E8` | `NumberOfPhysicalPages` | host 物理页数 |
| `0x300` | `QpcFrequency`（LONGLONG） | `10000000` |
| `0x308` | `SystemCall` | **0**，让 ntdll stub 走 `syscall` 而不是 `int 2e` |
| `0x320` | `TickCount`（KSYSTEM_TIME） | boottime / 15.625ms |
| `0x330` | `Cookie` | 伪随机奇数 |
| `0x3C0` | `ActiveProcessorCount` | 1 |
| `0x3C4` | `ActiveGroupCount` | 1 |

注意：Windows x64 的 ntdll syscall stub 读取的是 `byte [0x7FFE0308]`（`f6 04 25 08 03 fe 7f 01`），
为 0 才执行 `syscall`，否则跳到 `int 2e`。如果这个字段未清零，会走进我们没有处理的 `int 2e`。

### PEB（x64，`PEB64`）

来自 Wine `winternl.h` 的 `_PEB64`（与 PocketNT 的 64 位 PEB 偏移一致），ntemu 用到的部分：

| 偏移 | 字段 |
| --- | --- |
| `0x008` | `Mutant` |
| `0x010` | `ImageBaseAddress` |
| `0x018` | `Ldr`（由 ntdll 加载器填） |
| `0x020` | `ProcessParameters` |
| `0x030` | `ProcessHeap`（由 ntdll 初始化） |
| `0x050` | `CrossProcessFlags` |
| `0x058` | `KernelCallbackTable` |
| `0x068` | `ApiSetMap` |
| `0x0A0` | `AnsiCodePageData` |
| `0x0A8` | `OemCodePageData` |
| `0x0B0` | `UnicodeCaseTableData` |
| `0x0B8` | `NumberOfProcessors` |
| `0x0C0` | `CriticalSectionTimeout` |
| `0x0C8` | `HeapSegmentReserve` |
| `0x0D0` | `HeapSegmentCommit` |
| `0x0D8` | `HeapDeCommitTotalFreeThreshold` |
| `0x0E0` | `HeapDeCommitFreeBlockThreshold` |
| `0x0EC` | `MaximumNumberOfHeaps` |
| `0x0F0` | `ProcessHeaps` |
| `0x118` | `OSMajorVersion` |
| `0x11C` | `OSMinorVersion` |
| `0x120` | `OSBuildNumber`（u16） |
| `0x124` | `OSPlatformId`（2） |
| `0x128` | `ImageSubSystem` |
| `0x12C` | `ImageSubSystemMajorVersion` |
| `0x130` | `ImageSubSystemMinorVersion` |
| `0x138` | `ActiveProcessAffinityMask` |
| `0x2C0` | `SessionId` |
| `0x2F8` | `ActivationContextData` |
| `0x34C` | `ActiveCodePage`（u16） |
| `0x34E` | `OemCodePage`（u16） |

ntemu 的 `ProcessHeaps` 数组放在 PEB+`0x800`（`kHeapsArray`）。

### TEB（x64，`TEB64`）

来自 Wine `winternl.h` 的 `_TEB64`（与 PocketNT 的 TEB 偏移一致）：

| 偏移 | 字段 | 说明 |
| --- | --- | --- |
| `0x000` | `Tib.ExceptionList` | 初始 `~0ull`（x64 没有 SEH 链） |
| `0x008` | `Tib.StackBase` | 栈高地址 |
| `0x010` | `Tib.StackLimit` | 栈低地址 |
| `0x030` | `Tib.Self` | TEB 自身地址 |
| `0x040` | `ClientId.UniqueProcess` | pid |
| `0x048` | `ClientId.UniqueThread` | tid |
| `0x058` | `ThreadLocalStoragePointer` | ntdll/TLS 使用 |
| `0x060` | `Peb` | PEB 地址 |
| `0x108` | `CurrentLocale` | 0x804（zh-CN） |
| `0x290` | `ActivationContextStack` | `FrameListCache` 指向自身，`Flags` 在 `0x2A8` 置 2 |
| `0x2C8` | `ActivationContextStackPointer` | `TEB+0x290` |
| `0x2F0` | `GdiTebBatch` 起始 | 首 u32 置 `0x4D8`（满批） |
| `0x7D8` | `RealClientId` | pid/tid |
| `0x1258` | `StaticUnicodeString` | `Buffer = TEB+0x1268`，`MaximumLength = 522` |
| `0x1478` | `DeallocationStack` | 栈分配基址 |
| `0x1480` | `TlsSlots[64]` | TLS 槽 |
| `0x1680` | `TlsLinks` | |
| `0x17EE` | `SameTebFlags` | 初始线程置 `0x400`（InitialThread） |
| `0x1780` | `TlsExpansionSlots` | |

`GS` 基址指向 TEB：`syscall(SYS_arch_prctl, ARCH_SET_GS, teb)`。Linux 宿主 glibc 使用 `FS`，因此
Windows 代码的 `gs:[0x60]`（PEB）和宿主 TLS 可以共存；注意信号处理/系统调用路径不能破坏 GS。

### RTL_USER_PROCESS_PARAMETERS（x64）

来自 Wine `winternl.h` 的 `_RTL_USER_PROCESS_PARAMETERS64`：

| 偏移 | 字段 |
| --- | --- |
| `0x000` / `0x004` | `AllocationSize` / `Size` |
| `0x008` | `Flags`（`NORMALIZED = 0x1`，指针为绝对地址） |
| `0x010` | `ConsoleHandle` |
| `0x020` / `0x028` / `0x030` | `hStdInput` / `hStdOutput` / `hStdError` |
| `0x038` | `CurrentDirectory.DosPath`（UNICODE_STRING） |
| `0x048` | `CurrentDirectory.Handle` |
| `0x050` | `DllPath` |
| `0x060` | `ImagePathName` |
| `0x070` | `CommandLine` |
| `0x080` | `Environment` |
| `0x088..0x0A8` | 窗口位置/大小/`wShowWindow` |
| `0x0B0` | `WindowTitle` |
| `0x0C0` | `Desktop` |
| `0x0D0` | `ShellInfo` |
| `0x0E0` | `RuntimeInfo` |
| `0x3F0` | `EnvironmentSize` |
| `0x3F8` | `EnvironmentVersion` |
| `0x408` / `0x40C` | `ProcessGroupId` / `LoaderThreads` |
| `0x448` | Windows 11 的参数结构大小（ntemu 使用，后面跟字符串池） |

关键实践：`ConsoleHandle = ~0ull`（detached）会让 KernelBase 的 `BaseDllInitialize` 跳过控制台初始化，
从而不要求 `\Device\ConDrv`。当前实现已内置 ConDrv + console host（见 `src/console/`），
顶层进程和子进程会按控制台策略创建或继承 console；detached 仍是显式可用的模式。

### AMD64 CONTEXT

`CONTEXT`（`winnt.h`）在 x64 下大小 `0x4D0`，ntemu 用到的关键偏移：

| 偏移 | 字段 |
| --- | --- |
| `0x030` | `ContextFlags` |
| `0x034` | `MxCsr`（`0x1F80`） |
| `0x038..0x042` | `SegCs/Ds/Es/Fs/Gs/Ss`（`0x33,0x2B,0x2B,0x53,0x2B,0x2B`） |
| `0x044` | `EFlags` |
| `0x048..0x070` | `Dr0..Dr7` |
| `0x078` | `Rax` |
| `0x080` | `Rcx` |
| `0x088` | `Rdx` |
| `0x090..0x0B0` | `Rbx,Rsp,Rbp,Rsi,Rdi` |
| `0x0B8..0x0F8` | `R8..R15,Rip` |
| `0x100` | `FltSave` / XMM 区起始 |

`CONTEXT_AMD64 = 0x00100000`，`CONTEXT_FULL = CONTROL|INTEGER|FLOATING_POINT = 0x0010000B`，
ntemu 初始线程用 `CONTEXT_ALL = 0x0010001F`。

## Windows 系统调用入口与加载器

### ntdll syscall stub（Win11 26300）

从 `ntdll.dll` 反汇编得到的典型 `Nt*`/`Zw*` 导出 stub：

```asm
4c 8b d1                 mov    r10, rcx
b8 XX XX 00 00           mov    eax, SSN
f6 04 25 08 03 fe 7f 01  test   byte ptr [0x7FFE0308], 1
75 03                    jne    int_2e_path
0f 05                    syscall
c3                       ret
cd 2e                    int 2e
c3                       ret
```

- 绑定 SSN：遍历 `pe_exports`，只取 `Nt*` 名字，在 stub 前 32 字节内找到 `0f 05`，
  从 `4c 8b d1 b8 imm32` 或 `b8 imm32` 读立即数；也允许 `e9 rel32` 跳到共享 stub。
- 本镜像 `ntdll.dll`：488 个 `Nt*` syscall stub（`[syscall] ntdll.dll: 488 services`）。
- 捕捉方式：每个线程启用 Linux Syscall User Dispatch（`PR_SET_SYSCALL_USER_DISPATCH`），
  guest 的 syscall 触发 `SIGSYS`。宿主调用放行范围和线程 selector 见 `src/runtime/trap.cpp`。
- `SIGSYS` 中：`rax` = SSN（取低 16 位）；Windows x64 参数在 `r10, rdx, r8, r9`，第 5 个及以后在
  `[rsp+0x28]`、`[rsp+0x30]`…；返回值写回 `rax`。
- 本镜像几个 SSN（可用来校验）：`NtAllocateVirtualMemory=0x18`，`NtContinue=0x43`，
  `NtCreateFile=0x55`，`NtCreateSection`/`NtOpenSection` 由 stub 读取，代码不硬编码。

### 启动线程

本镜像 `ntdll.dll` 导出的 RVA（build 26300.9457，仅供调试定位；代码按导出名查找）：

| 导出 | RVA |
| --- | --- |
| `LdrInitializeThunk` | `0xE1420` |
| `RtlUserThreadStart` | `0xACAC0` |
| `NtContinue` | `0x161610` |
| `NtCreateFile` | `0x161850` |
| `NtAllocateVirtualMemory` | `0x1610B0` |
| `KiUserExceptionDispatcher` | `0x164E10` |

`LdrInitializeThunk` 入口：`rcx = &CONTEXT`（与 PocketNT 的 `LdrInitializeThunk(Context, NtdllBase)`
对应；x64 传 `rcx = CONTEXT*`，`rdx = ntdll base`），先初始化进程/DLL，再调用
`NtContinue(Context, 1)` 恢复 `Context` 并跳到 `RtlUserThreadStart(Rcx=exe entry, Rdx=PEB)`。

ntemu 的初始 `CONTEXT` 放在栈顶下方，`Rip = RtlUserThreadStart`、`Rcx = exe_base + entry_rva`、
`Rdx = PEB`、`Rsp` 指向新栈；`LdrInitializeThunk` 自己的调用栈在 CONTEXT 下方，栈顶对齐要满足
`rsp % 16 == 8`（函数入口状态）。`NtContinue` 在 SIGSYS handler 内直接把 CONTEXT 写回 `ucontext`
（通用寄存器、RIP/RSP、EFLAGS），然后从 handler 返回，由内核 `rt_sigreturn` 切到新上下文。

### 进程初始化阶段加载器会做什么

按实际运行顺序（`--log 2` 可复现）：

1. ntdll 读 PEB/ProcessParameters；`NtQueryPerformanceCounter`、一堆 `NtProtectVirtualMemory`
   （只读页临时改为 RW 再改回）、`NtQueryVirtualMemory(MemoryImageInformation=6)`。
2. ntdll 初始化会创建线程池完成端口、工作线程工厂和等待完成包。
   注册表探测（现在由只读 regf hive 与 server overlay 提供）：
   - `\Registry\Machine\System\CurrentControlSet\Control\Nls\CodePage`
   - `\Registry\MACHINE\System\CurrentControlSet\Control\Session Manager`
   - `\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`
   - `\Registry\Machine\SYSTEM\CurrentControlSet\Control\Session Manager\Segment Heap`
3. `NtOpenDirectoryObject(\KnownDlls)`、`NtOpenSymbolicLinkObject` 查询 `\KnownDlls\KnownDllPath`。
   **必须提供这个符号链接**（指向 `C:\Windows\System32`），否则加载器直接失败并
   `NtRaiseHardError(STATUS_APP_INIT_FAILURE)` + 终止。
4. `NtOpenSection(\KnownDlls\KERNEL32.DLL)` → `NtMapViewOfSection` 映射 kernel32；再按需加载
   `KERNELBASE.dll`（真实程序还会加载 `ucrtbase.dll`、`msvcrt.dll`、`kernel.appcore.dll` 等）。
   `\KnownDlls\name` 可按需从 `System32` 构造 image section。
5. 加载器通过 API Set schema（`apisetschema.dll` 的 `.apiset` 节）解析
   `api-ms-win-core-*`、`api-ms-win-crt-*` 等名字；`PEB->ApiSetMap` 由 ntemu 预先映射。
6. 初始化 NLS：`NtInitializeNlsFiles`（需要 `locale.nls`），`PEB->AnsiCodePageData` /
   `OemCodePageData`（`C_936.NLS`，zh-CN）/ `UnicodeCaseTableData`（`l_intl.nls`），
   必要时 `NtGetNlsSectionPtr`（码表/规范化表）。
7. kernelbase 初始化时连接 csrss：打开 `\Sessions\1\Windows\SharedSection`，创建 section，
   `NtConnectPort(\Sessions\1\Windows\ApiPort)`，`NtMapViewOfSection` 映射 SharedSection，
  后续通过 `NtAlpcSendWaitReceivePort` 发 CSR API 消息。需要 `src/services/csr.cpp` 的最小替身。
8. 处理隐式 TLS：`NtSetInformationProcess(ProcessTlsInformation=0x23)` 把新 TLS 向量写回 TEB+`0x58`
   （`ThreadLocalStoragePointer`）。
9. `NtContinue` → `RtlUserThreadStart` → exe 入口 → `ExitProcess` → `NtTerminateProcess`。
   退出途中 ntdll 还会调用 `NtOpenProcessToken`、`NtQueryInformationToken` 等做清理。

### KernelBase 控制台初始化（失败路径的定位）

KernelBase 的 `BaseDllInitialize` 在 `ConsoleHandle` 为 0 / -2 / -3 时调用 `ConsoleInitialize`
（本镜像 RVA `0xBF41C`，调用点 RVA `0xBECA6`）。其流程：

1. `NtCreateFile(L"\\Device\\ConDrv\\Server", access=0x12019f, disposition=FILE_CREATE, share=7)`
2. 失败则 `NtSetSystemInformation(0x84, {1}, 4)`，再重复一次
3. 打开成功后再以 server 句柄为 RootDirectory 打开 `\Reference`
4. 对 Reference 句柄发 `NtDeviceIoControlFile(IOCTL_LAUNCH_SERVER=0x500037)` 启动 conhost

失败会返回错误，最终 DllMain 返回 FALSE，进程以 `0xC0000142` (`STATUS_DLL_INIT_FAILED`) 结束。
目前 ntemu 内置 `\Device\ConDrv`（server/reference/connect/input/output）与 console host，
支持虚拟控制台屏幕、输入、核心控制台 API 以及宿主终端/隐藏控制台两种模式；detached 模式仍可通过
`ConsoleHandle = ~0ull` 或控制台分配失败回退到宿主 fd。

### 对象路径 RootDirectory 语义

KernelBase 打开 `\Device\ConDrv\Server` 下的 `\Reference` 时，`OBJECT_ATTRIBUTES.ObjectName`
是 `L"\\Reference"` 且 `RootDirectory = server handle`。对象管理器把这当作相对名字：
`root_path + name`（即使 name 以 `\` 开头），随后简化重复的 `\`。`src/fs/fs.cpp:object_path`
已按此处理。对文件对象，`RootDirectory` 指向目录句柄时同样做前缀拼接。

另外 `NtCreateSection` 的 `ObjectAttributes` 可以为 NULL（匿名 section）；此时应返回成功且
path 为空，不能返回 `STATUS_INVALID_PARAMETER`。

## CSR SharedSection / ApiPort 替身

来源：PocketNT `kernel/src/nt/csr.cpp`（[链接](https://github.com/everettjf/PocketNT/blob/ef04433ca376ee73414b379b02f6bca28b013930/kernel/src/nt/csr.cpp)）。
ntemu 在 kernel server 初始化 Session 命名空间时发布以下对象，由 `src/services/csr.cpp` 提供静态布局和客户端 ABI：

- `SharedSection`：每实例一份 0x10000 字节的 `memfd`，`SEC_COMMIT`、`PAGE_READONLY`。填充后撤销可写映射并封印写入和大小变化；USER32 与按名称打开的视图共用该文件。
- 命名对象：
  - `\Sessions\1\Windows\SharedSection`（section）
  - `\Sessions\1\Windows\ApiPort`（Port，csr = true）
- “服务器地址”约定 `kServerBase = 0x7FF000000000`；section 内部指针都用这个基址。
- 布局：
  - offset 0：`PVOID ReadOnlyStaticServerData[16]`（一项一个 server dll）
  - 之后 16 字节对齐的 `BASE_STATIC_SERVER_DATA`（0x1000 字节）：
    - `+0x00` `C:\Windows`（UNICODE_STRING）
    - `+0x10` `C:\Windows\system32`
    - `+0x20` `\Sessions\1\BaseNamedObjects`
    - `+0x30` WindowsMajorVersion=10，`+0x32` Minor=0，`+0x34` BuildNumber=26300
    - `+0x170` `INIFILE_MAPPING` 指针（指向一块清零的 0x20 区域）
    - `+0x9C8` TermsrvClientTimeZoneId = `~0u`
    - `+0x9E8` 指向该 block 自身（kernelbase 用它重定位内部字符串指针）
  - `ReadOnlyStaticServerData[1] = server_base + base_offset`
- `NtConnectPort`：按 `PortName` 查找；写 `MaxMessageLength = 0x3B8`；
  填写 `CSR_API_CONNECTINFO`：
  `+0x00 SharedSectionBase`、`+0x08 SharedStaticServerData`、`+0x10 SharedSectionHeap=0`、
  `+0x28 ServerProcessId=0x1F0`；返回 Port 句柄。
- `NtAlpcSendWaitReceivePort`：`PORT_MESSAGE`（x64）中
  `TotalLength=+0x02`、`Type=+0x04`、`ApiNumber=+0x30`、`ReturnValue=+0x34`、`Data=+0x40`；
  当前处理的 CSR API：`0x00000000` ClientConnect（为 USER32 返回可读的服务器共享数据，
  支持控制台程序加载 USER32，不提供窗口或桌面服务）、`0x0001001E`
  SxsCreateActivationContext（复用 `PEB->ActivationContextData`，缺失时返回 `STATUS_RESOURCE_NAME_NOT_FOUND`）。`process.exe` 中 KERNELBASE 在 `NtCreateUserProcess` 后发送 `1:29`（总长 `0x258`），需确认成功，否则会终止刚创建的子进程。未识别的 API 编号返回 `STATUS_NOT_SUPPORTED`。
  回包时把 `Type` 设为 `kLpcReply=2`，`ReturnValue` 写结果。

## Rootfs / 镜像提取

来源：ISO 文件本身（`zh-cn_windows_11_business_editions_version_26h2_x64_dvd_74d48a06.iso`），
本会话使用 `7z` 提取 `sources/install.wim`，`wimlib-imagex` 列出/提取文件。

- WIM 内镜像：`#1 Education`、`#2 Enterprise`、`#3 Pro`、`#4`…（本次用 index 3）。
- 版本：Build 26300，Service Pack Build 9457，语言 zh-CN，Architecture x86_64。
- **WIM 路径区分大小写**：真实路径是 `/Windows/System32/KernelBase.dll`（大写 B）、
  `/Windows/System32/HOSTNAME.EXE`，而 `ntdll.dll`、`cmd.exe`、`conhost.exe` 小写。
  提取前应先 `wimlib-imagex dir WIM INDEX` 并做大小写不敏感映射（见 `scripts/extract_rootfs.py`）。
- `wimlib-imagex extract WIM INDEX 'Windows/System32/ntdll.dll' ... --dest-dir=rootfs
  --preserve-dir-structure --no-acls --no-attributes`；路径相对且不带前导 `/`。
- `scripts/extract_rootfs.py` 默认优先使用已有的 `.work/sources/install.wim`；缺少 WIM 时需明确传入 `--iso`。默认提取的文件包括：
  - `Windows/System32/config/` 下的 `SYSTEM`、`SOFTWARE`、`SAM`、`SECURITY`、`DEFAULT` 和 `Users/Default/NTUSER.DAT`
  - `ntdll.dll`、`kernel32.dll`、`KernelBase.dll`、`apisetschema.dll`
  - `ucrtbase.dll`、`msvcrt.dll`、`kernel.appcore.dll`（真实 `cmd.exe` 需要）
  - NLS：`C_936.NLS`、`C_1252.NLS`、`l_intl.nls`、`locale.nls` 和 `Windows/Globalization/Sorting/SortDefault.nls`
  - `cmd.exe`、`conhost.exe`（ntemu 使用内置 console host）
  -  `findstr.exe`、`where.exe`、`sort.exe`、中文资源、Winsock、WinHTTP、WinINet、curl 和 Python 测试所需的系统依赖，不含 Python 本身。
  - 桌面程序、常用控件及其 WinSxS 清单、字体、文本排版和本地化资源。
- 目录：`Users/user/{Desktop,Documents,Downloads,AppData/Local/Temp,AppData/Roaming}`、
  `Users/Public`、`Temp`、`ProgramData`、`Program Files`、`Program Files (x86)`。
- `C:` 映射 rootfs 根；`Z:` 映射宿主机 `/`。宿主路径可执行为 `Z:\...`。

## 本地工具链与注意事项

- 编译器：`g++ -std=c++20`；PE 测试程序用 `clang --target=x86_64-pc-windows-msvc -c` +
  `lld-link /nologo /subsystem:console /entry:mainCRTStartup /nodefaultlib ...`，
  使用 `/usr/lib/wine/x86_64-windows/` 下的 `libkernel32.a`；SEH 和 IOCP 用例还链接 `libntdll.a`，网络用例按需链接 `libws2_32.a`、`libwinhttp.a` 或 `libwininet.a`。
  `winegcc` 默认产出的是 Unix 侧包装脚本/`.so`（wine 11 模式），不适合直接当 Windows PE 测试程序。
- WSL/系统工具：`7z`、`wimlib-imagex`、`objdump`（`objdump -d --start-address=0x1800XXXXX ...` 可直接反汇编 PE）。
- 解析 PE 导出表的脚本思路在 `.work/peinfo.py`（已随临时工作目录清理；需要时可按
  PE 头 → OptionalHeader DataDirectory[0] → Export Directory → 三个数组重写）。
- x64 `syscall` 指令会由硬件把 `rcx` 改成返回 RIP、`r11` 改成 RFLAGS，因此 SIGSYS 中
  第 1 个参数必须取 `r10`（ntdll stub 已执行 `mov r10, rcx`）。
- `NtAllocateVirtualMemory` 路径：`MEM_COMMIT` 且 base=0 时自动当作 `MEM_RESERVE|MEM_COMMIT`；
  `MEM_RELEASE` 必须整块释放；保留区 `mprotect(PROT_NONE)`，提交时再 `mprotect`。
- 宿主机 stdout 是 tty/管道时，`NtWriteFile` 走 `read/write`；重定向到普通文件时走
  `pread/pwrite`，文件位置从 0 开始。`GetFileType` 通过 `NtQueryVolumeInformationFile`
  （FileFsDeviceInformation class 4）区分 disk/pipe。
- `ctest --test-dir build -L '^smoke$'` 检查 `build/tests/hello.exe` 输出和 `build/tests/hello_exit.exe` 的退出码 42。
  仅当默认路径 `rootfs/Windows/System32/cmd.exe` 存在时才检查真实 cmd 回显；即使设置 `NTEMU_ROOT`，此判断仍看默认路径。
- 未绑定服务在 `--log >= 1` 时首次触发会提示；
  判断影响时需检查调用者是否有回退路径，不能只统计日志次数。
  当前缺口清单见 [gaps.md](gaps.md)。
