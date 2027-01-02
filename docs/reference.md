# Windows x64 ABI 与加载器参考

本文用于对照 Windows DLL 的反汇编和启动日志。观察样本是 Windows 11 26H2 Business Editions 中文 x64 镜像（Pro，WIM 索引 3，build 26300.9457）。这里的 RVA、服务号和调用顺序只描述该样本，不能据此识别其他版本的 DLL。

实现使用的[进程环境偏移](../src/abi/environment.hpp)、[回调编号](../src/abi/callbacks.hpp)和[类型定义](../src/common/nt.hpp)以源码为准。启动流程概览见[运行时架构](architecture.md)，镜像准备见[构建与运行](usage.md)。

## 来源链接

| 用途 | 来源 |
| --- | --- |
| 参考实现 | [PocketNT 架构](https://github.com/everettjf/PocketNT/blob/ef04433ca376ee73414b379b02f6bca28b013930/docs/architecture.md)、[启动环境](https://github.com/everettjf/PocketNT/blob/ef04433ca376ee73414b379b02f6bca28b013930/kernel/src/boot.cpp)、[服务号绑定](https://github.com/everettjf/PocketNT/blob/ef04433ca376ee73414b379b02f6bca28b013930/kernel/src/syscall.cpp)、[ConDrv](https://github.com/everettjf/PocketNT/blob/ef04433ca376ee73414b379b02f6bca28b013930/kernel/src/nt/condrv.cpp) |
| Windows 11 26H2 x64 `_KUSER_SHARED_DATA` 字段偏移 | [Vergilius Project](https://www.vergiliusproject.com/kernels/x64/windows-11/26h2/_KUSER_SHARED_DATA) |
| `_KUSER_SHARED_DATA.SystemCall`（0x308）等字段说明 | [NtDoc](https://ntdoc.m417z.com/kuser_shared_data)、[m417z/ntdoc](https://github.com/m417z/ntdoc/blob/main/descriptions/kuser_shared_data.md) |
| MS 官方 KUSER_SHARED_DATA 字段语义 | [MS Learn: KUSER_SHARED_DATA](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-kuser_shared_data) |
| PEB、TEB、进程参数和上下文 | Wine 11.23 头文件，参照上游 [winternl.h](https://gitlab.winehq.org/wine/wine/-/blob/master/include/winternl.h)、[winnt.h](https://gitlab.winehq.org/wine/wine/-/blob/master/include/winnt.h) |
| 系统调用 stub、RVA 和控制台初始化 | 参考镜像 `Windows/System32/ntdll.dll`、`KernelBase.dll` 的 `objdump -d` 输出 |

## Windows x64 结构布局

### KUSER_SHARED_DATA（Win11 26H2，映射在 `0x7FFE0000`，一页）

初始化和时钟更新见 [setup_kusd](../src/boot/boot.cpp)，默认系统版本和 CPU 数见 [BootConfig](../src/boot/boot.hpp)。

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
| `0x2F0` | `SharedDataFlags` | 设置 `0x40`，供 KernelBase 选择 ConDrv 控制台路径 |
| `0x300` | `QpcFrequency`（LONGLONG） | `10000000` |
| `0x308` | `SystemCall` | **0**，让 ntdll stub 走 `syscall` 而不是 `int 2e` |
| `0x320` | `TickCount`（KSYSTEM_TIME） | boottime / 15.625ms |
| `0x330` | `Cookie` | 伪随机奇数 |
| `0x3C0` | `ActiveProcessorCount` | 1 |
| `0x3C4` | `ActiveGroupCount` | 1 |

`ntdll` 测试 `byte [0x7FFE0308]` 的最低位。置位会走 ntemu 不处理的 `int 2e` 分支，指令见下文。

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

`ConsoleHandle = ~0ull` 表示 detached，KernelBase 的 `BaseDllInitialize` 会跳过控制台初始化。它和标准句柄是否重定向是两件不同的事。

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
- 参考镜像的 `ntdll.dll` 有 488 个可识别的 `Nt*` syscall stub，这是导出统计，不是实现数量。`win32u.dll` 另行绑定。
- `syscall` 会把返回 RIP 写入 `rcx`、RFLAGS 写入 `r11`，所以处理器从 `r10` 而不是 `rcx` 取第一个参数。捕捉机制见 [trap.cpp](../src/runtime/trap.cpp)。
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

以下是交互会话中观察到的典型顺序，可用 `./build/ntemu run --ephemeral --root rootfs --log 2 build/tests/hello.exe` 对照。探测项会随程序和 DLL 变化。

1. ntdll 读 PEB/ProcessParameters，调用 `NtQueryPerformanceCounter`、多次 `NtProtectVirtualMemory`
   （只读页临时改为 RW 再改回）、`NtQueryVirtualMemory(MemoryImageInformation=6)`。
2. ntdll 初始化会创建线程池完成端口、工作线程工厂和等待完成包。
   常见注册表探测：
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
7. KernelBase 初始化时连接本会话的 CSR，打开 `\Sessions\1\Windows\SharedSection`，
   `NtConnectPort(\Sessions\1\Windows\ApiPort)`，`NtMapViewOfSection` 映射 SharedSection，
   后续通过 `NtAlpcSendWaitReceivePort` 发 CSR API 消息。这里的 `1` 是交互会话 ID。
8. 处理隐式 TLS：`NtSetInformationProcess(ProcessTlsInformation=0x23)` 把新 TLS 向量写回 TEB+`0x58`
   （`ThreadLocalStoragePointer`）。
9. `NtContinue` → `RtlUserThreadStart` → exe 入口 → `ExitProcess` → `NtTerminateProcess`。
   退出途中 ntdll 还会调用 `NtOpenProcessToken`、`NtQueryInformationToken` 等做清理。

### KernelBase 控制台初始化

进程参数里的 `ConsoleHandle` 不一定是已经打开的连接。启动器可以先创建控制台，传给进程一个 `Reference`，再由 KernelBase 打开 `Connect`。另一路径是由 KernelBase 请求创建宿主（本镜像 `ConsoleInitialize` RVA `0xBF41C`，调用点 RVA `0xBECA6`）：

1. `NtCreateFile(L"\\Device\\ConDrv\\Server", access=0x12019f, disposition=FILE_CREATE, share=7)`
2. 失败则 `NtSetSystemInformation(0x84, {1}, 4)`，再重复一次
3. 打开成功后再以 server 句柄为 RootDirectory 打开 `\Reference`
4. 对 Reference 句柄发 `NtDeviceIoControlFile(IOCTL_LAUNCH_SERVER=0x500037)` 启动 conhost

排查 `STATUS_DLL_INIT_FAILED` (`0xC0000142`) 时，先看启动走了哪条路径，再检查镜像内的 `conhost.exe` 是否能加载、注册输入事件并发出首个 `READ_IO`。宿主已就绪不等于应用已附着；还需检查 `Connect` 的完成状态。`AttachConsole` 找到同 Session 的目标后使用已有宿主，`FreeConsole` 只断开当前进程。详见 [ConDrv 文件接口](../src/console/console.cpp)。

### 对象路径 RootDirectory 语义

KernelBase 打开 `\Device\ConDrv\Server` 下的 `\Reference` 时，`OBJECT_ATTRIBUTES.ObjectName`
是 `L"\\Reference"` 且 `RootDirectory = server handle`。对象管理器把这当作相对名字：
`root_path + name`（即使 name 以 `\` 开头），随后简化重复的 `\`。对文件对象，`RootDirectory` 指向目录句柄时同样做前缀拼接。

另外 `NtCreateSection` 的 `ObjectAttributes` 可以为 NULL（匿名 section）；此时应返回成功且
path 为空，不能返回 `STATUS_INVALID_PARAMETER`。

## CSR 共享节与消息布局

这里记录调试时需要的地址约定。会话和调用语义见[用户态服务](services.md#csr启动期的另一条路径)，偏移常量见 [csr_layout.hpp](../src/abi/csr_layout.hpp)。

- [csr_create_section](../src/services/csr_section.cpp) 为每个 Session 填充并封印一个 `0x10000` 字节的 `memfd`。节内的指针按约定的 `kServerBase` 编码，并非本地映射地址。
- 起始处是 `ReadOnlyStaticServerData[16]`。索引 1 指向按 16 字节对齐的 `BASE_STATIC_SERVER_DATA`。其 `+0x00`、`+0x10`、`+0x20` 是 Windows 根目录、系统目录和该 Session 的命名对象目录。KernelBase 用 `+0x9E8` 的自身指针重定位内部字符串。
- `NtConnectPort` 的 `CSR_API_CONNECTINFO`：`+0x00` 和 `+0x08` 分别指向共享节和起始处的静态表，`+0x28` 是本会话当前 CSR 宿主的 NT PID。最大消息长度 `0x3B8`。
- x64 CSR 消息从 `PORT_MESSAGE` 开始。`+0x30` 的 `ApiNumber` 高 16 位是 server DLL 索引，低 16 位是 API 编号；`+0x34` 是 `ReturnValue`，`+0x40` 开始是参数体。即使传输成功，仍须检查 `ReturnValue`。例如 `NtCreateUserProcess` 成功后，KernelBase 还会发送 basesrv 创建通知；这一步失败也可能导致子进程被终止。
