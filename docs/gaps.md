# 已知缺口与后续工作

记录截至 2026-12-27 对真实 `cmd.exe` 运行路径和源码审计发现的功能缺口。
这些缺口按“对常规 Windows 程序的实际影响 / 修复成本”排序；每项包含可复现证据和验收方式。

## 总览

| 优先级 | 缺口 | 当前证据 | 状态 |
| --- | --- | --- | --- |
| P0 | `NtQueryVolumeInformationFile` 信息类编号错位 | `cmd /c vol`、`cmd /c dir /b C:\Windows` 退出 1；日志 `NtQueryVolumeInformationFile class 1 not supported` | 待修 |
| P2 | 伪令牌句柄未解析 | `NtQueryInformationToken(~2, ...)` 返回 `STATUS_INVALID_HANDLE` | 待修 |
| P1 | 命名管道与 `\Device\NamedPipe\` 缺失 | `cmd /c "echo abc \| findstr b"` 退出 1；`device NAMEDPIPE\ not available` | 待修 |
| P3 | 用户态 SEH / 异常分发 | 宿主故障只打印诊断并退出；`NtRaiseException` 返回 `STATUS_NOT_IMPLEMENTED` | 待修 |
| P4 | APC、定时器、IO 完成包 | `NtAlertThread` 等空成功；`NtCreateIoCompletion`/`NtCreateWaitCompletionPacket` 返回 `STATUS_NOT_SUPPORTED` | 记录 |
| P4 | 跨进程句柄复制与远程线程 | 跨进程 `NtDuplicateObject` 与 `NtCreateThreadEx` 返回 `STATUS_NOT_SUPPORTED` | 记录 |
| P4 | 注册表并发锁提示 | 连续启动时偶发 `sqlite3` `database is locked` / `cannot commit - no transaction is active` 日志 | 记录 |

## P0：`NtQueryVolumeInformationFile` 信息类编号错位

- 位置：`src/syscalls/nt_file.cpp` 的 `NtQueryVolumeInformationFile`。
- 问题：实现里的 `switch (cls)` 把 `FileFsVolumeInformation` 写成 class 0，把 `FileFsSizeInformation` 写成 5、
  `FileFsAttributeInformation` 写成 7、`FileFsFullSizeInformation` 写成 8；Windows `FS_INFORMATION_CLASS`
  真实编号是 `1=Volume, 3=Size, 4=Device, 5=Attribute, 7=FullSize, 8=ObjectId`。
- 影响：
  - `cmd` 查询 class 1 取卷信息得到 `STATUS_INVALID_INFO_CLASS`，`vol` 退出 1，`cd C:\Windows & cd` 打印 `C:\`。
  - `cmd` 查询 class 5 期望 `FILE_FS_ATTRIBUTE_INFORMATION`，却收到 24 字节 `FILE_FS_SIZE_INFORMATION`，
    最大文件名长度和文件系统名为空，导致 `dir /b C:\Windows` 在调用 `NtQueryDirectoryFile` 前退出 1。
- 验收：
  ```sh
  ./build/ntemu --log 0 'C:\Windows\System32\cmd.exe' /c 'dir /b C:\Windows'
  ./build/ntemu --log 0 'C:\Windows\System32\cmd.exe' /c 'cd C:\Windows & cd'
  ./build/ntemu --log 0 'C:\Windows\System32\cmd.exe' /c vol
  ```
  前两条输出非空目录列表/`C:\Windows`，`vol` 输出卷信息并返回 0；`make test` 不回归。

## P2：伪令牌句柄未解析

- 位置：`src/common/object.hpp` 的 `ref_as` 与 `src/syscalls/nt_process.cpp` 的令牌处理。
- 问题：`ntdll`/`kernelbase` 传入 `kCurrentProcessToken`（`~2`）、`kCurrentThreadToken`（`~3`）、
  `kCurrentThreadEffectiveToken`（`~4`）时，`ref_as<Token>` 只查找句柄表，返回 `STATUS_INVALID_HANDLE`。
- 影响：令牌查询、复制、设置等常规路径失败，kernelbase 走错误回退分支。
- 验收：新增 guest fixture 或日志确认 `NtQueryInformationToken(kCurrentProcessToken, TokenUser, ...)` 返回成功，
  `NtDuplicateToken` 接收伪句柄成功；`NtQueryInformationToken(kCurrentThreadToken, ...)` 在无模拟令牌时返回
  `STATUS_NO_TOKEN`。

## P1：命名管道

- 位置：`src/syscalls/nt_file.cpp` 的 `open_file` 设备分支与 `NtCreateNamedPipeFile`（当前返回 `STATUS_NOT_SUPPORTED`）。
- 问题：
  - `cmd` 打开 `\Device\NamedPipe\` 走 `NAMEDPIPE\` 设备分支，返回 `STATUS_OBJECT_NAME_NOT_FOUND`。
  - 即使打开目录成功，`NtCreateNamedPipeFile` 也没有实现。
- 影响：`cmd` 管道、重定向组合、进程间命名管道通信全部不可用。
- 验收：
  ```sh
  ./build/ntemu --log 0 'C:\Windows\System32\cmd.exe' /c 'echo abc | findstr b'
  ```
  输出 `abc` 且返回 0；新增 guest fixture 验证匿名/命名管道读写和关闭对端后的 `STATUS_PIPE_BROKEN`；
  `make test` 不回归。

## P3：用户态 SEH / 异常分发

- 位置：`src/runtime/trap.cpp` 的 `on_fault` 与 `src/syscalls/nt_process.cpp` 的 `NtRaiseException`。
- 问题：
  - `SIGSEGV`/`SIGILL`/`SIGFPE` 等宿主信号直接 `dump_state` 后 `_exit`，没有构造 `EXCEPTION_RECORD`/`CONTEXT`
    并转入 `ntdll!KiUserExceptionDispatcher`。
  - `NtRaiseException` 仅记录日志并返回 `STATUS_NOT_IMPLEMENTED`。
- 影响：真实 PE 的 `__try/__except`、C++ 异常、访问违例处理、`RaiseException` 等无法按 Windows 语义运行。
- 验收：新增 guest fixture 覆盖 `__try/__except` 捕获显式 `NtRaiseException`、访问违例恢复、以及未捕获异常终止；
  保留 `make test` 通过。

## P4：次级缺口

### APC、定时器、IO 完成包

- `NtAlertThread`/`NtAlertResumeThread`/`NtTestAlert` 目前为空成功（`src/syscalls/nt_sync.cpp`）。
- `NtCreateIoCompletion`、`NtCreateWaitCompletionPacket` 返回 `STATUS_NOT_SUPPORTED`
  （`src/syscalls/nt_system.cpp`）；`NtCreateEventPair` 返回 `STATUS_NOT_IMPLEMENTED`。
- 缺失 `NtCreateTimer`、`NtSetTimer`、`NtQueueApcThread`、`NtRemoveIoCompletion` 等 handler。
- 建议：先做最小可用的 IO 完成对象（创建、设置、移除完成包）和 alertable wait 语义，再接重叠文件 I/O。

### 跨进程句柄与远程线程

- `NtDuplicateObject` 在源/目标进程不是当前进程时返回 `STATUS_NOT_SUPPORTED`（`src/syscalls/nt_object.cpp`）。
- `NtCreateThreadEx` 对非当前进程返回 `STATUS_NOT_SUPPORTED`（`src/syscalls/nt_process.cpp`）；
  `NtCreateProcess`、`NtCreateProcessEx`、`NtCreateThread` 没有 handler。
- 这是调试器、注入和跨进程作业控制的关键路径，依赖远程线程入口、远程地址空间和句柄表 RPC 的完善。

### 注册表并发锁提示

- 现象：连续运行时偶发 `[registry] sqlite error: database is locked` /
  `cannot commit - no transaction is active`（刚重建 `registry.db` 后第一次 `cmd /c ver` 可复现）。
- 位置：`src/registry/registry.cpp`；已设置 `PRAGMA busy_timeout=10000` 和 WAL，但需检查导入 hive 时的事务
  边界与错误传播，区分“导入失败”和“库被占用”。

## 文档漂移记录

- 本轮已同步 `README.md` 与 `docs/syscalls.md`：注册表和 ConDrv 控制台已实现；handler 计数按当前源码更新；
  `NtDeviceIoControlFile`/`NtFsControlFile` 归入已实现；移除未实现列表中已有 handler 的
  `NtQueryMultipleValueKey`/`NtRenameKey`。
- `docs/reference.md` 中早期“注册表全部返回 `OBJECT_NAME_NOT_FOUND`”“detached 控制台”等描述已标注为历史路径
  或更新为当前实现说明。
