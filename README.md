# ntemu

在 Linux/x86_64 上运行的 **用户态 Windows NT 内核模拟器**，思路与 [PocketNT](https://github.com/everettjf/PocketNT) 相同：
不跑虚拟机、不做指令翻译/JIT，直接把未经修改的 x86_64 Windows PE 程序和微软自己的 DLL
映射进普通 Linux 进程，用 Syscall User Dispatch + `SIGSYS` 截获 Windows 代码发出的 `syscall`，由本进程扮演
NT 内核回答系统调用。Microsoft 的 ntdll 加载器、kernel32/kernelbase、ucrtbase 等真实代码照常在
用户态执行。

当前已验证（Windows 11 26H2 x64 中文商业版 ISO，build 26300.9457）：

- 自带的 CRT-free `hello.exe`：加载 kernel32/kernelbase，输出 `hello world`，返回码 0。
- 该 ISO 里真实的 `cmd.exe /c echo hello world`：额外加载 ucrtbase、kernel.appcore、msvcrt，
  输出 `hello world`，`cmd.exe /c exit /b 7` 返回 7。
- 真实 `cmd.exe` 通过 ConDrv + 内置 console host 运行，支持虚拟控制台屏幕/输入和核心控制台 API；
  支持标准输出重定向和基础管道读写。卷信息类、当前目录和伪令牌句柄已有修正，见 [兼容性路线](docs/gaps.md)。

**只运行可信程序。** ntemu 不是沙箱，guest 执行原生代码，`Z:` 可访问宿主文件系统。

## 快速开始

```bash
# 1. 从 Windows ISO 提取最小 rootfs（会调用 7z / wimlib-imagex）
scripts/extract_rootfs.py --iso /path/to/windows11-x64.iso
# 或手动指定：--wim .work/sources/install.wim --index 3
# 已有 WIM 时补齐 make compat 的命令、依赖和中文资源
python3 scripts/extract_rootfs.py --cli

# 2. 编译模拟器和测试程序（需要 SQLite 和 liburing 开发包）
make -j$(nproc)
make hello

# 3. 运行
./build/ntemu tools/hello.exe
./build/ntemu --log 0 tools/hello.exe
./build/ntemu 'C:\Windows\System32\cmd.exe' /c echo hello world

# 4. 自动验证
make check

# 5. 完整回归套件（进程/线程/同步/文件/上下文）
make test

# 6. 真实 Windows CLI 回归（需要 cmd.exe；缺少的可选工具记为 SKIP）
make compat

# 7. Windows Python Embeddable 回环网络（需要 --cli，使用未修改的 x64 包）
curl -fL https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip -o .work/python312.zip
echo '4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3  .work/python312.zip' | sha256sum -c -
unzip .work/python312.zip -d .work/python312
make python-net  # 也可用 NTEMU_PYTHON 指定已解压的 python.exe
# 同一回归也可运行新版 Windows Embeddable 包
NTEMU_PYTHON=.work/python314/python.exe make python-net
NTEMU_PYTHON=.work/python315/python.exe make python-net
```

参数：`--root DIR`（默认 `rootfs`）、`--cwd PATH`、`--log N`（0 安静，1 信息默认，2 跟踪系统调用，
3 更详细）、`-v`/`-vv`。`PROGRAM` 可以是宿主机路径（映射为 `Z:`）或 Windows 路径（`C:\...`）。

## 工作原理

| PocketNT（Android/ARM64） | ntemu（Linux/x86_64） |
| --- | --- |
| `svc #0` 触发 seccomp `SIGSYS`，按 ntdll 导出 stub 里的立即数绑定服务号 | `syscall` 由 Syscall User Dispatch（`PR_SET_SYSCALL_USER_DISPATCH` + 每线程 selector）在 ntdll 导出 stub 读出 SSN 并绑定 handler |
| `x18` 存 TEB，主机代码用独立 x18 | `GS` 基址存 TEB（`arch_prctl(ARCH_SET_GS)`），主机代码使用 Linux `FS` TLS，两者共存 |
| 映射 ntdll/exe，构造 PEB/TEB/ProcessParameters/KUSER_SHARED_DATA，跳转 `LdrInitializeThunk` | 相同；x64 `CONTEXT` 作为参数传入，`NtContinue` 恢复寄存器后进入 `RtlUserThreadStart` |
| Microsoft ntdll 加载器加载 DLL、解析 API Set、调用 DllMain | 相同；API Set schema 取自 `apisetschema.dll` 的 `.apiset` 节 |
| win32k 会话 | csrss 替身：`\Sessions\1\Windows\SharedSection` + ApiPort（`NtConnectPort`/`NtAlpcSendWaitReceivePort`），供 kernelbase 初始化读取静态服务器数据 |
| 每进程独立内核 + 共享会话 | 独立 kernel server 进程（wineserver 式）：进程/线程注册表、对象命名空间、同步对象与等待队列、文件共享模式、命名 section 元数据与 fd 都在 server 内；各 ntemu 进程/线程通过 Unix socket RPC 访问 |

模块：

- `src/runtime/trap.cpp`：Syscall User Dispatch（主机可执行区间放行，其余 IP 的 syscall 触发 `SIGSYS`；每线程 selector）、
  寄存器上下文转换、`NtContinue` 恢复、线程暂停/终止信号、崩溃诊断。
- `src/runtime/syscall.cpp`：解析 ntdll `Nt*` 导出 stub → SSN，分发，未实现服务记录日志。
- `src/memory/vm.cpp`：Windows 视角的地址空间（MEM_RESERVE/COMMIT/DECOMMIT/RELEASE、占位符、保护、查询、
  section view 映射），底层是 mmap/mprotect。
- `src/memory/image.cpp`：PE32+ 解析、映射、重定位（DIR64/HIGHLOW）、节保护、导出表、section 信息。
- `src/boot/boot.cpp`：KUSER_SHARED_DATA（含 0x7FFE0308 `SystemCall=0` 走 `syscall`）、PEB/TEB、
  进程参数、NLS 码表、标准句柄、初始栈和线程。
- `src/fs/fs.cpp`：Windows 路径（`\??\C:\...`、`\SystemRoot\...`、`\Device\HarddiskVolume3\...`、`Z:`）
  到 rootfs 的大小写不敏感解析。
- `src/server/kernel.cpp`：server 侧内核状态：会话 CID 分配、对象命名空间、等待锁与唤醒。
- `src/server/server.cpp`：kernel server 进程（`--server` 内部模式，客户端自动拉起）：poll 事件循环、对象引用计数、
  跨进程等待队列、文件 share/delete-pending 组、section 元数据与 fd 传递（`SCM_RIGHTS`）、进程/线程退出与清理。
- `src/client/kernel_client.cpp`、`src/common/protocol.cpp`：客户端连接（自动启动 server、每线程独立连接）、Unix `SOCK_SEQPACKET` 请求/响应协议。
- `src/syscalls/nt_*.cpp`：NT 系统调用实现（内存、section/文件、同步、进程/线程/token、系统信息、csr、
  WNF、SQLite 注册表）。
- `src/syscalls/nt_csr.cpp`：csrss SharedSection 与 ApiPort 替身。
- `src/console/`：`\Device\ConDrv` 设备、虚拟控制台屏幕/输入和 console host 进程。
- `src/registry/`：SQLite 注册表存储与原生 regf hive 导入。
- `src/common/nt.hpp`、`src/common/object.*`：NT 类型/状态码/结构布局、对象类型与句柄表。
- `src/common/log.*`、`src/common/util.cpp`：日志与 UTF-16/字符串辅助。
- `tools/hello.c`、`tools/hello_exit.c`：不依赖 CRT、只导入 kernel32.dll 的测试 PE。
- `tests/guest/`、`tests/run.sh`：进程/线程/同步/文件/目录/上下文/注册表/WNF/对象回归测试程序与运行脚本（`make test`）。

## 当前边界

- 注册表：`NtOpenKey` 等由 SQLite（`<root>/registry.db`）支撑，启动时导入
  `Windows/System32/config/{SYSTEM,SOFTWARE,SAM,SECURITY,DEFAULT}` 与 `Users/Default/NTUSER.DAT`，
  支持查询、枚举、创建、改名、写入和删除。`NtNotifyChangeKey` 支持本进程的键和键值变更事件，
  hive 加载/保存、事务和 `NtQueryMultipleValueKey` 等未完整实现。
- 控制台：已实现 `\Device\ConDrv` + console host（`src/console/`），包括虚拟控制台屏幕、输入、
  核心控制台 API、宿主终端启动和子进程控制台创建/继承；尚未实现 win32k 窗口/消息 API。
- 线程：支持 `NtCreateThreadEx`（含 `CREATE_SUSPENDED`）、`SuspendThread`/`ResumeThread`（同进程与远程线程）、
  同/跨进程 `NtOpenThread`/`NtTerminateThread`、线程句柄等待/退出码、`ThreadAmILastThread`、每线程独立 server 连接与
  TEB/栈、线程退出清理。支持同进程普通用户 APC 和可警报等待；不支持特殊 APC 或跨进程 APC。
  `NtCreateThreadEx` 仅支持当前进程；优先级/亲和性实际调度未实现。
- 异常：基础 x64 SEH 通过 `KiUserExceptionDispatcher` 分发，支持显式抛出、访问违例恢复和未处理异常退出。
  栈溢出、完整浮点异常映射和 C++ 栈展开仍需验证。
- 其他：支持控制台程序加载 USER32/GDI32 所需的基础初始化；不支持图形绘制、窗口和消息循环。
  CSR 仅模拟部分同步应答，尚无完整 ALPC、网络和 Direct3D 支持。
- 网络：`--cli` 提供 Winsock 服务提供程序；支持 IPv4 和 IPv6 UDP/TCP 回环、UDP 重叠收发及 `select`/`WSAPoll`。
  `python3 tests/curl_http.py` 使用 Windows `curl.exe` 请求本地临时 HTTP 服务并检查响应。
  仅限本机，通配地址绑定限定到 `127.0.0.1` 或 `::1`，IPv6 套接字只接受 IPv6。名称解析限本地，不提供外部 DNS。
- 进程创建/共享：支持 `NtCreateUserProcess`（`CreateProcessA`/`W`）：当前进程 fork/exec 新 ntemu host 子进程并 attach 到同一
  server，子进程在独立 host 地址空间加载镜像/PEB/TEB/ProcessParameters；支持 `CREATE_SUSPENDED` + `ResumeThread`、
  Process/Thread 句柄等待与退出码、`PS_CREATE_INFO`/`PS_ATTRIBUTE_LIST` 的 ClientId/ImageInfo/Teb 输出，以及
  `OBJ_INHERIT` 句柄继承（file/section/event/mutex/semaphore/process/thread/port 等通过 server `DescribeObject` 传递
  fd/元数据）。子进程控制台可继承父控制台、申请可见终端或隐藏控制台。顶层进程使用默认 Windows 环境；
  子进程继承启动时的环境快照，显式指定的环境块替代继承值。
  多实例通过同一 server 共享命名对象、等待、section 与文件共享模式；server 空闲（最后一个客户端断开）后退出。
- 跨进程内存：`NtReadVirtualMemory`/`NtReadVirtualMemoryEx`、`NtWriteVirtualMemory` 通过 Linux
  `process_vm_readv`/`process_vm_writev`（进程启动时 `PR_SET_PTRACER_ANY`）；远程 `NtAllocateVirtualMemory(Ex)` 由 server
  管理每个进程启动时预映射的 64 MiB arena，`NtFreeVirtualMemory` 释放分配元数据，`NtProtectVirtualMemory` 仅更新元数据，
  `NtQueryVirtualMemory` 基本类（0/8）使用 arena 元数据与 `/proc/<host_pid>/maps` 近似。限制：远程分配仅在 arena 内、
  释放后 host 映射保留、保护未实际生效、不支持远程映射 section 或其他 Query 信息类。
- 文件：server 按规范化主机路径维护 open 组，检查 access/share 冲突（`STATUS_SHARING_VIOLATION`）、删除未决
  （`STATUS_DELETE_PENDING`），`FILE_DELETE_ON_CLOSE` / 删除处置在最后句柄关闭时 unlink，重命名同步更新组；
  支持基础命名管道、匿名管道及常用卷信息查询。重叠 I/O 支持事件、APC 和完成端口通知，
  异步磁盘读写和挂起的管道请求需要宿主允许 io_uring。尚无完整的跨进程异步 I/O、byte-range locks、oplock 和 ACL 语义。
- server socket 默认在 `$XDG_RUNTIME_DIR`（或 `/tmp`）的 `ntemu-<uid>/session-<rootfs-hash>.sock`，可用 `NTEMU_SERVER` 覆盖。


## 调试

`--log 2` 会打印每个系统调用及参数、返回值、调用方模块+偏移（如 `KERNELBASE.dll+0xbf56c`）。
未实现的服务只提示一次。`--log 3` 额外打印对象/文件/内存操作细节。

## 参考文档

实现时查到的结构布局、加载器行为、来源链接和踩坑记录整理在 [docs/reference.md](docs/reference.md)；
系统调用覆盖情况见 [docs/syscalls.md](docs/syscalls.md)，当前优先缺口见 [docs/gaps.md](docs/gaps.md)。
