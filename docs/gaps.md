# Windows CLI 兼容性缺口

目标是在不替换微软 DLL 的前提下，让 Windows x64 命令行程序得到正确的输出、退出码和跨进程行为。[服务清单](syscalls.md)记录入口；下文区分实现限制和还没有回归用例的场景。

## 已知限制

| 路径 | 已有能力 | 仍有限制 |
| --- | --- | --- |
| 句柄传递 | 同一 server 内可在两个其他进程之间复制磁盘文件、管道、Section、事件、互斥体、信号量、计时器、IOCP、注册表键和注册表事务 | 两端都要求复制权限；远端移走后本地缓存按需失效，见[对象与句柄](syscalls.md#对象句柄与查询) |
| 文件与异步 I/O | 共享模式、删除未决、字节范围锁等待、目录变更通知、重叠 I/O、取消及完成通知 | 递归监听新目录有注册窗口；缺少完整 oplock 和文件 ACL 语义 |
| IOCP 与原生线程池 | 单包和批量取包、跨进程消费、工作/等待/定时器/I/O 回调 | 未实施 IOCP 工作线程并发配额；等待完成包不支持互斥体，工作线程工厂不支持 ALPC 延迟工作 |
| 线程与 APC | 同进程普通用户 APC、可警报等待、定时器 APC | 不支持跨进程或特殊 APC；`NtCreateThreadEx` 限当前进程 |
| 注册表 | 原生 hive、持久化修改、跨进程通知、WOW64 视图、基本 DACL 和事务 | 权限检查使用固定身份；并发写入可使事务冲突，事务内不支持通知或 hive 操作。动态挂载不跨会话保留，详见[注册表](syscalls.md#注册表) |
| 网络 | AFD 支持 IPv4/IPv6 回环、异步 Poll、AcceptEx/ConnectEx、取消和半关闭 | 不支持双栈套接字、外部网络或外部 DNS；通配地址绑定也限制在回环 |
| 本地端口 | 同一 server 内 LPC 双向请求、乱序应答、ALPC 句柄与共享视图、超时取消及对端退出唤醒 | 不覆盖传统 LPC 连接视图、多句柄属性、完整安全上下文或具体 Windows 服务 |
| 桌面与系统服务 | ConDrv、内置 console host、CSR 初始化应答 | 没有完整 ALPC、win32k 窗口、消息循环或绘图支持 |

## 还需验证

- **异常展开**：`stack_guard.c` 覆盖主线程与新线程逐页增长、栈溢出及普通保护页。`unwind.cpp` 检查 SSE 浮点异常和 MSVC ABI 的 C++ 析构顺序；尚未覆盖跨 DLL 抛出和嵌套重抛。
- **命令行应用**：`make compat` 覆盖 CMD 目录、环境、退出码、管道和排序；不覆盖复杂批处理。Ninja 需另备 Windows 可执行文件验证并行构建与增量重建，Node.js 需另备 Windows 可执行文件验证子进程、管道和退出码。宿主程序不能替代 guest 验收。
- **跨阶段回归**：先运行 `make test`，再运行 `make -k compat python-concurrency registry-cold check`。`registry-cold` 验证独立根下的共享和重启，不替代默认根下 `registry` 的子键创建或 `registry_transaction` 的输出检查；排查时保留原始注册表日志。
- **Python 生态**：当前使用 Windows Embeddable 包验证选定的标准库场景，不据此推断 pip、第三方扩展或完整标准库兼容。

## 按症状选择回归

先按 [README](../README.md#快速开始) 准备 `--cli` 文件集。Python 目标另需 Windows Python，可用 `NTEMU_PYTHON` 指定 `python.exe`。以下目标各自运行，`make test` 不包含其余套件。

| 入口 | 检查内容 |
| --- | --- |
| `make check` / `make compat` | 前者检查 hello 输出、退出码和可选的 cmd 回显；后者必须有 `cmd.exe`，检查 `dir /b`、`cd`、环境继承和子进程退出码。缺少 `findstr.exe`、`where.exe` 或 `sort.exe` 时只跳过对应项 |
| `make test` | [guest 用例列表](../tests/run.sh)，含进程、同步、SEH、注册表、IOCP、线程池、管道、Winsock 和 localhost 解析 |
| `make registry-host` / `make registry-mutation-host` / `make registry-persistence-host` | 分别检查名称、hive、树和信息布局，键修改，以及日志、快照与恢复 |
| `make registry-cold` | 在临时 root 用四个独立 socket 并发读取 SYSTEM（要求 ACP 936）。随后跨 server 读写，检查其他客户端仍活跃时原 owner 不退出；全部退出后重启，持久值应保留、易失键应消失 |
| `make python-concurrency` | 线程、子进程、spawn、队列、进程池、文件、SQLite WAL、共享内存、Manager 和 worker 异常退出 |
| `make python-soak` | 多轮采样同一 guest 和私有 server 的资源。可用 `make python-soak-io`、`make python-soak-shared-io`、`make python-soak-consumers` 分别定位进程退出清理、共享 IOCP、并发与批量取包 |
| `make python-net` / `python3 tests/curl_http.py` | Windows Python 的 socket、selectors、asyncio Proactor 回环收发与取消；Windows curl 请求本地 HTTP 服务 |

定位失败时，先用 `--log 0` 记录 stdout、退出码和超时，再用 `--log 2` 检查返回状态与调用模块，必要时用 `--log 3` 查看对象、文件和内存操作。先排除缺少 EXE、DLL、语言资源或宿主设备的情况。加载器和 CRT 会探测可选服务，单条 `not implemented` 日志不足以认定根因。
