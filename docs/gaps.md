# Windows CLI 兼容性缺口

目标是在不替换微软 DLL 的前提下，让 Windows x64 命令行程序得到正确的输出、退出码和跨进程行为。[服务清单](syscalls.md)记录入口；下文区分实现限制和还没有回归用例的场景。

## 回归实测（2026-12-27）

默认 `rootfs`，Windows Python 3.12.10。基线 `46027ce` 的常规回归通过；修正 IOCP 退出统计后，`make test`、`make check` 和四个 Python 压力测试目标均通过。

| 入口 | 实测结果 |
| --- | --- |
| `make test` | 45/45 通过，包括 x87、跨 DLL 展开、嵌套重抛及默认 root 下的注册表读写和事务 |
| `make check`、`make compat` | 冒烟检查通过；CMD 8/8 通过，包括批处理和多行排序，无跳过 |
| `make node-compat` | Windows Node.js 22.16.0 默认 V8 模式通过：定时器启动 `cmd.exe`，分别读取 stdout 和 stderr，两个流结束后通过 `setImmediate` 传回退出码 7 |
| `make ninja-compat` | Windows Ninja 1.13.1 以 `-j2` 构建两个独立目标并合并；无修改时不重建，单个输入变更只重建对应分支及合并目标，失败子命令退出码 7 传回宿主 |
| `registry-host`、`registry-mutation-host`、`registry-persistence-host`、`registry-cold` | 三组宿主测试及跨 server 共享、重启恢复均通过 |
| `python-concurrency`、`python-net`、`python3 tests/curl_http.py` | 11 个并发子目标通过，回环网络通过，Windows curl 请求 `/ntemu` 返回 HTTP 200 |
| `python-soak` | 8 个场景各通过 12 轮，包括进程池、Manager、共享内存、进程反复创建退出及下列 IOCP 场景 |
| `python-soak-io` | 128 轮通过；256 个 worker 共发起 65,536 次挂起读，退出时释放 768 个端口和 2,048 个排队完成包 |
| `python-soak-shared-io` | 12 轮通过；12 个共享端口在子进程退出后保留，随后释放，存活进程完成 1,536 次读取 |
| `python-soak-consumers` | 并发与批量取包各通过 12 轮，分别收到 4,608 和 6,144 个不重复的完成包 |

**IOCP 退出统计。** `owners` 只统计仍持有引用的 guest 进程，不包括服务端内部引用。`io-exit`、`shared-io`、`consumers`、`batches` 的 `build/soak-<场景>.server.tsv` 末行均为 `procs=0`、`owners=0`、`surviving_ports=0`。重跑[压力测试](../tests/python_soak.py)会覆盖同名报告。

**旧 rootfs 升级。** 若运行 `.cmd` 时 stderr 报找不到 `ext-ms-win-cmd-util-l1-1-0.dll:CmdBatNotificationStub`，请从同一 Windows 镜像补齐 `Windows/System32/cmdext.dll`。新版提取脚本默认包含该文件；已有缓存 WIM 时可运行 `python3 scripts/extract_rootfs.py --cli`。

## 已知限制

| 路径 | 已有能力 | 仍有限制 |
| --- | --- | --- |
| 句柄传递与计数 | 第三个进程可在同一 server 的两个进程间复制或移动文件、管道、Section、同步对象、IOCP、注册表键和事务句柄 | 两端的真实进程句柄都须有复制权限。`ObjectBasicInformation` 区分句柄和逻辑引用，不模拟 Windows x64 的批量引用偏置，见[对象与句柄](syscalls.md#对象句柄与查询) |
| Job | 限制活动进程数、嵌套继承、脱离、最后句柄关闭时终止进程、完成端口通知 | 不实施 CPU 或内存配额 |
| 可执行内存 | 可执行页接受 `PAGE_TARGETS_INVALID` 和 `PAGE_TARGETS_NO_UPDATE`，可供 V8 设置代码页权限 | 不维护 CFG 目标位图，不提供间接调用目标检查 |
| 令牌与访问控制 | 注册表键和磁盘文件按打开时的有效令牌授权，支持线程模拟、组和特权调整、允许/拒绝 ACE 及 DACL 继承 | 用户 SID 固定，不支持 SACL 或条件 ACE。磁盘描述符持久化依赖宿主文件系统的扩展属性；这些检查不提供宿主隔离 |
| 文件与异步 I/O | 共享模式、删除未决、字节范围锁等待、目录变更通知、重叠 I/O、取消及完成通知 | 递归监听新目录有注册窗口；跨批次移动可能拆成删除与新增；缺少完整 oplock 语义 |
| IOCP 与原生线程池 | 单包和批量取包、跨进程消费、工作/等待/定时器/I/O 回调 | 未实施 IOCP 工作线程并发配额；等待完成包不支持互斥体，工作线程工厂不支持 ALPC 延迟工作 |
| 线程与 APC | 同进程普通用户 APC、可警报等待、定时器 APC | 不支持跨进程或特殊 APC；`NtCreateThreadEx` 限当前进程 |
| 注册表 | 原生 hive 只读，同一 root 下不同 server 共享修改层；支持持久化、跨进程通知、WOW64 视图和事务 | 并发写入可使事务冲突，事务内不支持通知或 hive 操作。动态挂载不跨会话保留，详见[注册表](syscalls.md#注册表) |
| 网络 | 宿主 IPv4/IPv6 TCP、UDP、双栈监听、异步 Poll、AcceptEx/ConnectEx、取消和半关闭；IP Helper 支持单播地址表、接口查询、默认 `GetAdaptersAddresses`、`GetIpForwardTable2` 和 `GetBestRoute2` | DNS 服务器采用宿主全局配置；WinNSI 轮询接口和单播地址键的增删，不覆盖属性变更、路由通知、DHCP 租约管理、完整策略路由和多路径选择 |
| HTTP | `make windows-http`、`make windows-https` 验证原版 WinHTTP、WinINet 重定向策略、显式代理、HTTPS CONNECT、401 Basic/Digest、407 Basic、连接复用、定长分段上传、分块读取、超时恢复、证书拒绝，以及异步并发 GET、挂起读取取消和错误回调；WinHTTP 另验证同步和异步 HTTP/1.1 分块上传 | 当前 WinINet 的 `HttpSendRequestExW` 仍附加 `Content-Length`，不支持未知长度分块上传；未验证集成登录和持久缓存；Digest 限显式 ASCII 凭据、`qop=auth` |
| 系统代理 | `make windows-proxy` 验证当前用户设置、进程级 Linux 环境变量、WinHTTP 默认和自动代理、WinINet `PRECONFIG`、DNS WPAD URL 发现及显式 PAC | 不主动请求 DHCP 选项 252；桌面自动代理取决于宿主 GIO 后端。静态绕过列表不支持 CIDR；不转换 SOCKS 或 TLS 代理。PAC 仅支持部分辅助函数，不缓存脚本，不支持代理认证下载 |
| SSPI | 支持本地安全包发现及 Schannel 兼容出站 TLS 流，使用宿主 CA 或 `SSL_CERT_FILE` 校验对端 | 不提供完整 LSASS、Windows 证书策略、服务端 TLS 或双向认证 |
| 本地端口 | SCM、LSA、EPM、DNS 配置查询和 WinHTTP 按身份分宿主运行，支持 ncalrpc 端点解析。WinHTTP 环境代理按调用进程隔离，等待 PAC 下载时仍可查询 SCM。同一 server 内 LPC 双向请求、乱序应答、ALPC 句柄与共享视图、超时取消及对端退出唤醒 | 不覆盖传统 LPC 连接视图、多句柄属性或完整安全上下文；LSA 仅提供本地 SSPI 目录和有限的用户名查询 |
| 服务管理 | 配置查询和分页枚举，创建、修改和延迟删除服务，无参数启动原生服务及独立 LocalSystem PE 服务，后者可报告状态并响应停止控制 | 不解析间接显示名资源，不支持 Windows 状态通知、依赖启动、共享 PE 宿主、驱动或账户密码 |
| 桌面与系统服务 | 分会话 CSR、窗口站与桌面、独立 X11/XWayland 和 Wayland 窗口、基础键鼠输入和软件 GDI、无显示消息循环 | 不保证跨应用置顶、焦点抢占或托管窗口绝对定位；窗口区域最多 64 个矩形，颜色键需 ARGB visual；没有完整标准控件、IME、硬件加速或完整 ALPC |

## 尚缺的应用级验证

以下是仓库回归尚不能回答的问题，不代表应用已知无法运行。验收应使用 Windows x64 程序，不能用宿主程序替代。

- **CMD**：已覆盖两层 `call :标签`、输出重定向和退出码传播，尚未覆盖延迟环境变量展开及复杂 `for /f` 脚本。
- **Ninja / CMake**：`make ninja-toolchain` 覆盖 MinGW UCRT、depfile、增量构建和编译错误恢复。`make cxx-toolchain` 和 `make cmake-toolchain` 分别直接和通过 Windows CMake 构建 libc++ DLL 与调用程序，尚未覆盖 MSVC SDK。
- **Node.js**：子进程测试不覆盖 npm、原生扩展或长时间运行的服务。
- **Python**：Windows Embeddable 包的选定标准库用例不覆盖 pip 安装、第三方原生扩展加载或完整标准库。

## 按症状选择回归

先按 [README](../README.md#快速开始) 准备 `--cli` 文件集。Python 目标另需 Windows Python，可用 `NTEMU_PYTHON` 指定 `python.exe`。`make test` 不包含其余套件；跨阶段排查可先运行 `make test`，再运行 `make -k compat python-concurrency registry-cold check`。

`make test` 中可按失败的[用例名](../tests/run.sh)定位：

- **异常与栈**：`seh`、`stack_guard` 检查异常分发、栈增长、溢出和保护页；`x87` 检查浮点故障与上下文恢复，`unwind` 检查 SSE 异常和 C++ 析构顺序。`unwind_dll` 从 DLL 抛出、在 EXE 按类型捕获并检查两侧析构顺序；`unwind_rethrow` 检查嵌套重抛保留同一异常对象，且各层清理只执行一次。
- **对象与权限**：`ob_remote`、`ob_counts`、`transfer` 检查跨进程传递、引用计数和对象寿命；`job`、`job_limits` 检查进程组行为；`token`、`security`、`registry_security` 检查令牌及文件、注册表授权。
- **注册表**：`registry` 检查子键创建等读写行为，`registry_transaction` 检查回滚和提交并输出 `registry_transaction ok`。临时 root 的 `registry-cold` 不能替代这两项；排查持久状态时先保留原始注册表日志。

| 入口 | 检查内容 |
| --- | --- |
| `make check` | 检查 `hello.exe` 输出 `hello world`、`hello_exit.exe` 退出码为 42。即使指定了其他 root，也仅在默认路径 `rootfs/Windows/System32/cmd.exe` 存在时检查 CMD 回显 |
| `make compat` | 需要 `cmd.exe` 和 `cmdext.dll`。检查目录、环境继承、子进程退出码及批处理嵌套调用（文件内容正确、stdout/stderr 为空、退出码 7）。缺少 `findstr.exe`、`where.exe` 或 `sort.exe` 时分别跳过 `pipe`、`path` 或多行 `sort` |
| `make node-compat` / `make ninja-compat` | 先用新版 `--cli` 文件集补齐 Node 所需的 DLL。另备 Windows x64 程序，分别用 `NTEMU_NODE`、`NTEMU_NINJA` 指定宿主上的 EXE 路径，默认 `.work/node/node.exe`、`.work/ninja/ninja.exe`。两项目标独立运行，不包含在 `make compat` 中 |
| `make test` | 除上述用例外，还检查进程、同步、命名空间、LPC/ALPC、IOCP、线程池、管道、Winsock 和 localhost 解析 |
| `make registry-host` / `make registry-mutation-host` / `make registry-persistence-host` | 分别检查名称、hive、树和信息布局，键修改，以及日志、快照与恢复 |
| `make registry-cold` | 在临时 root 用四个独立 socket 并发读取 SYSTEM（要求 ACP 936）。随后跨 server 读写，检查其他客户端仍活跃时原 owner 不退出；全部退出后重启，持久值应保留、易失键应消失 |
| `make python-concurrency` | 线程、子进程、spawn、队列、进程池、文件、SQLite WAL、共享内存、Manager 和 worker 异常退出 |
| `make python-soak` | 多轮采样同一 guest 和私有 server 的资源。可用 `make python-soak-io`、`make python-soak-shared-io`、`make python-soak-consumers` 分别定位进程退出清理、共享 IOCP、并发与批量取包 |
| `make python-net` / `python3 tests/curl_http.py` | Windows Python 的 socket、selectors、asyncio Proactor 回环收发与取消；Windows curl 请求本地 HTTP 服务 |
| `make python-https` | Windows Python 与系统自带的 curl 请求本地 HTTPS 服务，检查 SNI，并拒绝主机名不匹配和不受信任的证书 |

定位失败时，先用 `--log 0` 记录 stdout、退出码和超时，再用 `--log 2` 检查返回状态与调用模块，必要时用 `--log 3` 查看对象、文件和内存操作。先排除缺少 EXE、DLL、语言资源或宿主设备的情况。加载器和 CRT 会探测可选服务，单条 `not implemented` 日志不足以认定根因。
