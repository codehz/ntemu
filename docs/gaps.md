# Windows CLI 兼容性路线

近期目标：在不替换微软 DLL 的前提下，让批处理、子进程和多线程命令行程序得到正确的输出与退出码。以真实命令和可重复的 guest 用例判断进展；[服务清单](syscalls.md)只说明入口覆盖，不代表完整语义。

## 已有能力与验证边界

| 路径 | 已实现 | 还需区分 |
| --- | --- | --- |
| 文件系统 | 常用卷信息类已按 `FS_INFORMATION_CLASS` 编号分发，支持目录枚举 | `dir /b` 应列出 System32，`cd` 应改变当前目录，`vol` 输出受语言资源影响 |
| 令牌 | 识别当前进程、线程及有效线程伪令牌 | 无模拟令牌的线程查询与有效令牌回退不是同一种行为 |
| 管道 | 匿名及命名管道基础读写、对端关闭，见 `tests/guest/pipes.c` | 管道创建成功不代表外部筛选器能加载 |
| 异常 | x64 SEH 基础分发与恢复，见 `seh.c`、`unhandled.c` | 尚未验证栈增长、栈溢出和 MSVC C++ 析构展开 |

## P0：批处理和多进程

- **真实命令回归**：`make compat` 需要 `cmd.exe`，额外的 `findstr.exe`、`where.exe` 和 `sort.exe` 缺失时单独记为 SKIP。检查输出、退出码与超时，不用本地化错误消息判断结果。
- **环境继承**：`make compat` 检查嵌套 `cmd /c set`，`tests/guest/process.c` 检查 `CreateProcess` 的环境传递。
- **注册表冷启动**：用 `make registry-cold` 在独立临时目录并发启动四个读者，检查 SYSTEM 导入、`CurrentControlSet` 查询和重复数据。与现有 `registry.c` 一样，测试要求中文镜像的 ACP 为 936，不会删除日常使用的 `registry.db`。

## P1：让原生 ntdll 线程池工作

1. **IOCP**：`tests/guest/iocp.c` 覆盖手动投递、超时、批量取包及跨线程唤醒；尚缺工作线程并发配额。
2. **等待完成包与线程池**：`iocp.c` 检查取消与重用；`threadpool.c` 检查原生工作、等待、定时回调及自定义池双线程并发。还需覆盖工作线程回收和复杂并发调度。
3. **可警报等待与定时器**：`apc.c` 覆盖同进程排队、按序回调、显式警报、等待中断及 IOCP；`timer.c` 覆盖周期、取消、状态查询和定时器 APC。还缺跨进程、线程启动前分发和特殊 APC。
4. **重叠 I/O**：`overlapped.c` 覆盖文件与管道，`tp_io.c` 检查原生线程池接收管道读取和取消通知。仍需完善跨进程继承后的完成端口关联。

## 后续按应用阻塞程度排序

- `make python-net` 使用 Windows Python Embeddable 验证 socket、selectors、asyncio 默认 Proactor 的回环收发、任务取消和并发 Streams。未覆盖 pip、第三方扩展或完整标准库。7-Zip CLI、SQLite CLI 仍是文件兼容性验证候选。
- 用带析构函数的 MSVC C++ 程序验证异常展开；进程与系统信息类按实际失败补齐。
- AFD 限 IPv4/IPv6 回环；`winsock.c` 覆盖异步 Poll、AcceptEx/ConnectEx 初始数据与上下文更新、并发取消与重用、连接被拒绝、复位和半关闭。`inet6.c` 覆盖 IPv6 TCP 和重叠 UDP，`resolve.c` 验证 localhost。尚缺双栈套接字、外部 DNS、完整 ALPC 和 win32k。跨进程句柄复制仍未支持。

## 如何定位失败

用 `--log 0` 采集 stdout 和退出码，再对失败命令用 `--log 2` 检查返回状态与调用模块；文件和对象路径用 `--log 3`。先确认目标程序、依赖 DLL 和语言资源存在。加载器和 CRT 会探测可选服务，单条 `not implemented` 日志不足以认定根因。
