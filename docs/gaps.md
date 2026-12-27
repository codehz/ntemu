# Windows CLI 兼容性路线

近期目标：在不替换微软 DLL 的前提下，让批处理、子进程和多线程命令行程序得到正确的输出与退出码。以真实命令和可重复的 guest 用例判断进展；[服务清单](syscalls.md)只说明入口覆盖，不代表完整语义。

## 已有能力与验证边界

| 路径 | 已实现 | 还需区分 |
| --- | --- | --- |
| 文件系统 | 常用卷信息类已按 `FS_INFORMATION_CLASS` 编号分发，支持目录枚举 | `dir /b` 应列出 System32，`cd` 应改变当前目录，`vol` 输出受语言资源影响 |
| 令牌 | 识别当前进程、线程及有效线程伪令牌 | 无模拟令牌的线程查询与有效令牌回退不是同一种行为 |
| 管道 | 匿名及命名管道基础读写、对端关闭，见 `tests/guest/pipes.c` | 管道创建成功不代表外部筛选器能加载，也不代表支持重叠 I/O |
| 异常 | x64 SEH 基础分发与恢复，见 `seh.c`、`unhandled.c` | 尚未验证栈增长、栈溢出和 MSVC C++ 析构展开 |

## P0：批处理和多进程

- **真实命令回归**：`make compat` 需要 `cmd.exe`，额外的 `findstr.exe`、`where.exe` 和 `sort.exe` 缺失时单独记为 SKIP。检查输出、退出码与超时，不用本地化错误消息判断结果。
- **环境继承**：`make compat` 检查嵌套 `cmd /c set`，`tests/guest/process.c` 检查 `CreateProcess` 的环境传递。
- **注册表冷启动**：用 `make registry-cold` 在独立临时目录并发启动四个读者，检查 SYSTEM 导入、`CurrentControlSet` 查询和重复数据。与现有 `registry.c` 一样，测试要求中文镜像的 ACP 为 936，不会删除日常使用的 `registry.db`。

## P1：让原生 ntdll 线程池工作

1. **IOCP**：从手动投递、提取、超时、批量取包开始。`NtCreateIoCompletion` 目前返回 `STATUS_NOT_SUPPORTED`。验证 key、context、状态及字节数，不依赖异步文件读写。
2. **等待完成包**：将可等待对象关联到完成端口，验证触发与取消竞争不会重复投递。`NtCreateWaitCompletionPacket` 仍未支持。用原生 `CreateThreadpoolWork` 和 `CreateThreadpoolWait` 检验实际调用链。
3. **可警报等待与定时器**：`NtAlertThread`、`NtAlertResumeThread`、`NtTestAlert` 目前仅返回成功。区分普通等待、可警报等待、超时和周期定时器取消。
4. **重叠 I/O**：覆盖同步完成、`STATUS_PENDING`、取消和关闭；检查最终 `IO_STATUS_BLOCK`、事件与完成包的一致性。

## 后续按应用阻塞程度排序

- 先用 7-Zip CLI、SQLite CLI 验证文件属性、字节范围锁、原子替换与多线程；用 Python Embeddable 检验 DLL 搜索与 Unicode 环境。它们是候选目标，不是已通过清单。
- 用带析构函数的 MSVC C++ 程序验证异常展开；进程与系统信息类按实际失败补齐。
- 网络（AFD）、完整 ALPC、win32k 暂不作为首批 CLI 验收条件。跨进程句柄复制仍未支持。

## 如何定位失败

用 `--log 0` 采集 stdout 和退出码，再对失败命令用 `--log 2` 检查返回状态与调用模块；文件和对象路径用 `--log 3`。先确认目标程序、依赖 DLL 和语言资源存在。加载器和 CRT 会探测可选服务，单条 `not implemented` 日志不足以认定根因。
