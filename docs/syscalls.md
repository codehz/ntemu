# NT 内核服务

本文按子系统说明 Windows 程序可以依赖的行为和已知限制。端点及服务控制见[用户态服务](services.md)，Winsock 和 TLS 见[网络](network.md)，USER 与 GDI 见[桌面](desktop.md)，进程分工见[运行时架构](architecture.md)。

## 如何查看实际覆盖

从仓库根目录查找 `NTSYS` 注册点。第一条列出实现位置，第二条定位一个具体调用：

```bash
rg -n 'NTSYS\(Nt' src --glob '*.cpp' | sort
rg -n 'NTSYS\(NtCreateFile\)' src
```

`ntemu run --ephemeral --root rootfs --log 1 build/tests/hello.exe` 的诊断日志显示从 DLL 解析到的服务数与已绑定数，`ntdll.dll` 和 `win32u.dll` 分开统计。未绑定入口首次调用时告警并返回 `STATUS_NOT_IMPLEMENTED`。已绑定不代表全部参数、信息类和副作用均已实现；需结合 handler 和[回归断言](../tests/regular.cmake)判断。

## 文件、目录、设备和映射

- **打开和删除**：server 按规范化宿主路径维护共享打开规则。访问与共享标志冲突返回 `STATUS_SHARING_VIOLATION`；待删除文件可返回 `STATUS_DELETE_PENDING`，最后句柄关闭时才实际删除。支持重命名、每次打开独立的文件位置、共享或独占字节范围锁及冲突等待，不提供完整 oplock 语义。磁盘文件安全描述符的持久化依赖宿主扩展属性。
- **异步 I/O**：文件和管道支持重叠请求，可通过事件、APC 和 IOCP 通知。提交取消不等于原请求结束，必须等完成后再复用缓冲区。与完成端口关联时，事件句柄低位可抑制投递；跳过即时成功通知的模式不抑制挂起请求的最终通知。见[完成策略](../src/io/file_completion.cpp)。
- **目录**：支持枚举、名称与元数据变更过滤、递归通知及溢出后重枚举。跨批次移动可能表现为删除加新增，监听新建子目录前存在短暂窗口。
- **配置管理器**：可打开 `\Device\DeviceApi\CMApi` 并查询设备类型。支持按服务名查询设备实例 ID 列表及所需长度。软件驱动的命名设备不是 PnP 节点，因此列表为空。尚不提供完整 PnP 设备树；不支持的设备控制请求返回 `STATUS_INVALID_DEVICE_REQUEST`。
- **Section**：支持创建、打开、查询、映射和解除映射。[扩展操作](../src/memory/nt_section.cpp)限文件支持的非映像 Section，不适用于匿名或 PE 映像 Section。

## 地址空间、进程和线程

| 路径 | 行为与限制 |
| --- | --- |
| [本进程 VM](../src/memory/vm.cpp) | 支持保留、提交、取消提交、释放、保护和查询。可执行页接受 CFG 标志，但不维护目标位图，也不检查间接调用目标 |
| [兼容返回](../src/memory/nt_mem.cpp) | `NtGetWriteWatch` 按范围和容量列出页，不追踪真实写入。`NtResetWriteWatch`、`NtLockVirtualMemory` 和 `NtUnlockVirtualMemory` 返回成功，不实际重置或锁页 |
| [跨进程 VM](../src/server/handle_memory.cpp) | 读写使用 `process_vm_readv` / `process_vm_writev`。远程分配限目标预映射的 64 MiB 区域；释放和保护只改元数据，不撤销宿主映射或改变实际页权限。查询限信息类 0、8，结合元数据和宿主映射近似回答，不支持远程 Section 映射 |
| 进程与线程 | 支持 `NtCreateUserProcess`、挂起创建、恢复、等待和退出码。`NtCreateThreadEx` 限当前进程。每个线程有独立 TEB、栈和 server 连接；支持上下文读写、异常分发、栈增长和保护页异常 |

普通用户 APC、可警报等待和定时器 APC 限于同进程；不支持特殊或跨进程 APC。线程优先级和亲和性不控制宿主实际调度。Job 支持活动进程数、嵌套继承、脱离、最后句柄关闭时终止和完成端口通知。进程与 Job 内存限额统计加入后通过 `NtAllocateVirtualMemory[Ex]` 显式提交的本进程私有页，不含映射节、宿主开销、自动栈增长或加入前的提交；不实施 CPU 配额。

令牌支持本地 Administrator 及内建服务登录、组/特权调整、线程模拟、复制、普通 ACE、通用权限映射、`MAXIMUM_ALLOWED` 和 DACL 继承。`NtCreateTokenEx` 仅支持原版 LSASS 的本地登录路径。控制台用户进程共享一个登录会话，LocalSystem 服务不属于该登录组。

`CreateRestrictedToken` 可将组改为仅拒绝、删除特权或添加限制 SID。`WRITE_RESTRICTED` 只对写权限执行第二次 DACL 检查。`CreateProcessAsUserW` 仅支持从当前登录身份缩减权限的主令牌，不支持任意切换用户。这些检查不构成宿主沙箱，也不提供完整的 LSASS、审计、SACL 或条件 ACE 支持。

独立受限令牌可以降低完整性级别，不能调高。文件、注册表键和事件的访问检查按强制标签限制权限；无标签对象按中等完整性、禁止向上写入处理。支持设置本地令牌的非空指针默认 DACL；新对象没有显式或继承的 DACL 时使用它。

## 同步、对象和句柄

事件、互斥体、信号量和定时器支持等待、超时和可警报等待。IOCP 支持文件关联、批量取包、跨进程消费及端口级并发配额。消费者进入 NT 对象等待、消息等待、延迟或阻塞 ALPC 等待时会让出配额；不能感知任意宿主代码内部的阻塞。等待完成包不支持互斥体。

`\KernelObjects\MaximumCommitCondition` 是常驻通知事件。当前内存模型报告的提交量不超过物理内存，提交上限为物理内存的两倍，因此该事件初始无信号，不追踪宿主内存压力。

对象目录支持目录句柄相对名称、大小写选项、符号链接重解析和循环检测。`Local` 和 `Global` 名称分别落在会话和根的 `BaseNamedObjects`。

`NtDuplicateObject` 支持进程内及同一 server 内跨进程复制、关闭源。跨进程复制需要两端真实进程句柄具有复制权限，可传递文件、管道、Section、同步对象、IOCP、注册表键和事务句柄。创建子进程时的句柄继承是另一条路径，范围不完全相同。对象查询报告句柄数与逻辑引用，不模拟 Windows x64 句柄表的批量引用偏置。

## 注册表

注册表以只读原生 regf hive 为基础，修改进入内存覆盖层和持久化日志。多实例共享规则和数据路径见[实例隔离](usage.md#实例隔离)。支持键和值的创建、打开、删除、查询、枚举、重命名、跨进程通知、WOW64 常用视图和 `CurrentControlSet`。按打开时的有效令牌授权，已授予的句柄权限不因之后令牌变化而撤销。能枚举子键或查询键元数据，不一定能读取键值。

事务提交一次发布，并发写入可使事务冲突。事务内不支持通知、hive 操作或跨日志提交，不提供通用 KTM。动态挂载点随卸载消失，普通键值保存在实例独立的 hive 日志中，重新加载同一文件时恢复；volatile 键不恢复。修改不直接回写原始 regf，单独复制 `NTUSER.DAT` 不包含这些修改。保存需要空目标文件，恢复仅覆盖修改层中的键。见[动态 hive 入口](../src/registry/nt_hive.cpp)。

## ALPC、LPC 与系统信息

同一 server 内的端口支持连接、双向请求、乱序应答、超时和对端断开唤醒。LPC 连接可在两端映射偏移为零的读写数据节。[ALPC](../src/ipc/nt_ipc.cpp) 还支持取消、单句柄属性、共享 Section 视图和有限的[资源预留](../src/ipc/nt_ipc_attributes.cpp)，不支持多句柄传递。安全上下文只记录有限信息；对活动请求的客户端识别限同会话普通用户，不能借此取得任意调用方的模拟权限。

常用系统查询包括时间、性能计数器、定时器分辨率、区域和 NLS 信息。[Atom](../src/executive/nt_atom.cpp) 支持添加、查找、删除和查询。[WNF](../src/executive/nt_system.cpp) 的普通状态仍为进程内状态。LocalSystem 创建的临时系统作用域通知支持同一 server 内跨进程投递，数据上限为 4096 字节。SCM 的状态允许其他账户按安全描述符查询和订阅（例如 `WaitServiceState`）；发布和删除仍限创建进程。

[实时 ETW](../src/server/handle_trace.cpp) 支持 LocalSystem 创建会话，同进程消费，跨进程启用提供程序和接收清单事件。每个会话限一个实时消费者，不支持跟踪文件、扩展筛选器或完整的诊断跟踪。

含原版 EventLog 的实例还会从恢复后的 `SYSTEM\CurrentControlSet\Control\WMI\Autologger` 加载已启用、带 `OwningChannel` 的实时会话及其提供程序。这些会话由实例持有，由 SCM 托管的 EventLog 服务控制。消费者连接前每会话最多暂存 128 条、合计 64 KiB；缓冲区满时实时事件可能丢失。

`NtQueryLicenseValue` 只读当前实例 `SYSTEM\CurrentControlSet\Control\ProductOptions` 下 `ProductPolicy` 中的 `Kernel-BrandingInfo`（`REG_DWORD`）。这是用于选择本地化品牌资源的编号，不代表授权或激活状态。其他名称返回 `STATUS_OBJECT_NAME_NOT_FOUND`。原版 Winbrand 的显式与隐式版本接口都会通过 `NtQuerySystemInformation(0x86)` 走两阶段策略交换：请求第一段是用请求种子加密的 TLV 内层块（携带 rdtsc nonce、策略名与版本号），外层还带 0xa0 字节表和 8 字节种子。ntemu 按原版内核校验 `SYSTEM_POLICY_INFORMATION` 长度、三段 TLV 与输出长度回写语义（输出缓冲区为空时仍写回所需长度），解封请求取得 nonce 和 edition，再以 WarBird 密码回封响应并在第二段回显 nonce；镜像中的 `winbrand.dll` 保持原版。隐式接口得到与显式 `*ForEdition` 一致的本地化文本，见[品牌回归](../tests/guest/user_branding.c)。
