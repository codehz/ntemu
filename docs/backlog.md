# CLI 机制 backlog

## OB 对象管理

- [ ] **句柄热路径 RPC**。可传递句柄即使已命中本地缓存，`HandleTable::lookup_locked` 仍在持锁时同步调用 `LookupHandle`，反复读写和等待会产生额外往返。先测单线程和多线程每次操作的 RPC 数与延迟，再评估共享失效代数。验收要求稳定命中不往返，跨进程移动、关闭保护和槽位复用仍通过 `ob_remote`，不能让旧代理访问新对象。
- [ ] **对象引用计数精度**。`ObjectBasicInformation.HandleCount` 包含暂存副本；可传递对象的 `PointerCount` 只反映 server 引用，未跟踪 client 临时持有者；其他对象按本地句柄估算。对照 Windows 分别测量查询本身、挂起 I/O、映射和最后句柄关闭前后的计数变化，区分引用与句柄；验证取消、解除映射和异常退出后计数回落及名称回收。
