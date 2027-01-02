# ntemu

ntemu 在 Linux x86_64 用户态运行未经修改的 Windows x64 PE 程序。它模拟 NT 内核服务，不模拟 CPU，也不启动虚拟机。程序和微软 DLL 直接执行，Windows 自己的 `ntdll` 负责加载依赖；Linux Syscall User Dispatch 将系统调用交给 ntemu。设计参考了 [PocketNT](https://github.com/everettjf/PocketNT)。

可以从 `cmd.exe`、Windows Python 或经典记事本开始尝试。桌面程序可在 X11/XWayland 或原生 Wayland 下显示独立窗口。项目不提供完整的 Windows 桌面环境，其他版本的系统 DLL 也不一定兼容。

**只运行可信程序。** ntemu 不是沙箱。Windows 程序执行原生代码，可通过 `Z:` 访问宿主文件系统（包括安装模板和其他实例），也能使用宿主网络。

## 快速开始

需要支持 Syscall User Dispatch 的 Linux x86_64、可读写的 `/dev/ntsync` 和自行准备的 Windows 11 x64 镜像。先按[构建依赖](docs/usage.md#构建依赖)安装工具和开发库。

安装模板必须包含可信 Windows 11 x64 镜像中的原版 `Windows/System32/drivers/condrv.sys`。提取脚本默认安装它；已有模板请先[补齐控制台驱动](docs/usage.md#补齐控制台驱动)。运行时从实例的 `C:` 加载该驱动。

以下命令从仓库根目录执行：

```bash
# 已有 .work/sources/install.wim 时会优先使用它，详见镜像说明
python3 scripts/extract_rootfs.py --iso /path/to/windows11-x64.iso
cmake -S . -B build -G Ninja
cmake --build build

./build/ntemu run --ephemeral --root rootfs --log 0 build/tests/hello.exe
./build/ntemu run --ephemeral --root rootfs --log 0 'C:\Windows\System32\cmd.exe' /c echo hello world
```

两条命令都应输出 `hello world` 并返回 0。前者运行仓库构建的测试程序，后者运行镜像中的原版 `cmd.exe`。每次都从安装模板 `rootfs` 创建临时实例，结束后清理。临时实例不会撤销对宿主文件的修改。

要保留 `C:` 和注册表，创建一次持久实例。下面在终端 A 前台启动运行时，在终端 B 启动程序，结束后显式关机：

```bash
# 终端 A
./build/ntemu instance create --instance .work/demo --root rootfs
./build/ntemu-runtime --instance .work/demo

# 终端 B（等待 Runtime ready:）
./build/ntemu exec --instance .work/demo --env GREETING=hello cmd.exe /c set GREETING
./build/ntemu exec --instance .work/demo notepad.exe  # 需要图形环境
./build/ntemu shutdown --instance .work/demo
```

也可以用[命名配置和 systemd 用户套接字](docs/usage.md#命名配置)按需启动。配置好 `default` 后，`ntemu exec notepad.exe` 即可连接；其他配置用 `ntemu exec --profile NAME notepad.exe`。只需独占运行一次且保留数据时，用 `ntemu run --instance DIR PROGRAM`，不要同时启动常驻运行时。

## 文档

| 要做什么 | 从哪里开始 |
| --- | --- |
| 安装依赖、换镜像、运行程序或排查启动失败 | [构建与运行](docs/usage.md) |
| 选择显示后端、设置主题和缩放、启用剪贴板或输入法 | [桌面与交互](docs/desktop.md) |
| 配置代理和证书，排查 DNS、HTTP 与 TLS | [网络](docs/network.md) |
| 运行回归、准备 Windows 工具链或新增测试 | [测试指南](docs/testing.md) |
| 理解启动流程、共享状态和源码分工 | [运行时架构](docs/architecture.md) |
| 查询 NT 调用的实现范围和限制 | [系统调用](docs/syscalls.md) |
| 理解 CSR、服务管理和本地 RPC | [用户态服务](docs/services.md) |
| 核对寄存器、结构偏移和加载器行为 | [Windows x64 ABI 参考](docs/reference.md) |
