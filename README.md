# ntemu

ntemu 在 Linux x86_64 用户态运行未经修改的 Windows x64 PE 程序。它模拟 NT 内核服务，不模拟 CPU，也不启动虚拟机。程序和微软 DLL 直接执行，Windows 自己的 `ntdll` 负责加载依赖；Linux Syscall User Dispatch 将系统调用交给 ntemu。设计参考了 [PocketNT](https://github.com/everettjf/PocketNT)。

可以从 `cmd.exe`、Windows Python 或经典记事本开始尝试。桌面程序可在 X11/XWayland 或原生 Wayland 下显示独立窗口。项目不提供完整的 Windows 桌面环境，其他版本的系统 DLL 也不一定兼容。

**只运行可信程序。** ntemu 不是沙箱。Windows 程序执行原生代码，可通过 `Z:` 访问宿主文件系统，也能使用宿主网络。

## 快速开始

需要支持 Syscall User Dispatch 的 Linux x86_64、可读写的 `/dev/ntsync` 和自行准备的 Windows 11 x64 镜像。先按[构建依赖](docs/usage.md#构建依赖)安装工具和开发库。以下命令从仓库根目录执行：

```bash
# 已有 .work/sources/install.wim 时会优先使用它，详见镜像说明
python3 scripts/extract_rootfs.py --iso /path/to/windows11-x64.iso
cmake -S . -B build -G Ninja
cmake --build build

./build/ntemu --log 0 build/tests/hello.exe
./build/ntemu --log 0 'C:\Windows\System32\cmd.exe' /c echo hello world
```

两条命令都应输出 `hello world` 并返回 0。前者运行仓库构建的测试程序，后者运行镜像中的原版 `cmd.exe`。有图形环境时，可用 `./build/ntemu notepad.exe` 打开记事本。

`rootfs` 是只读安装模板。首次运行会创建可写实例；切换 `--instance DIR` 即可隔离 `C:` 和注册表，无需重新提取镜像。默认位置、重置和旧数据说明见[实例隔离](docs/usage.md#实例隔离)。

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
