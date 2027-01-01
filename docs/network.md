# 网络

Windows 程序使用宿主网络。**绑定通配地址会监听宿主接口**，外部可达性由路由和防火墙决定。只供本机使用的测试服务应绑定回环地址。

## 连接和名称解析

- Winsock 支持 IPv4/IPv6 TCP 和 UDP、`select`、`WSAPoll`、重叠 I/O、IOCP、`AcceptEx`、`ConnectEx`、取消及半关闭。IPv6 默认只接收 IPv6；需要双栈时在绑定前关闭 `IPV6_V6ONLY`。
- Winsock 名称解析使用镜像自带的命名空间提供程序，与 `DnsQuery_W` 共享原版 [Dnscache](services.md) 的 DNS 缓存。使用实例中的 `C:\Windows\System32\drivers\etc\hosts`，不调用宿主 NSS。`GetAdaptersAddresses` 和 `DnsQueryConfig` 使用同一服务的配置。各接口的 DNS 服务器来自实例注册表启动时读取的宿主 `/etc/resolv.conf`，不是逐网卡的 Windows DHCP 租约。
- IP Helper 可查询接口、单播地址和路由，按前缀及度量值选择路由。原版 `winnsi.dll` 通过动态 RPC 端点向 [NSI 服务](services.md)注册、等待和取消通知。[NSI 代理设备](../src/devices/nsi_changes.cpp)监视宿主接口及单播地址键的增删；一次快照间的短暂变化可能合并。不覆盖全部属性变化、路由通知、策略路由或多路径选择。

## 代理

使用[命名配置](usage.md#命名配置)时，在 `[network]` 设置 `proxy = "desktop"`（使用桌面解析器）、`proxy = "direct"`（直连）或 `proxy = "http://127.0.0.1:7890"`（HTTP 和 HTTPS 目标共用）。`trust = "system"` 使用系统 CA，也可写 PEM 包绝对路径。运行时先清除继承的代理和证书覆盖变量；修改后重启运行时，不要用 `exec --env` 配置宿主网络。

下文的环境变量用于 `run` 或手动 `ntemu-runtime --instance DIR`。例如，给一次临时运行指定 HTTP 代理，回环地址直连：

```bash
http_proxy=http://127.0.0.1:7890 https_proxy=http://127.0.0.1:7890 \
  no_proxy=localhost,127.0.0.1,::1 ./build/ntemu run --ephemeral --root rootfs app.exe
```

[宿主代理转换](../src/net/proxy.cpp)按调用进程读取配置，不把代理写进共享注册表。Windows 程序显式指定的代理、直连、PAC 或已有的 Windows 代理配置优先。

- 小写环境变量优先于大写；有 `REQUEST_METHOD` 时忽略 `HTTP_PROXY`。按目标协议选择 `http_proxy` 或 `https_proxy`，没有时再看 `all_proxy`。代理 URL 中的用户名和密码不会传入 Windows 环境或 Internet Settings。
- `https_proxy` 指 HTTPS **目标**，代理本身仍是 HTTP。支持直连和 HTTP 代理，不转换 SOCKS 或 TLS 代理。自动模式没有对应环境变量时可使用宿主 GIO 代理解析器，见[可选组件](usage.md#可选组件)。
- WinHTTP 自动代理按 URL 匹配 `no_proxy` 的域名后缀、端口、IPv4/IPv6 和 CIDR；静态 Windows 绕过列表不能表达 CIDR。
- 显式 PAC 由镜像的 `WinHttpAutoProxySvc` 下载，脚本由 `pacjsworker.exe` 和 `chakra.dll` 执行。宿主代理兼容模式仅在自动发现或允许静态配置、且没有显式 PAC 或 Windows 代理设置时按调用进程选择代理，见[用户态服务](services.md)。

## HTTPS 与认证

出站 TLS 需要包含 `keyiso.dll`、`ncryptprov.dll`、`ncryptsslp.dll`、`schannel.dll` 和 `dssenh.dll` 的 Windows 11 安装模板。旧实例需更新模板后重新创建。`extra.schannel` 在独立实例通过两个 RPC 触发器先后启动 KeyIso，确认它们复用同一个 LSASS 进程。测试打开并释放软件密钥存储提供程序，通过公开 SSPI 生成 `localhost` 的 ClientHello，不连接服务器。

`extra.windows-https.curl` 用镜像的 `curl.exe` 访问本地 HTTPS 服务器，校验响应正文、主机名不匹配和根证书不受信任三种情况，不要求安装 Windows Python。排查 WinHTTP 的 `ERROR_WINHTTP_SECURE_FAILURE` 时，查看安全失败回调里的 `CN_INVALID` 或 `INVALID_CA`；仅凭发送失败无法区分证书错误和连接中断。

**WinINet**：`InternetOpen` 使用当前登录会话的 `GetUserNameExA` 初始化用户配置。新实例会在启动程序前[自动登录 Administrator](usage.md#实例隔离)，无需另行初始化账户。

Windows 自带的 `curl.exe` 和 WinHTTP 通过原版 SSPI 使用镜像中的 Schannel。安全包目录由独立的 `lsass.exe` 提供，`lsasrv.dll`、`sspisrv.dll` 必须来自同一 Windows 镜像的 System32。无需在 `ntemu` 旁放置同名 DLL。TLS 握手、协商和记录保护由 Windows 组件完成。默认使用系统 CA；可指定宿主 PEM 文件，例如：

```bash
SSL_CERT_FILE="$PWD/ca.pem" ./build/ntemu run --ephemeral --root rootfs curl.exe https://localhost:8443/
```

Windows 证书链检查可读取 PEM 根证书，不写入注册表或替换已有 Windows 根证书。`SSL_CERT_FILE` 必须可读。LSASS 会缓存证书链；同一运行中的实例拒绝不同的信任根。切换前用 `ntemu shutdown` 指定相应实例或配置并等运行时退出，或另建实例。使用 OpenSSL 的 Windows 程序也能通过 `SSL_CERT_FILE` 获得映射后的路径。这里不提供完整的 Windows 证书策略、入站 TLS 或客户端证书支持。

HTTP Digest 需要镜像中的 `System32\wdigest.dll` 和 `System32\C_28591.NLS`，旧安装需重新提取模板并新建实例。HTTP 回归覆盖源站 Basic、Digest（显式 ASCII 凭据、`qop=auth`）及 HTTP/CONNECT 代理 Basic。Basic 不加密凭据；不要在明文连接上使用真实凭据。上述用例不能证明集成登录或持久缓存可用。

## 按症状选择回归

先按[测试指南](testing.md#选择专项)在 `build-extra` 启用 `network`。TLS 用例需要宿主 `openssl`，HTTP/2 测试端另需 Python `h2`。若搬动过二进制文件，先确认[辅助程序和 DLL](usage.md#可选组件)齐全。

```bash
ctest --test-dir build-extra -L '^windows-http$' --no-tests=error --output-on-failure
NTEMU_BUILD_DIR=build-extra python3 tests/with_session.py python3 tests/curl_http.py
```

| 症状 | 测试名或标签 | 检查内容 |
| --- | --- | --- |
| 无法连接、解析或选路 | 默认测试 `guest.winsock`、`guest.inet6`、`guest.resolve`、`guest.adapters`、`guest.routes` | 先区分套接字、地址族和 DNS。需联网对照时，可用 `build/ntemu run --ephemeral --root rootfs build/tests/resolve.exe --external` 查询 `example.org` |
| DNS 配置、查询或缓存不符合预期 | `network` 套件的 `extra.dns-client` | 在独立网络和挂载命名空间中对照 A、AAAA、NXDOMAIN、缓存刷新和 TTL 到期前后的 UDP 请求数，需要 `unshare`、`ip`、`mount` |
| 代理配置串用或请求卡住 | `windows-proxy`、`proxy-isolation`、`pac-scm` | 环境与当前用户配置、绕过列表、WPAD、显式 PAC、不同进程的策略隔离、下载期间 SCM 响应 |
| 重定向、上传、超时或证书错误 | `windows-http`、`windows-https` | 原版 WinHTTP 和 WinINet 的连接复用、二进制 POST、分段上传、分块读取、取消、异步错误回调和恢复；HTTPS 另测主机名不匹配和不可信证书 |
| 协商或复用异常 | `windows-http2` | ALPN、HTTP/1.1 回退、多路复用、单流取消、复位、流控、GOAWAY 后重连和 CONNECT |
| 长连接异常 | `windows-websocket` | WS/WSS 升级、分片、大消息、Ping/Pong、半关闭、异步取消和代理认证 |

[重定向测试](../tests/http_policy.py)区分客户端策略：WinHTTP 会重发 307/308 的 POST；WinINet 遇到 307 可能要求确认，测试客户端只对同源相对路径显式重发。跨主机时另建请求，不复制 `Authorization`。

[上传测试](../tests/windows_http.py)可加 `--async-only` 或 `--uploads-only`，再加 `--https` 切换到 TLS。WinHTTP 另测调用方显式分帧的 HTTP/1.1 分块上传；WinINet 的 `HttpSendRequestExW` 仍附加 `Content-Length`，不要据此假定它支持未知长度上传。
