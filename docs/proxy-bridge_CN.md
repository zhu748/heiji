# TURN / TURNS / SSTP 代理桥接

本 fork 在内置的 `socks5`/`socks5h`/`http`/`https` 之上新增三种代理协议：

- `turn://` — 使用 TCP 分配的 TURN 服务器（[RFC 6062](https://datatracker.ietf.org/doc/html/rfc6062)）
- `turns://` — TURN over TLS
- `sstp://` — SSTP VPN（兼容 SoftEther，MS-CHAPv2 认证）

实现方式是一个独立的小助手进程（`cli-proxy-bridge`）：一侧与上游服务器
通信，另一侧在 `127.0.0.1` 上暴露一个普通 SOCKS5 监听。主进程会自动
启动并监管该助手，无需手动操作。

整个特性尽量放在独立文件里，以保持与上游
[CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) 合并更新的
简单性（见下文"合并足迹"）。

## URL 格式

标准授权形式，凭据放在 userinfo 部分：

```
turn://username:password@turn.example.com:3478
turns://username:password@turn.example.com:5349
sstp://username:password@vpn.example.com:443
```

RFC 7065 不透明形式，凭据作为查询参数：

```
turn:turn.example.com?transport=tcp&username=alice&password=secret
```

省略端口时使用默认端口：`turn` 3478、`turns` 5349、`sstp` 443。

查询参数（两种形式均可）：

| 参数        | 适用协议     | 含义 |
|-------------|--------------|---------|
| `transport` | turn/turns   | `tcp`（默认）或 `tls`；`tls` 要求 `turns://`。`udp` 会被拒绝——只提供 TCP 分配。 |
| `username`  | 全部         | 不使用 userinfo 形式时的用户名。 |
| `password`  | 全部         | 不使用 userinfo 形式时的密码。 |
| `realm`     | turn/turns   | 强制指定长期凭据 realm，而不是自动发现。 |
| `sni`       | turns/sstp   | TLS 服务器名称（SNI）；默认为主机名。 |
| `ca`        | turns/sstp   | 私有 PKI 的 CA 证书路径。非 Linux 主机上 SSTP 自定义 CA 会被拒绝（`sstp_custom_ca_requires_linux`）。 |
| `insecure`  | turn/turns/sstp | `true` 关闭 TLS 校验（turns/sstp）。不能与 `ca` 同时使用。 |
| `mtu`       | 仅 sstp      | 虚拟 TUN 的 MTU，576–1400（默认 1400）。 |

凭据规则：

- `sstp://` **必须**提供用户名和密码。
- `turn://`/`turns://` 接受成对的凭据，或完全不带凭据（允许匿名分配
  的开放中继）。
- userinfo 与查询参数同时提供凭据时，userinfo 优先。

凡是接受代理 URL 的位置都支持新协议：全局 `requests.proxy-url`、按
凭据的 `proxy-url`（包括通过管理 API 写入 auth 文件的 `proxy_url`
元数据）、以及按请求的代理覆盖。校验发生在解析阶段；助手在第一次
出站连接时才惰性启动，因此编辑配置不需要服务器可达。

## 构建助手

助手是仓库内独立的 Go 模块 `proxybridge/`（刻意独立：它拉起的依赖树
——SSTP、用户态 TCP/IP 栈、WebRTC 级别的 TURN——不应进入主模块）。
在服务二进制旁边构建它：

```bash
go build -o cli-proxy-api ./cmd/server
go build -o cli-proxy-bridge ./proxybridge
```

启动器按以下顺序查找助手：

1. `$CLI_PROXY_BRIDGE_BIN`（必须是可执行文件）
2. `<服务二进制所在目录>/cli-proxy-bridge`
3. `./cli-proxy-bridge`（工作目录）以及 `$PATH`

Docker 镜像会把两个二进制都构建进 `/CLIProxyAPI/`。

## 运行时行为

- **惰性启动。** 直到第一次经过该节点的连接出现才会启动任何进程。
  配置校验与 `BuildHTTPTransport` 都不会启动进程。
- **每个节点一个助手。** 等价的 URL（相同凭据、端口、SNI、CA、MTU、
  realm）共享同一个助手及其 SOCKS 端点，因此同一节点的并发不会成倍
  增加进程。
- **启动协议。** 助手先绑定回环端口再做任何上游工作，写入 ready 文
  件；启动器还会额外探测 SOCKS5 问候，之后才认为节点健康。启动期
  失败会映射成可操作的错误信息（例如
  `sstp_auth_failed_requires_mschapv2` → "SSTP 认证失败；服务器必须
  支持 MS-CHAPv2"）。
- **父进程监管。** 助手监视自身的 stdin 管道，因此 CLIProxyAPI 进程
  退出时它也随之退出——崩溃后不会残留进程。
- **空闲回收。** 没有打开连接的助手在 `CLI_PROXY_BRIDGE_IDLE_MINUTES`
  （默认 30；`0` 关闭）后被停止，下次使用时重新启动。使用中的助手
  永不被回收。
- **自愈。** 中途死掉的助手会在下一次连接时被重新拉起；启动失败后的
  重试有短暂节流（3 秒），避免紧密重启循环。
- **状态。** 每个节点的状态（config、log、ready 文件）位于
  `os.TempDir()/cliproxy-bridge/bridge-<pid>-<digest>`；已死父进程的
  目录会在启动时清理。

环境变量：`CLI_PROXY_BRIDGE_BIN`（助手路径，见上）、
`CLI_PROXY_BRIDGE_IDLE_MINUTES`（空闲回收窗口，分钟）、
`CLI_PROXY_BRIDGE_DIR`（覆盖状态目录）。

## 哪些流量走桥

所有遵循代理设置的出站 HTTP 请求都在覆盖范围内，包括 Codex WebSocket
边带通道、Antigravity、管理 API 调用以及 Gemini 模型刷新器。请求路径
为 `CLIProxyAPI → 回环 SOCKS5 → 桥 → TURN 分配 / SSTP VPN → 目标`。

## 合并足迹

本特性新增的文件（上游均不存在）：

- `proxybridge/` — 独立 Go 模块，自包含。
- `sdk/proxyutil/bridge.go`、`bridge_unix.go`、`bridge_windows.go`、
  `bridge_test.go` — 启动器与注册表。
- `docs/proxy-bridge.md`、`docs/proxy-bridge_CN.md`。

对上游现有文件的小幅修改：

- `sdk/proxyutil/proxy.go` — `Parse` 的协议分支、
  `BuildHTTPTransport`/`BuildDialer` 的桥分支、`Redact`、
  `ValidRequestProxy`。
- `internal/client/codex/live/sideband.go`、
  `internal/runtime/executor/codex_websockets_connection.go`、
  `internal/pluginhost/http_bridge.go` — 新协议改走
  `BuildDialer`/`BuildHTTPTransport`，而不是在未知协议上报错。
- `internal/api/handlers/management/auth_files_v8.go` — 桥协议允许
  查询参数（RFC 7065）。
- `Dockerfile` — 一个额外的构建阶段；`.gitignore` — 文档例外；
  `config.example.yaml` — 注释指引。

合并上游时，只可能在上列小块修改处产生冲突；其余全部是纯新增。

## 排障

启动错误携带助手的受控错误码。常见项：

- `server_connect_failed` — TURN/SSTP 服务器不可达。
- `server_tls_failed_check_ca_sni` — TLS 失败：检查证书、`sni` 或
  `ca` 设置。
- `sstp_auth_failed_requires_mschapv2` — 凭据错误，或服务器不支持
  MS-CHAPv2。
- `turn_allocate_failed_check_credentials_and_rfc6062` — 分配被拒绝：
  检查凭据以及服务器是否支持 TCP 分配（RFC 6062）。
- `unsupported_protocol` / `invalid_config` — 代理 URL 格式错误。

每个节点的日志（含助手 stderr）写入上文状态目录中的 `log` 文件。

## 测试

- `go test ./sdk/proxyutil/...` — 启动器与注册表测试，使用重新执行
  测试二进制的假助手。
- `go test ./proxybridge/...` — 面向本地测试装置的 TURN/TURNS/SSTP
  协议测试；真实服务器检查通过 `SSTP_TEST_CONFIG`/`SSTP_TEST_TARGET`
  可选开启。
