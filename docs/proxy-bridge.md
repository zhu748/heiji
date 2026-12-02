# TURN / TURNS / SSTP Proxy Bridge

This fork adds three proxy schemes on top of the built-in
`socks5`/`socks5h`/`http`/`https` support:

- `turn://` — TURN server with TCP allocations ([RFC 6062](https://datatracker.ietf.org/doc/html/rfc6062))
- `turns://` — TURN over TLS
- `sstp://` — SSTP VPN (SoftEther-compatible, MS-CHAPv2 authentication)

They are implemented by a small sidecar helper (`cli-proxy-bridge`) that
speaks the upstream protocol on one side and a plain SOCKS5 listener on
`127.0.0.1` on the other. The main process launches and supervises the
helper automatically; no manual startup is required.

The design is deliberately kept in standalone files so that merging
upstream [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI)
updates stays simple (see "Merge footprint" below).

## URL formats

Standard authority form, credentials in the userinfo part:

```
turn://username:password@turn.example.com:3478
turns://username:password@turn.example.com:5349
sstp://username:password@vpn.example.com:443
```

RFC 7065 opaque form, credentials as query parameters:

```
turn:turn.example.com?transport=tcp&username=alice&password=secret
```

Default ports are filled in when omitted: `turn` 3478, `turns` 5349,
`sstp` 443.

Query parameters (both forms):

| Parameter   | Applies to   | Meaning |
|-------------|--------------|---------|
| `transport` | turn/turns   | `tcp` (default) or `tls`; `tls` requires the `turns://` scheme. `udp` is rejected — only TCP allocations are provided. |
| `username`  | all          | Username when not using the userinfo form. |
| `password`  | all          | Password when not using the userinfo form. |
| `realm`     | turn/turns   | Forces the long-term-credentials realm instead of discovering it. |
| `sni`       | turns/sstp   | TLS server name (SNI); defaults to the host. |
| `ca`        | turns/sstp   | Path to a CA bundle for private PKIs. On non-Linux hosts SSTP with a custom CA is rejected (`sstp_custom_ca_requires_linux`). |
| `insecure`  | turn/turns/sstp | `true` disables TLS verification (turns/sstp). Cannot be combined with `ca`. |
| `mtu`       | sstp only    | Virtual TUN MTU, 576–1400 (default 1400). |

Credential rules:

- `sstp://` **requires** a username and password.
- `turn://`/`turns://` accepts either both credentials or none (open
  relays that allow anonymous allocations).
- If both userinfo and query credentials are present, userinfo wins.

Where proxy URLs are accepted, the new schemes work everywhere the
built-in ones do: the global `requests.proxy-url`, per-credential
`proxy-url` (including auth-file `proxy_url` metadata set through the
management API), and per-request proxy overrides. Validation happens at
parse time; the helper starts lazily on the first outbound connection,
so editing the configuration does not require a reachable server.

## Building the helper

The helper is a separate Go module inside this repository, `proxybridge/`
(kept separate on purpose: it pulls a dependency tree — SSTP, a
userspace TCP/IP stack, WebRTC-grade TURN — that does not belong in the
main module). Build it next to the server binary:

```bash
go build -o cli-proxy-api ./cmd/server
go build -o cli-proxy-bridge ./proxybridge
```

The launcher looks for the helper in this order:

1. `$CLI_PROXY_BRIDGE_BIN` (must be an executable file)
2. `<directory of the server binary>/cli-proxy-bridge`
3. `./cli-proxy-bridge` (working directory) and `$PATH`

The Docker image builds both binaries into `/CLIProxyAPI/`.

## Runtime behavior

- **Lazy start.** Nothing is launched until the first connection through
  the node. Config validation and `BuildHTTPTransport` never start
  processes.
- **One helper per node.** Equivalent URLs (same credentials, port,
  SNI, CA, MTU, realm) share one helper and its SOCKS endpoint, so
  concurrency through one node does not multiply processes.
- **Startup protocol.** The helper binds its loopback port before doing
  any upstream work, writes a ready file, and the launcher additionally
  probes the SOCKS5 greeting before declaring the node healthy. A
  helper that fails during startup surfaces a mapped, actionable error
  (for example: `sstp_auth_failed_requires_mschapv2` → "SSTP
  authentication failed; the server must support MS-CHAPv2").
- **Parent supervision.** The helper watches its stdin pipe, so it
  exits when the CLIProxyAPI process dies — no leftover processes after
  a crash.
- **Idle recycling.** A helper with no open connections is stopped
  after `CLI_PROXY_BRIDGE_IDLE_MINUTES` (default 30; `0` disables) and
  is relaunched on the next use. In-use helpers are never recycled.
- **Self-healing.** A helper that dies mid-flight is relaunched by the
  next connection; retries after a startup failure are throttled
  briefly (3 s) to avoid tight restart loops.
- **State.** Per-node state (config, log, ready file) lives under
  `os.TempDir()/cliproxy-bridge/bridge-<pid>-<digest>`; directories of
  dead parents are swept on startup.

Environment variables: `CLI_PROXY_BRIDGE_BIN` (helper path, see above),
`CLI_PROXY_BRIDGE_IDLE_MINUTES` (idle recycle window in minutes),
`CLI_PROXY_BRIDGE_DIR` (override the state directory).

## What flows through the bridge

All outbound HTTP requests that honor the proxy settings are covered,
including the Codex WebSocket sideband channel, Antigravity, management
API calls, and the Gemini model refreshers. Requests flow
`CLIProxyAPI → loopback SOCKS5 → bridge → TURN allocation / SSTP VPN →
target`.

## Merge footprint

Files added by this feature (none of them exist upstream):

- `proxybridge/` — standalone Go module, self-contained.
- `sdk/proxyutil/bridge.go`, `bridge_unix.go`, `bridge_windows.go`,
  `bridge_test.go` — launcher and registry.
- `docs/proxy-bridge.md`, `docs/proxy-bridge_CN.md`.

Minimal edits to existing upstream files:

- `sdk/proxyutil/proxy.go` — scheme switch in `Parse`, bridge branches
  in `BuildHTTPTransport`/`BuildDialer`, `Redact`, `ValidRequestProxy`.
- `internal/client/codex/live/sideband.go`,
  `internal/runtime/executor/codex_websockets_connection.go`,
  `internal/pluginhost/http_bridge.go` — route the new schemes through
  `BuildDialer`/`BuildHTTPTransport` instead of failing on an unknown
  scheme.
- `internal/api/handlers/management/auth_files_v8.go` — allow the query
  component (RFC 7065 parameters) for bridge schemes.
- `Dockerfile` — one extra build stage; `.gitignore` — doc exceptions;
  `config.example.yaml` — comment pointer.

When merging upstream, conflicts can only arise in the small edit
blocks listed above; everything else is additive.

## Troubleshooting

Startup errors carry the helper's controlled error code. Common ones:

- `server_connect_failed` — the TURN/SSTP server is unreachable.
- `server_tls_failed_check_ca_sni` — TLS failed: check the certificate,
  `sni`, or `ca` settings.
- `sstp_auth_failed_requires_mschapv2` — wrong credentials, or the
  server lacks MS-CHAPv2 support.
- `turn_allocate_failed_check_credentials_and_rfc6062` — allocation
  rejected: check credentials and that the server supports TCP
  allocations (RFC 6062).
- `unsupported_protocol` / `invalid_config` — malformed proxy URL.

Per-node logs (including the helper's stderr) are written to
`log` inside the state directory described above.

## Testing

- `go test ./sdk/proxyutil/...` — launcher and registry tests, using a
  fake helper that re-executes the test binary.
- `go test ./proxybridge/...` — protocol tests for TURN/TURNS/SSTP
  against local fixtures; real-server checks are opt-in via
  `SSTP_TEST_CONFIG`/`SSTP_TEST_TARGET`.
