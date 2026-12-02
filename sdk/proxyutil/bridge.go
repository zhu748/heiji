package proxyutil

// TURN/TURNS/SSTP proxy bridge.
//
// These schemes describe proxy nodes that an http.Transport cannot dial by
// itself. A dedicated helper process (the proxybridge Go module, built as
// the cli-proxy-bridge binary) exposes exactly one such node as a
// loopback-only SOCKS5 proxy, and this file owns that helper's lifecycle:
//
//   - lazy launch on the first dial through the node (never at config
//     validation time, so editing proxy settings stays offline),
//   - restart when the helper process dies,
//   - idle recycle while no connection is open through it
//     (CLI_PROXY_BRIDGE_IDLE_MINUTES, default 30, 0 disables),
//   - mapping the helper's controlled startup error codes to actionable
//     messages instead of a generic timeout.
//
// The helper is a separate Go module on purpose: its SSTP stack pulls a
// heavy dependency tree and global resolver side effects that must not leak
// into this module. Nothing imports it; the only coupling is the -config
// JSON schema and the startup protocol (bind a loopback port, run the
// protocol handshake, write the ready file, then serve SOCKS5 CONNECT
// only). The helper watches its stdin pipe, so it also exits when this
// process dies.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MoeForge/moego/json"
	"golang.org/x/net/proxy"
)

const (
	bridgeSchemeTURN  = "turn"
	bridgeSchemeTURNS = "turns"
	bridgeSchemeSSTP  = "sstp"

	bridgeBinaryName       = "cli-proxy-bridge"
	bridgeBinaryEnv        = "CLI_PROXY_BRIDGE_BIN"
	bridgeIdleEnv          = "CLI_PROXY_BRIDGE_IDLE_MINUTES"
	bridgeStateDirEnv      = "CLI_PROXY_BRIDGE_DIR"
	bridgeDefaultIdle      = 30 * time.Minute
	bridgeRetryCooldown    = 3 * time.Second
	bridgeSweepInterval    = 250 * time.Millisecond
	bridgeStartAttempts    = 3
	bridgeReadyTimeoutTURN = 10 * time.Second
	bridgeReadyTimeoutSSTP = 35 * time.Second
	bridgeProbeTimeout     = 5 * time.Second
)

// isBridgeScheme reports whether the scheme names a helper-backed proxy
// protocol (TURN RFC 6062 allocations or SSTP MS-CHAPv2 VPN tunnels).
func isBridgeScheme(scheme string) bool {
	switch scheme {
	case bridgeSchemeTURN, bridgeSchemeTURNS, bridgeSchemeSSTP:
		return true
	default:
		return false
	}
}

// bridgeSpec is the normalized description of one TURN/TURNS/SSTP node.
// It is the cache key of the bridge registry: identical specs share one
// helper process.
type bridgeSpec struct {
	Scheme     string
	Server     string
	Port       int
	Username   string
	Password   string
	ServerName string
	CAFile     string
	Insecure   bool
	Realm      string
	MTU        int

	key string
}

// display returns a credential-free form for error messages.
func (s *bridgeSpec) display() string {
	return s.Scheme + "://" + net.JoinHostPort(s.Server, strconv.Itoa(s.Port))
}

// parseBridgeSpec accepts both the slash form
// (turn://user:pass@host:port?transport=tcp&realm=...) and the RFC 7065
// opaque form (turn:host:port?transport=tcp&username=...&password=...).
// Port defaults follow the scheme; TURN/TURNS may omit credentials for open
// relays, SSTP requires MS-CHAPv2 credentials.
func parseBridgeSpec(u *url.URL) (*bridgeSpec, error) {
	scheme := u.Scheme
	spec := &bridgeSpec{Scheme: scheme}

	var host string
	var port int
	switch {
	case u.Host != "":
		host = u.Hostname()
		if raw := u.Port(); raw != "" {
			parsed, errPort := strconv.Atoi(raw)
			if errPort != nil || parsed < 1 || parsed > 65535 {
				return nil, fmt.Errorf("invalid proxy port %q", raw)
			}
			port = parsed
		}
		if u.User != nil {
			spec.Username = u.User.Username()
			spec.Password, _ = u.User.Password()
		}
	case u.Opaque != "":
		hostPort := strings.TrimPrefix(u.Opaque, "//")
		if h, p, errSplit := net.SplitHostPort(hostPort); errSplit == nil {
			host = h
			parsed, errPort := strconv.Atoi(p)
			if errPort != nil || parsed < 1 || parsed > 65535 {
				return nil, fmt.Errorf("invalid proxy port %q", p)
			}
			port = parsed
		} else {
			host = hostPort
		}
	default:
		return nil, errors.New("proxy URL missing host")
	}
	if host == "" {
		return nil, errors.New("proxy URL missing host")
	}
	if port == 0 {
		switch scheme {
		case bridgeSchemeTURN:
			port = 3478
		case bridgeSchemeTURNS:
			port = 5349
		default:
			port = 443
		}
	}
	spec.Server = host
	spec.Port = port

	query := u.Query()
	// RFC 7065 opaque form carries the credentials in the query.
	if q := query.Get("username"); q != "" && spec.Username == "" {
		spec.Username = q
	}
	if q := query.Get("password"); q != "" && spec.Password == "" {
		spec.Password = q
	}

	// The transport parameter is accepted for RFC 7065 compatibility; the
	// helper always reaches the server over TCP and provides TCP
	// allocations only.
	transport := strings.ToLower(strings.Trim(query.Get("transport"), `"`))
	switch transport {
	case "", "tcp":
	case "tls":
		if scheme != bridgeSchemeTURNS {
			return nil, errors.New(`transport "tls" requires the turns:// scheme`)
		}
	case "udp":
		return nil, errors.New("TURN UDP allocations are not supported; the bridge provides TCP allocations only (RFC 6062)")
	default:
		return nil, fmt.Errorf("unsupported transport %q", transport)
	}

	if raw := strings.TrimSpace(query.Get("mtu")); raw != "" {
		if scheme != bridgeSchemeSSTP {
			return nil, errors.New("the mtu parameter applies to sstp:// only")
		}
		parsed, errAtoi := strconv.Atoi(raw)
		if errAtoi != nil || parsed < 576 || parsed > 1400 {
			return nil, fmt.Errorf("invalid mtu %q (must be 576-1400)", raw)
		}
		spec.MTU = parsed
	}

	if raw := strings.TrimSpace(query.Get("ca")); raw != "" {
		spec.CAFile = raw
	}
	if raw := strings.TrimSpace(query.Get("sni")); raw != "" {
		spec.ServerName = raw
	}
	if raw := strings.TrimSpace(query.Get("realm")); raw != "" {
		spec.Realm = raw
	}
	if raw := strings.TrimSpace(query.Get("insecure")); raw != "" {
		parsed, errBool := strconv.ParseBool(raw)
		if errBool != nil {
			return nil, fmt.Errorf("invalid insecure value %q", raw)
		}
		spec.Insecure = parsed
	}
	if spec.CAFile != "" && spec.Insecure {
		return nil, errors.New("insecure and ca cannot be combined")
	}
	// Mirror the helper's own startup check: the SSL_CERT_FILE mechanism
	// the SSTP path relies on only exists on Unix system roots.
	if scheme == bridgeSchemeSSTP && spec.CAFile != "" && runtime.GOOS != "linux" {
		return nil, errors.New("a custom CA for sstp:// is only supported on Linux")
	}

	if scheme == bridgeSchemeSSTP && (spec.Username == "" || spec.Password == "") {
		return nil, errors.New("sstp:// requires a username and password (MS-CHAPv2)")
	}
	if scheme != bridgeSchemeSSTP && (spec.Username == "") != (spec.Password == "") {
		return nil, errors.New("TURN credentials require both username and password (omit both for an open relay)")
	}

	spec.key = strings.Join([]string{
		spec.Scheme, spec.Server, strconv.Itoa(spec.Port),
		spec.Username, spec.Password, spec.ServerName, spec.CAFile,
		strconv.FormatBool(spec.Insecure), spec.Realm, strconv.Itoa(spec.MTU),
	}, "|")
	return spec, nil
}

// bridgeProcessConfig is the private JSON schema the helper reads from its
// -config file. It must stay in sync with proxybridge/main.go.
type bridgeProcessConfig struct {
	Scheme     string `json:"scheme"`
	Server     string `json:"server"`
	Port       int    `json:"server_port"`
	Username   string `json:"username"`
	Password   string `json:"password"`
	ServerName string `json:"tls_server_name"`
	CAFile     string `json:"ca_file"`
	Insecure   bool   `json:"insecure"`
	Realm      string `json:"realm"`
	MTU        int    `json:"mtu"`
	ListenPort int    `json:"listen_port"`
	ReadyFile  string `json:"ready_file"`
}

// bridgeSpawner builds the command that runs the helper. Tests replace it
// with a fake helper through this hook.
var bridgeSpawner = func(configPath string) (*exec.Cmd, error) {
	bin, errBin := bridgeBinary()
	if errBin != nil {
		return nil, errBin
	}
	return exec.Command(bin, "-config", configPath), nil
}

// bridgeStartupHints maps the helper's controlled startup codes (emitted
// before the ready file exists) to actionable guidance. Codes emitted after
// startup are per-connection diagnostics and need no mapping here.
var bridgeStartupHints = map[string]string{
	"ca_read_failed":                     "cannot read the CA file; check the ca path and permissions",
	"ca_invalid_pem":                     "the CA file is not valid PEM",
	"ca_setenv_failed":                   "the helper could not apply the CA file",
	"config_read_failed":                 "the helper could not read its generated config; report upstream",
	"invalid_config":                     "the normalized bridge config was rejected by the helper",
	"listen_failed":                      "the helper could not bind its loopback port",
	"ready_write_failed":                 "the helper could not write its ready file; report upstream",
	"server_connect_failed":              "cannot reach the proxy server; check host, port, and network",
	"server_tls_failed_check_ca_sni":     "TLS failed against the proxy server; check the ca and sni settings",
	"server_transport_unsupported":       "the connection to the proxy server was not a plain TCP connection",
	"unsupported_protocol":               "the helper does not support this scheme; report upstream",
	"turn_probe_failed_check_server":     "the TURN server did not answer the allocation probe; check that it allows TCP allocations (RFC 6062)",
	"sstp_custom_ca_requires_linux":      "a custom CA for SSTP is only supported on Linux",
	"sstp_auth_failed_requires_mschapv2": "SSTP authentication failed; the server must support MS-CHAPv2",
	"sstp_handshake_failed_check_tls_credentials_and_mschapv2": "SSTP handshake failed; check TLS and MS-CHAPv2 credentials",
	"sstp_handshake_timeout":                                   "the SSTP handshake timed out",
	"sstp_ipv4_address_missing":                                "the SSTP server assigned no IPv4 address",
	"sstp_network_stack_failed":                                "the SSTP userspace network stack failed to start",
	"sstp_packet_bridge_failed":                                "the SSTP packet bridge failed to start",
}

// errBridgePortTaken marks a startup failure that is worth retrying on a
// different loopback port (the port is picked by listening and closing,
// which leaves a small race window).
var errBridgePortTaken = errors.New("the loopback port was taken between reservation and bind")

// bridgeEntry tracks one helper process plus its state. All field access
// goes through mu; inUse and lastUsed are atomic for lock-free reads in the
// sweeper.
type bridgeEntry struct {
	mu sync.Mutex

	spec    *bridgeSpec
	dir     string
	addrStr string
	socks   proxy.Dialer
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	ready   chan struct{}

	launching bool // a launch attempt is in flight or a helper is attached
	running   bool // the startup protocol completed successfully
	dead      bool // the helper process exited
	err       error

	inUse    atomic.Int32
	lastUsed atomic.Int64
	lastFail atomic.Int64
}

var (
	bridgeRegistryMu sync.Mutex
	bridgeRegistry   = map[string]*bridgeEntry{}

	bridgeSweeperOnce sync.Once
)

// buildBridgeTransport returns a transport whose dials lazily launch the
// helper and then go through its loopback SOCKS5 endpoint. TLS to the final
// target is layered by the transport itself on top of those dials.
func buildBridgeTransport(spec *bridgeSpec) *http.Transport {
	transport := cloneDefaultTransport()
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if ctx == nil {
			ctx = context.Background()
		}
		return dialThroughBridge(ctx, spec, network, addr)
	}
	return transport
}

// bridgeProtocolDialer adapts a bridge spec to the proxy.Dialer interface.
type bridgeProtocolDialer struct {
	spec *bridgeSpec
}

func (d *bridgeProtocolDialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

func (d *bridgeProtocolDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return dialThroughBridge(ctx, d.spec, network, addr)
}

// dialThroughBridge ensures the helper for spec is running, then dials addr
// through its loopback SOCKS5 endpoint. The returned connection is wrapped
// so open connections pin the helper against idle recycle.
func dialThroughBridge(ctx context.Context, spec *bridgeSpec, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("network %q is not supported by the proxy bridge", network)
	}
	entry, dialer, errDialer := bridgeForSpec(ctx, spec)
	if errDialer != nil {
		return nil, errDialer
	}
	var conn net.Conn
	var errConn error
	if contextDialer, ok := dialer.(proxy.ContextDialer); ok {
		conn, errConn = contextDialer.DialContext(ctx, network, addr)
	} else {
		conn, errConn = dialer.Dial(network, addr)
	}
	if errConn != nil {
		return nil, fmt.Errorf("dial through %s proxy bridge failed: %w", spec.Scheme, errConn)
	}
	return newBridgeConn(conn, entry), nil
}

// bridgeForSpec resolves the registry entry for spec and makes sure a
// helper is attached and running.
func bridgeForSpec(ctx context.Context, spec *bridgeSpec) (*bridgeEntry, proxy.Dialer, error) {
	bridgeRegistryMu.Lock()
	entry := bridgeRegistry[spec.key]
	if entry == nil {
		entry = &bridgeEntry{spec: spec}
		bridgeRegistry[spec.key] = entry
		bridgeSweeperOnce.Do(startBridgeSweeper)
	}
	bridgeRegistryMu.Unlock()
	dialer, errStart := entry.dialer(ctx)
	if errStart != nil {
		return nil, nil, errStart
	}
	return entry, dialer, nil
}

// dialer returns the SOCKS5 dialer of a running helper, launching it first
// if necessary.
func (e *bridgeEntry) dialer(ctx context.Context) (proxy.Dialer, error) {
	if errStart := e.ensureStarted(ctx); errStart != nil {
		return nil, errStart
	}
	e.mu.Lock()
	dialer := e.socks
	e.mu.Unlock()
	if dialer == nil {
		return nil, fmt.Errorf("proxy bridge for %s is not running", e.spec.display())
	}
	return dialer, nil
}

// ensureStarted blocks until a helper is attached (launching it if needed)
// and returns the failure of the most recent launch attempt otherwise.
func (e *bridgeEntry) ensureStarted(ctx context.Context) error {
	for attempt := 0; attempt < 2; attempt++ {
		e.mu.Lock()
		if e.running && !e.dead {
			e.lastUsed.Store(time.Now().UnixNano())
			e.mu.Unlock()
			return nil
		}
		if e.launching {
			// Someone else is starting the helper: wait for their result.
			ready := e.ready
			e.mu.Unlock()
			select {
			case <-ready:
			case <-ctx.Done():
				return fmt.Errorf("proxy bridge startup for %s interrupted: %w", e.spec.display(), ctx.Err())
			}
			continue
		}
		if e.err != nil {
			// A recent failure backs off briefly instead of letting every
			// request respawn the helper immediately.
			cooldown := bridgeRetryCooldown - time.Since(time.Unix(0, e.lastFail.Load()))
			if cooldown > 0 {
				errRecent := e.err
				e.mu.Unlock()
				return fmt.Errorf("proxy bridge failed recently: %v (retry available in %s)",
					errRecent, cooldown.Round(time.Millisecond))
			}
		}
		e.launching = true
		e.running = false
		e.dead = false
		e.err = nil
		e.ready = make(chan struct{})
		ready := e.ready
		go e.launch(ready)
		e.mu.Unlock()
		select {
		case <-ready:
		case <-ctx.Done():
			return fmt.Errorf("proxy bridge startup for %s interrupted: %w", e.spec.display(), ctx.Err())
		}
	}
	e.mu.Lock()
	errLast := e.err
	running, dead := e.running, e.dead
	e.mu.Unlock()
	if errLast != nil {
		return errLast
	}
	if running && !dead {
		return nil
	}
	return fmt.Errorf("proxy bridge for %s is not running", e.spec.display())
}

// launch runs the startup attempts and closes ready exactly once, so all
// waiters observe the final state.
func (e *bridgeEntry) launch(ready chan struct{}) {
	errLaunch := e.launchAttempts()
	e.mu.Lock()
	if errLaunch == nil {
		e.running = true
		e.err = nil
		e.lastUsed.Store(time.Now().UnixNano())
	} else {
		e.launching = false
		e.running = false
		e.err = errLaunch
		e.lastFail.Store(time.Now().UnixNano())
	}
	e.mu.Unlock()
	close(ready)
}

// launchAttempts retries only on loopback port collisions; other startup
// failures are terminal for this attempt.
func (e *bridgeEntry) launchAttempts() error {
	bridgeSweepDirsOnce.Do(sweepOrphanBridgeDirs)
	dir := e.stateDir()
	if errMkdir := os.MkdirAll(dir, 0o700); errMkdir != nil {
		return fmt.Errorf("create proxy bridge state directory: %w", errMkdir)
	}
	var lastErr error
	for attempt := 0; attempt < bridgeStartAttempts; attempt++ {
		_, errAttempt := e.launchOnce(dir)
		if errAttempt == nil {
			return nil
		}
		lastErr = errAttempt
		if !errors.Is(errAttempt, errBridgePortTaken) {
			return errAttempt
		}
	}
	return lastErr
}

// launchOnce performs one startup attempt: write the config, spawn the
// helper, wait for the ready file, then verify the SOCKS5 greeting.
func (e *bridgeEntry) launchOnce(dir string) (string, error) {
	port, errPort := freeLoopbackPort()
	if errPort != nil {
		return "", errPort
	}
	cfg := &bridgeProcessConfig{
		Scheme:     e.spec.Scheme,
		Server:     e.spec.Server,
		Port:       e.spec.Port,
		Username:   e.spec.Username,
		Password:   e.spec.Password,
		ServerName: e.spec.ServerName,
		CAFile:     e.spec.CAFile,
		Insecure:   e.spec.Insecure,
		Realm:      e.spec.Realm,
		MTU:        e.spec.MTU,
		ListenPort: port,
		ReadyFile:  filepath.Join(dir, "ready"),
	}
	data, errMarshal := json.Marshal(cfg)
	if errMarshal != nil {
		return "", fmt.Errorf("encode proxy bridge config: %w", errMarshal)
	}
	configPath := filepath.Join(dir, "config.json")
	if errWrite := os.WriteFile(configPath, data, 0o600); errWrite != nil {
		return "", fmt.Errorf("write proxy bridge config: %w", errWrite)
	}
	// A previous attempt in this directory may have left a stale ready file
	// (same node, helper died or was recycled); remove it so readiness is
	// only ever signaled by this attempt.
	if errReady := os.Remove(cfg.ReadyFile); errReady != nil && !errors.Is(errReady, os.ErrNotExist) {
		return "", fmt.Errorf("remove stale ready file: %w", errReady)
	}
	// The log is truncated per attempt: post-mortem classification of THIS
	// attempt must not see diagnostics of a previous one.
	logPath := filepath.Join(dir, "log")
	logFile, errOpen := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if errOpen != nil {
		return "", fmt.Errorf("open proxy bridge log: %w", errOpen)
	}
	cmd, errCmd := bridgeSpawner(configPath)
	if errCmd != nil {
		logFile.Close()
		return "", errCmd
	}
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	stdin, errPipe := cmd.StdinPipe()
	if errPipe != nil {
		logFile.Close()
		return "", fmt.Errorf("pipe proxy bridge stdin: %w", errPipe)
	}
	if errStart := cmd.Start(); errStart != nil {
		logFile.Close()
		return "", fmt.Errorf("start proxy bridge for %s: %w", e.spec.display(), errStart)
	}
	logFile.Close() // the child owns its descriptor dup

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	e.mu.Lock()
	e.cmd = cmd
	e.stdin = stdin
	e.dir = dir
	e.mu.Unlock()
	go func() {
		_ = cmd.Wait()
		e.mu.Lock()
		e.dead = true
		e.launching = false
		e.mu.Unlock()
	}()
	if errReady := e.awaitReady(cfg.ReadyFile, e.readyTimeout()); errReady != nil {
		e.teardown()
		return "", e.classify(errReady, logPath)
	}
	if errProbe := probeBridgeSOCKS(addr); errProbe != nil {
		e.teardown()
		return "", e.classify(fmt.Errorf("SOCKS5 greeting probe failed: %w", errProbe), logPath)
	}
	socks, errSOCKS := proxy.SOCKS5("tcp", addr, nil, socksForwardDialer())
	if errSOCKS != nil {
		e.teardown()
		return "", fmt.Errorf("create bridge SOCKS5 dialer: %w", errSOCKS)
	}
	e.mu.Lock()
	e.addrStr = addr
	e.socks = socks
	e.mu.Unlock()
	return addr, nil
}

func (e *bridgeEntry) readyTimeout() time.Duration {
	if e.spec.Scheme == bridgeSchemeSSTP {
		return bridgeReadyTimeoutSSTP
	}
	return bridgeReadyTimeoutTURN
}

// awaitReady polls the ready file until the helper signals readiness. A
// helper that exits early fails the wait immediately.
func (e *bridgeEntry) awaitReady(path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if data, errRead := os.ReadFile(path); errRead == nil && strings.TrimSpace(string(data)) == "ready" {
			return nil
		}
		e.mu.Lock()
		dead := e.dead
		e.mu.Unlock()
		if dead {
			return errors.New("the proxy bridge exited during startup")
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("ready signal not received within %s", timeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// classify turns a startup failure into an actionable error, preferring the
// helper's last known diagnostic code from its log.
func (e *bridgeEntry) classify(errWait error, logPath string) error {
	code := lastKnownBridgeCode(logPath)
	if code == "" {
		return fmt.Errorf("proxy bridge startup for %s failed: %w", e.spec.display(), errWait)
	}
	if code == "listen_failed" {
		return fmt.Errorf("proxy bridge startup failed (listen_failed): %w", errBridgePortTaken)
	}
	hint, known := bridgeStartupHints[code]
	if !known {
		return fmt.Errorf("proxy bridge startup failed: %s: %v", code, errWait)
	}
	return fmt.Errorf("proxy bridge startup failed: %s — %s", code, hint)
}

// lastKnownBridgeCode scans the helper log from the end for the most
// recent controlled startup code. The log is truncated per launch attempt,
// so a match belongs to the current attempt; matching whole tokens keeps
// the lookup robust against timestamps and prefixes on the line, and it
// handles both "code: cause" diagnostics and bare "code" exits.
func lastKnownBridgeCode(logPath string) string {
	data, errRead := os.ReadFile(logPath)
	if errRead != nil {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		for _, field := range strings.Fields(lines[i]) {
			token := strings.TrimSuffix(field, ":")
			if _, known := bridgeStartupHints[token]; known {
				return token
			}
		}
	}
	return ""
}

// teardown kills a helper whose startup failed so the wait goroutine can
// reap it. State files stay for post-mortem inspection until the directory
// is swept.
func (e *bridgeEntry) teardown() {
	e.mu.Lock()
	cmd, stdin := e.cmd, e.stdin
	e.cmd = nil
	e.stdin = nil
	e.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	if stdin != nil {
		_ = stdin.Close()
	}
}

// stopLocked tears down a running helper. Callers hold mu.
func (e *bridgeEntry) stopLocked() {
	if e.cmd != nil && e.cmd.Process != nil {
		_ = e.cmd.Process.Kill()
	}
	if e.stdin != nil {
		_ = e.stdin.Close()
	}
	e.cmd = nil
	e.stdin = nil
	e.socks = nil
	e.addrStr = ""
	e.launching = false
	e.running = false
	e.dead = false
	e.err = nil
}

func (e *bridgeEntry) stateDir() string {
	digest := sha256.Sum256([]byte(e.spec.key))
	name := fmt.Sprintf("bridge-%d-%s", os.Getpid(), hex.EncodeToString(digest[:6]))
	return filepath.Join(bridgeStateRoot(), name)
}

func bridgeStateRoot() string {
	if custom := strings.TrimSpace(os.Getenv(bridgeStateDirEnv)); custom != "" {
		return custom
	}
	return filepath.Join(os.TempDir(), "cliproxy-bridge")
}

// freeLoopbackPort reserves an ephemeral port by listening and immediately
// closing, leaving a small race window that the helper's listen_failed
// retry covers.
func freeLoopbackPort() (int, error) {
	listener, errListen := net.Listen("tcp4", "127.0.0.1:0")
	if errListen != nil {
		return 0, fmt.Errorf("reserve loopback port: %w", errListen)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if errClose := listener.Close(); errClose != nil {
		return 0, fmt.Errorf("release loopback port reservation: %w", errClose)
	}
	return port, nil
}

// probeBridgeSOCKS verifies the helper speaks SOCKS5 before the entry is
// marked healthy: write a no-auth greeting and expect a no-auth choice.
func probeBridgeSOCKS(addr string) error {
	conn, errDial := net.DialTimeout("tcp", addr, bridgeProbeTimeout)
	if errDial != nil {
		return errDial
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(bridgeProbeTimeout))
	if _, errWrite := conn.Write([]byte{0x05, 0x01, 0x00}); errWrite != nil {
		return errWrite
	}
	reply := make([]byte, 2)
	if _, errRead := io.ReadFull(conn, reply); errRead != nil {
		return errRead
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		return fmt.Errorf("unexpected SOCKS5 greeting reply %v", reply)
	}
	return nil
}

// bridgeConn wraps a relayed connection so that open connections pin the
// helper against idle recycle. Close is idempotent for accounting purposes.
type bridgeConn struct {
	net.Conn
	once  sync.Once
	entry *bridgeEntry
}

func newBridgeConn(conn net.Conn, entry *bridgeEntry) *bridgeConn {
	entry.inUse.Add(1)
	return &bridgeConn{Conn: conn, entry: entry}
}

func (c *bridgeConn) Close() error {
	errClose := c.Conn.Close()
	c.once.Do(func() { c.entry.inUse.Add(-1) })
	return errClose
}

// startBridgeSweeper recycles idle helpers. The idle window is re-read from
// the environment on every tick so tests (and operators) can change it at
// runtime; the interval itself is cheap.
func startBridgeSweeper() {
	go func() {
		ticker := time.NewTicker(bridgeSweepInterval)
		defer ticker.Stop()
		for range ticker.C {
			idle := bridgeIdleDuration()
			if idle <= 0 {
				continue
			}
			bridgeRegistryMu.Lock()
			entries := make([]*bridgeEntry, 0, len(bridgeRegistry))
			for _, entry := range bridgeRegistry {
				entries = append(entries, entry)
			}
			bridgeRegistryMu.Unlock()
			cutoff := time.Now().Add(-idle).UnixNano()
			for _, entry := range entries {
				entry.mu.Lock()
				if entry.launching && entry.running && !entry.dead &&
					entry.inUse.Load() == 0 && entry.lastUsed.Load() < cutoff {
					entry.stopLocked()
				}
				entry.mu.Unlock()
			}
		}
	}()
}

func bridgeIdleDuration() time.Duration {
	raw := strings.TrimSpace(os.Getenv(bridgeIdleEnv))
	if raw == "" {
		return bridgeDefaultIdle
	}
	minutes, errParse := strconv.ParseFloat(raw, 64)
	if errParse != nil {
		return bridgeDefaultIdle
	}
	if minutes <= 0 {
		return 0
	}
	return time.Duration(minutes * float64(time.Minute))
}

// bridgeBinary locates the helper binary: CLI_PROXY_BRIDGE_BIN, next to the
// running executable, then PATH.
func bridgeBinary() (string, error) {
	if custom := strings.TrimSpace(os.Getenv(bridgeBinaryEnv)); custom != "" {
		if isExecutableFile(custom) {
			return custom, nil
		}
		return "", fmt.Errorf("%s=%q does not point to an executable file", bridgeBinaryEnv, custom)
	}
	if exe, errExe := os.Executable(); errExe == nil {
		candidate := filepath.Join(filepath.Dir(exe), bridgeBinaryName)
		if isExecutableFile(candidate) {
			return candidate, nil
		}
	}
	if found, errLook := exec.LookPath(bridgeBinaryName); errLook == nil {
		return found, nil
	}
	return "", fmt.Errorf("%s not found: build it with `go build -o %s ./proxybridge` from the repository root, or point %s at it",
		bridgeBinaryName, bridgeBinaryName, bridgeBinaryEnv)
}

func isExecutableFile(path string) bool {
	info, errStat := os.Stat(path)
	return errStat == nil && !info.IsDir() && info.Mode()&0o111 != 0
}

// sweepOrphanBridgeDirs removes state directories whose parent process is
// gone. A dead parent implies a dead helper (the stdin watchdog), so only
// files remain to clean.
var bridgeSweepDirsOnce sync.Once

func sweepOrphanBridgeDirs() {
	matches, errGlob := filepath.Glob(filepath.Join(bridgeStateRoot(), "bridge-*"))
	if errGlob != nil {
		return
	}
	self := os.Getpid()
	for _, match := range matches {
		rest := strings.TrimPrefix(filepath.Base(match), "bridge-")
		pidText, _, okCut := strings.Cut(rest, "-")
		if !okCut {
			continue
		}
		pid, errAtoi := strconv.Atoi(pidText)
		if errAtoi != nil || pid == self {
			continue
		}
		if bridgeProcessAlive(pid) {
			continue
		}
		_ = os.RemoveAll(match)
	}
}
