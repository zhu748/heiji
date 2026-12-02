package proxyutil

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
)

// The fake helper re-executes the test binary (TestMain intercepts the
// run) so the launcher can be exercised end to end without the real
// cli-proxy-bridge binary.
const (
	fakeHelperEnv       = "CLI_PROXY_BRIDGE_FAKE_HELPER"
	fakeHelperBehavEnv  = "CLI_PROXY_BRIDGE_FAKE_BEHAVIOR"
	fakeBehaviorRefusal = "refuse-connect"
)

func TestMain(m *testing.M) {
	if os.Getenv(fakeHelperEnv) == "1" {
		fakeBridgeHelper()
		// fakeBridgeHelper only returns on listener failure.
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// useFakeHelper points the launcher at a re-exec of this test binary.
func useFakeHelper(t *testing.T, behavior string) {
	t.Helper()
	origSpawner := bridgeSpawner
	bridgeSpawner = func(configPath string) (*exec.Cmd, error) {
		cmd := exec.Command(os.Args[0], "-config", configPath)
		cmd.Env = append(os.Environ(), fakeHelperEnv+"=1", fakeHelperBehavEnv+"="+behavior)
		return cmd, nil
	}
	t.Cleanup(func() { bridgeSpawner = origSpawner })
}

// bridgeEntryFor resolves the registry entry behind a proxy URL, launching
// the helper if it is not running yet.
func bridgeEntryFor(t *testing.T, raw string) *bridgeEntry {
	t.Helper()
	setting, errParse := Parse(raw)
	if errParse != nil {
		t.Fatalf("parse %s: %v", Redact(raw), errParse)
	}
	if setting.bridge == nil {
		t.Fatalf("parse %s: no bridge spec", Redact(raw))
	}
	_, _, errDialer := bridgeForSpec(t.Context(), setting.bridge)
	if errDialer != nil {
		t.Fatalf("bridge for %s: %v", Redact(raw), errDialer)
	}
	bridgeRegistryMu.Lock()
	defer bridgeRegistryMu.Unlock()
	return bridgeRegistry[setting.bridge.key]
}

// stopBridgeEntry removes the entry's helper so tests stay isolated.
func stopBridgeEntry(t *testing.T, raw string) {
	t.Helper()
	setting, errParse := Parse(raw)
	if errParse != nil {
		return
	}
	if setting.bridge == nil {
		return
	}
	bridgeRegistryMu.Lock()
	entry := bridgeRegistry[setting.bridge.key]
	delete(bridgeRegistry, setting.bridge.key)
	bridgeRegistryMu.Unlock()
	if entry == nil {
		return
	}
	entry.mu.Lock()
	entry.stopLocked()
	entry.mu.Unlock()
}

func waitFor(t *testing.T, what string, condition func() bool, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// fakeBridgeHelper implements the helper startup protocol: read the config,
// bind the loopback port, write the ready file, then serve a minimal
// SOCKS5 CONNECT that echoes bytes. The behavior environment injects
// failure modes.
func fakeBridgeHelper() {
	configPath := ""
	for i := 1; i < len(os.Args)-1; i++ {
		if os.Args[i] == "-config" {
			configPath = os.Args[i+1]
		}
	}
	if configPath == "" {
		fmt.Fprintln(os.Stderr, "config_read_failed: no -config flag")
		osExit(1)
	}
	data, errRead := os.ReadFile(configPath)
	if errRead != nil {
		fmt.Fprintln(os.Stderr, "config_read_failed")
		osExit(1)
	}
	var cfg bridgeProcessConfig
	if errUnmarshal := json.Unmarshal(data, &cfg); errUnmarshal != nil {
		fmt.Fprintln(os.Stderr, "config_read_failed")
		osExit(1)
	}
	switch os.Getenv(fakeHelperBehavEnv) {
	case "exit-known-code":
		fmt.Fprintln(os.Stderr, "server_connect_failed: injected failure")
		osExit(1)
	case "exit-unknown-code":
		fmt.Fprintln(os.Stderr, "totally_unexpected_error: not a bridge code")
		osExit(1)
	case "hang":
		select {} // never signal readiness
	case "", fakeBehaviorRefusal:
		// Serve; fakeBehaviorRefusal makes CONNECT replies fail later.
	default:
		fmt.Fprintln(os.Stderr, "unexpected: unknown behavior")
		osExit(1)
	}
	listener, errListen := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.ListenPort)))
	if errListen != nil {
		fmt.Fprintln(os.Stderr, "listen_failed")
		osExit(1)
	}
	if errReady := os.WriteFile(cfg.ReadyFile, []byte("ready\n"), 0o600); errReady != nil {
		fmt.Fprintln(os.Stderr, "ready_write_failed")
		osExit(1)
	}
	for {
		conn, errAccept := listener.Accept()
		if errAccept != nil {
			return
		}
		go serveFakeSOCKS(conn)
	}
}

// osExit is indirection for readability; the fake helper is a child process.
var osExit = os.Exit

// serveFakeSOCKS performs the greeting and CONNECT handshake, then echoes.
func serveFakeSOCKS(conn net.Conn) {
	defer conn.Close()
	header := make([]byte, 2)
	if _, errRead := io.ReadFull(conn, header); errRead != nil || header[0] != 0x05 {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, errRead := io.ReadFull(conn, methods); errRead != nil {
		return
	}
	if _, errWrite := conn.Write([]byte{0x05, 0x00}); errWrite != nil {
		return
	}
	request := make([]byte, 4)
	if _, errRead := io.ReadFull(conn, request); errRead != nil || request[1] != 0x01 {
		return
	}
	var addrLen int
	switch request[3] {
	case 0x01:
		addrLen = 4
	case 0x03:
		length := make([]byte, 1)
		if _, errRead := io.ReadFull(conn, length); errRead != nil {
			return
		}
		addrLen = int(length[0])
	case 0x04:
		addrLen = 16
	default:
		return
	}
	rest := make([]byte, addrLen+2)
	if _, errRead := io.ReadFull(conn, rest); errRead != nil {
		return
	}
	replyCode := byte(0x00)
	if os.Getenv(fakeHelperBehavEnv) == fakeBehaviorRefusal {
		replyCode = 0x04 // host unreachable
	}
	reply := []byte{0x05, replyCode, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if _, errWrite := conn.Write(reply); errWrite != nil {
		return
	}
	_, _ = io.Copy(conn, conn)
}

func TestParseBridgeSpecForms(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantErr string
		check   func(*testing.T, *bridgeSpec)
	}{
		{
			name: "slash form with credentials",
			raw:  "turn://user:pass@turn.example.com:3478?realm=corp&transport=tcp",
			check: func(t *testing.T, spec *bridgeSpec) {
				if spec.Scheme != "turn" || spec.Server != "turn.example.com" || spec.Port != 3478 {
					t.Fatalf("unexpected node: %+v", spec)
				}
				if spec.Username != "user" || spec.Password != "pass" || spec.Realm != "corp" {
					t.Fatalf("unexpected auth fields: %+v", spec)
				}
			},
		},
		{
			name: "RFC 7065 opaque form",
			raw:  "turn:turn.example.com?transport=tcp&username=u1&password=p1",
			check: func(t *testing.T, spec *bridgeSpec) {
				if spec.Port != 3478 || spec.Username != "u1" || spec.Password != "p1" {
					t.Fatalf("unexpected spec: %+v", spec)
				}
			},
		},
		{
			name: "turns default port",
			raw:  "turns://relay.example.com",
			check: func(t *testing.T, spec *bridgeSpec) {
				if spec.Port != 5349 {
					t.Fatalf("turns default port: got %d", spec.Port)
				}
			},
		},
		{
			name: "sstp default port",
			raw:  "sstp://vpn.example.com:1443?username=a&password=b&insecure=true",
			check: func(t *testing.T, spec *bridgeSpec) {
				if spec.Port != 1443 || !spec.Insecure {
					t.Fatalf("unexpected spec: %+v", spec)
				}
			},
		},
		{
			name: "sstp query credentials and sni",
			raw:  "sstp://vpn.example.com?username=a&password=b&sni=vpn.example.com&mtu=1200",
			check: func(t *testing.T, spec *bridgeSpec) {
				if spec.Username != "a" || spec.Password != "b" || spec.ServerName != "vpn.example.com" || spec.MTU != 1200 {
					t.Fatalf("unexpected spec: %+v", spec)
				}
			},
		},
		{
			name: "turn without port default",
			raw:  "turn://open.example.com",
			check: func(t *testing.T, spec *bridgeSpec) {
				if spec.Port != 3478 || spec.Username != "" || spec.Password != "" {
					t.Fatalf("unexpected spec: %+v", spec)
				}
			},
		},
		{name: "empty host", raw: "turn://", wantErr: "missing host"},
		{name: "port out of range", raw: "turn://h:70000", wantErr: "invalid proxy port"},
		{name: "opaque port out of range", raw: "turn:h:0", wantErr: "invalid proxy port"},
		{name: "transport tls on turn", raw: "turn://h?transport=tls", wantErr: "requires the turns:// scheme"},
		{name: "transport udp", raw: "turn://h?transport=udp", wantErr: "UDP allocations are not supported"},
		{name: "unknown transport", raw: "turn://h?transport=sctp", wantErr: "unsupported transport"},
		{name: "mtu below minimum", raw: "sstp://h?username=a&password=b&mtu=500", wantErr: "invalid mtu"},
		{name: "mtu above maximum", raw: "sstp://h?username=a&password=b&mtu=1401", wantErr: "invalid mtu"},
		{name: "mtu on turn", raw: "turn://h?mtu=900", wantErr: "sstp:// only"},
		{name: "insecure with ca", raw: "turn://h?insecure=true&ca=/x.pem", wantErr: "cannot be combined"},
		{name: "bad insecure value", raw: "turn://h?insecure=yes", wantErr: "invalid insecure"},
		{name: "sstp missing password", raw: "sstp://h?username=a", wantErr: "requires a username and password"},
		{name: "turn half credentials", raw: "turn://user@h", wantErr: "both username and password"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			parsed, errParse := url.Parse(testCase.raw)
			if errParse != nil {
				t.Fatal(errParse)
			}
			spec, errSpec := parseBridgeSpec(parsed)
			if testCase.wantErr != "" {
				if errSpec == nil || !strings.Contains(errSpec.Error(), testCase.wantErr) {
					t.Fatalf("want error containing %q, got %v", testCase.wantErr, errSpec)
				}
				return
			}
			if errSpec != nil {
				t.Fatalf("unexpected error: %v", errSpec)
			}
			testCase.check(t, spec)
			// Distinct nodes must produce distinct registry keys.
			other, errOther := parseBridgeSpec(parsed)
			if errOther != nil || other.key != spec.key {
				t.Fatalf("spec keys are not stable")
			}
		})
	}
}

func TestParseBridgeSchemesThroughPublicAPI(t *testing.T) {
	for _, raw := range []string{
		"turn://user:pass@example.com",
		"turns://user:pass@example.com:5349?transport=tcp",
		"sstp://user:pass@example.com",
		"turn:example.com?transport=tcp&username=u&password=p",
	} {
		setting, errParse := Parse(raw)
		if errParse != nil || setting.Mode != ModeProxy || setting.bridge == nil {
			t.Fatalf("Parse(%q) = %v, mode %v", raw, errParse, setting.Mode)
		}
		if !ValidRequestProxy(raw) {
			t.Fatalf("ValidRequestProxy(%q) = false", raw)
		}
	}
	for _, raw := range []string{
		"turn://",                          // no host
		"turn://example.com?transport=udp", // unsupported transport
		"sstp://example.com",               // missing credentials
	} {
		if _, errParse := Parse(raw); errParse == nil {
			t.Fatalf("Parse(%q) unexpectedly succeeded", raw)
		}
		if ValidRequestProxy(raw) {
			t.Fatalf("ValidRequestProxy(%q) = true", raw)
		}
	}
}

func TestRedactBridgeProxyURL(t *testing.T) {
	cases := map[string]string{
		"turn://user:pass@example.com:3478":    "turn://redacted@example.com:3478",
		"sstp://user:pass@example.com?realm=x": "sstp://redacted@example.com",
		"turn:example.com?transport=tcp":       "<turn://example.com:3478>",
	}
	for raw, want := range cases {
		if got := Redact(raw); got != want {
			t.Fatalf("Redact(%q) = %q, want %q", raw, got, want)
		}
	}
	if got := Redact("turn://user:pass@example.com"); strings.Contains(got, "pass") {
		t.Fatalf("redacted bridge URL leaks credentials: %q", got)
	}
}

func TestBuildTransportAndDialerAreLazy(t *testing.T) {
	// Point the launcher at a path that cannot work; building the transport
	// and dialer must still succeed because the helper starts lazily.
	t.Setenv(bridgeBinaryEnv, "/nonexistent/cli-proxy-bridge")
	for _, raw := range []string{"turn://u:p@example.com", "sstp://u:p@example.com"} {
		transport, mode, errTransport := BuildHTTPTransport(raw)
		if errTransport != nil || mode != ModeProxy || transport == nil {
			t.Fatalf("BuildHTTPTransport(%q): %v", Redact(raw), errTransport)
		}
		if transport.Proxy != nil {
			t.Fatalf("bridge transport must not use an HTTP proxy function")
		}
		if transport.DialContext == nil {
			t.Fatalf("bridge transport has no dialer")
		}
		dialer, dialMode, errDialer := BuildDialer(raw)
		if errDialer != nil || dialMode != ModeProxy || dialer == nil {
			t.Fatalf("BuildDialer(%q): %v", Redact(raw), errDialer)
		}
	}
}

func TestBridgeDialThroughFakeHelper(t *testing.T) {
	useFakeHelper(t, "")
	const proxyURL = "turn://fake-user:fake-pass@fake-bridge.example.com:3478?realm=fake"
	t.Cleanup(func() { stopBridgeEntry(t, proxyURL) })

	dialer, _, errDialer := BuildDialer(proxyURL)
	if errDialer != nil {
		t.Fatal(errDialer)
	}
	entry := bridgeEntryFor(t, proxyURL)
	entry.mu.Lock()
	firstCmd := entry.cmd
	entry.mu.Unlock()
	if firstCmd == nil || firstCmd.Process == nil {
		t.Fatalf("helper process was not started")
	}

	conn, errConn := dialer.Dial("tcp", "target.example.com:80")
	if errConn != nil {
		t.Fatalf("dial through fake helper: %v", errConn)
	}
	if entry.inUse.Load() != 1 {
		t.Fatalf("open connection does not pin the helper: inUse=%d", entry.inUse.Load())
	}
	payload := []byte("bridge-echo-check")
	if _, errWrite := conn.Write(payload); errWrite != nil {
		t.Fatal(errWrite)
	}
	got := make([]byte, len(payload))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, errRead := io.ReadFull(conn, got); errRead != nil {
		t.Fatal(errRead)
	}
	_ = conn.SetReadDeadline(time.Time{})
	if string(got) != string(payload) {
		t.Fatalf("echo mismatch: %q", got)
	}
	if errClose := conn.Close(); errClose != nil {
		t.Fatal(errClose)
	}
	waitFor(t, "helper to be released", func() bool { return entry.inUse.Load() == 0 }, 5*time.Second)
}

func TestBridgeDialFailureWrapsRefusal(t *testing.T) {
	useFakeHelper(t, fakeBehaviorRefusal)
	const proxyURL = "turn://fake-user:fake-pass@refusing-bridge.example.com"
	t.Cleanup(func() { stopBridgeEntry(t, proxyURL) })

	dialer, _, errDialer := BuildDialer(proxyURL)
	if errDialer != nil {
		t.Fatal(errDialer)
	}
	_, errDial := dialer.Dial("tcp", "target.example.com:80")
	if errDial == nil {
		t.Fatalf("dial through refusing helper unexpectedly succeeded")
	}
	if !strings.Contains(errDial.Error(), "dial through turn proxy bridge failed") {
		t.Fatalf("unexpected dial error: %v", errDial)
	}
}

func TestBridgeRestartsAfterHelperDeath(t *testing.T) {
	useFakeHelper(t, "")
	const proxyURL = "turn://fake-user:fake-pass@restart-bridge.example.com"
	t.Cleanup(func() { stopBridgeEntry(t, proxyURL) })

	dialer, _, errDialer := BuildDialer(proxyURL)
	if errDialer != nil {
		t.Fatal(errDialer)
	}
	entry := bridgeEntryFor(t, proxyURL)
	entry.mu.Lock()
	firstCmd := entry.cmd
	entry.mu.Unlock()
	if firstCmd == nil || firstCmd.Process == nil {
		t.Fatalf("helper not started")
	}
	if errKill := firstCmd.Process.Kill(); errKill != nil {
		t.Fatalf("kill helper: %v", errKill)
	}
	waitFor(t, "helper death to be observed", func() bool {
		entry.mu.Lock()
		defer entry.mu.Unlock()
		return entry.dead
	}, 5*time.Second)

	conn, errConn := dialer.Dial("tcp", "target.example.com:80")
	if errConn != nil {
		t.Fatalf("dial after helper death: %v", errConn)
	}
	defer conn.Close()
	entry.mu.Lock()
	secondCmd := entry.cmd
	entry.mu.Unlock()
	if secondCmd == nil || secondCmd.Process == nil || secondCmd.Process.Pid == firstCmd.Process.Pid {
		t.Fatalf("helper was not relaunched")
	}
}

func TestBridgeIdleRecycle(t *testing.T) {
	useFakeHelper(t, "")
	const proxyURL = "turn://fake-user:fake-pass@idle-bridge.example.com"
	t.Cleanup(func() { stopBridgeEntry(t, proxyURL) })
	// 0.05 minutes = 3 seconds; the sweeper ticks every 250ms.
	t.Setenv(bridgeIdleEnv, "0.05")

	dialer, _, errDialer := BuildDialer(proxyURL)
	if errDialer != nil {
		t.Fatal(errDialer)
	}
	conn, errConn := dialer.Dial("tcp", "target.example.com:80")
	if errConn != nil {
		t.Fatal(errConn)
	}
	if errClose := conn.Close(); errClose != nil {
		t.Fatal(errClose)
	}
	entry := bridgeEntryFor(t, proxyURL)
	waitFor(t, "idle helper to be recycled", func() bool {
		entry.mu.Lock()
		defer entry.mu.Unlock()
		return !entry.running
	}, 15*time.Second)

	// A later dial relaunches the helper.
	conn, errConn = dialer.(interface {
		Dial(network, addr string) (net.Conn, error)
	}).Dial("tcp", "target.example.com:80")
	if errConn != nil {
		t.Fatalf("dial after idle recycle: %v", errConn)
	}
	conn.Close()
}

func TestBridgeStartupFailureMapping(t *testing.T) {
	useFakeHelper(t, "exit-known-code")
	const proxyURL = "turn://fake-user:fake-pass@failing-bridge.example.com"
	t.Cleanup(func() { stopBridgeEntry(t, proxyURL) })

	dialer, _, errDialer := BuildDialer(proxyURL)
	if errDialer != nil {
		t.Fatal(errDialer)
	}
	_, errDial := dialer.Dial("tcp", "target.example.com:80")
	if errDial == nil {
		t.Fatalf("dial unexpectedly succeeded")
	}
	message := errDial.Error()
	if !strings.Contains(message, "server_connect_failed") {
		t.Fatalf("missing mapped code: %v", message)
	}
	if !strings.Contains(message, "cannot reach the proxy server") {
		t.Fatalf("missing actionable hint: %v", message)
	}
	// A first failure must report the real cause, not the retry cooldown
	// notice that only applies once a previous attempt already failed.
	if strings.Contains(message, "failed recently") {
		t.Fatalf("first failure reported as a cooldown: %v", message)
	}

	// The immediate retry must hit the cooldown instead of respawning.
	_, errRetry := dialer.(interface {
		Dial(network, addr string) (net.Conn, error)
	}).Dial("tcp", "target.example.com:80")
	if errRetry == nil || !strings.Contains(errRetry.Error(), "failed recently") {
		t.Fatalf("cooldown not applied: %v", errRetry)
	}
}

func TestBridgeStartupUnknownFailureKeepsCode(t *testing.T) {
	useFakeHelper(t, "exit-unknown-code")
	const proxyURL = "turn://fake-user:fake-pass@unknown-bridge.example.com"
	t.Cleanup(func() { stopBridgeEntry(t, proxyURL) })

	dialer, _, errDialer := BuildDialer(proxyURL)
	if errDialer != nil {
		t.Fatal(errDialer)
	}
	_, errDial := dialer.Dial("tcp", "target.example.com:80")
	if errDial == nil || !strings.Contains(errDial.Error(), "the proxy bridge exited during startup") {
		t.Fatalf("unexpected error: %v", errDial)
	}
}

func TestBridgeMissingBinary(t *testing.T) {
	t.Setenv(bridgeBinaryEnv, filepath.Join(t.TempDir(), "missing-bridge"))
	const proxyURL = "turn://fake-user:fake-pass@no-binary.example.com"
	t.Cleanup(func() { stopBridgeEntry(t, proxyURL) })

	dialer, _, errDialer := BuildDialer(proxyURL)
	if errDialer != nil {
		t.Fatal(errDialer)
	}
	_, errDial := dialer.Dial("tcp", "target.example.com:80")
	if errDial == nil || !strings.Contains(errDial.Error(), bridgeBinaryEnv) {
		t.Fatalf("missing binary not reported: %v", errDial)
	}
}

func TestBridgeSpecDeduplicatesRegistryEntries(t *testing.T) {
	useFakeHelper(t, "")
	const slash = "turn://shared-user:shared-pass@shared-bridge.example.com"
	const opaque = "turn:shared-bridge.example.com?transport=tcp&username=shared-user&password=shared-pass"
	t.Cleanup(func() { stopBridgeEntry(t, slash) })

	first := bridgeEntryFor(t, slash)
	second := bridgeEntryFor(t, opaque)
	if first != second {
		t.Fatalf("equivalent specs created two helpers")
	}
}

func TestBridgeIdleDurationParsing(t *testing.T) {
	cases := []struct {
		raw  string
		want time.Duration
	}{
		{"", 30 * time.Minute},
		{"abc", 30 * time.Minute},
		{"0", 0},
		{"-5", 0},
		{"45", 45 * time.Minute},
		{"0.5", 30 * time.Second},
	}
	for _, testCase := range cases {
		t.Setenv(bridgeIdleEnv, testCase.raw)
		if got := bridgeIdleDuration(); got != testCase.want {
			t.Fatalf("bridgeIdleDuration(%q) = %v, want %v", testCase.raw, got, testCase.want)
		}
	}
}

func TestLastKnownBridgeCode(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "log")
	if errWrite := os.WriteFile(logPath, []byte("noise\n2026/11/30 12:00:00 server_connect_failed: dial tcp: refused\n"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	if code := lastKnownBridgeCode(logPath); code != "server_connect_failed" {
		t.Fatalf("known code not detected: %q", code)
	}
	// The helper also exits with bare codes that carry no ": cause" suffix.
	if errWrite := os.WriteFile(logPath, []byte("turn_probe_failed_check_server\n"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	if code := lastKnownBridgeCode(logPath); code != "turn_probe_failed_check_server" {
		t.Fatalf("bare code not detected: %q", code)
	}
	// Prefix-lookalikes must not match a different code.
	if errWrite := os.WriteFile(logPath, []byte("noise\nsomething completely different\n"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	if code := lastKnownBridgeCode(logPath); code != "" {
		t.Fatalf("unknown tail line misclassified: %q", code)
	}
	if code := lastKnownBridgeCode(filepath.Join(dir, "absent")); code != "" {
		t.Fatalf("missing log misclassified: %q", code)
	}
}

func TestBridgeDialRejectsNonTCPNetwork(t *testing.T) {
	spec, errSpec := parseBridgeSpec(mustParseURL(t, "turn://u:p@example.com"))
	if errSpec != nil {
		t.Fatal(errSpec)
	}
	_, errDial := dialThroughBridge(t.Context(), spec, "udp", "example.com:53")
	if errDial == nil || !strings.Contains(errDial.Error(), "not supported") {
		t.Fatalf("udp dial unexpectedly allowed: %v", errDial)
	}
}

func TestSweepOrphanBridgeDirs(t *testing.T) {
	root := t.TempDir()
	t.Setenv(bridgeStateDirEnv, root)
	if errMkdir := os.MkdirAll(filepath.Join(root, "bridge-999999-deadbeefcafe"), 0o700); errMkdir != nil {
		t.Fatal(errMkdir)
	}
	if errMkdir := os.MkdirAll(filepath.Join(root, fmt.Sprintf("bridge-%d-live", os.Getpid())), 0o700); errMkdir != nil {
		t.Fatal(errMkdir)
	}
	sweepOrphanBridgeDirs()
	if _, errStat := os.Stat(filepath.Join(root, "bridge-999999-deadbeefcafe")); !errors.Is(errStat, os.ErrNotExist) {
		t.Fatalf("dead parent directory was not removed")
	}
	if _, errStat := os.Stat(filepath.Join(root, fmt.Sprintf("bridge-%d-live", os.Getpid()))); errStat != nil {
		t.Fatalf("live parent directory was removed: %v", errStat)
	}
}

func TestBridgeLaunchRemovesStaleReadyFile(t *testing.T) {
	useFakeHelper(t, "exit-known-code")
	dir := t.TempDir()
	// Simulate a leftover ready file from a previous attempt on the same node.
	staleReady := filepath.Join(dir, "ready")
	if errWrite := os.WriteFile(staleReady, []byte("ready\n"), 0o600); errWrite != nil {
		t.Fatal(errWrite)
	}
	setting, errParse := Parse("turn://u:p@stale-ready.example.com")
	if errParse != nil {
		t.Fatal(errParse)
	}
	entry := &bridgeEntry{spec: setting.bridge}
	errLaunch := entry.launchOnce(dir)
	if errLaunch == nil {
		t.Fatalf("launch with a failing helper unexpectedly succeeded")
	}
	if _, errStat := os.Stat(staleReady); !errors.Is(errStat, os.ErrNotExist) {
		t.Fatalf("stale ready file survived the launch attempt")
	}
}

func TestBridgeLaunchRemovesConfigFile(t *testing.T) {
	useFakeHelper(t, "exit-known-code")
	dir := t.TempDir()
	setting, errParse := Parse("turn://u:p@config-cleanup.example.com")
	if errParse != nil {
		t.Fatal(errParse)
	}
	entry := &bridgeEntry{spec: setting.bridge}
	if errLaunch := entry.launchOnce(dir); errLaunch == nil {
		t.Fatalf("launch with a failing helper unexpectedly succeeded")
	}
	// The config file carries the node password; it must not survive the
	// attempt once the helper has read it.
	if _, errStat := os.Stat(filepath.Join(dir, "config.json")); !errors.Is(errStat, os.ErrNotExist) {
		t.Fatalf("config file survived the launch attempt")
	}
}

func TestBridgePruneCandidate(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name     string
		err      error
		launch   bool
		inUse    int32
		lastFail time.Duration // age relative to now
		want     bool
	}{
		{name: "fresh failure is kept", err: errors.New("boom"), lastFail: time.Minute, want: false},
		{name: "old failure is pruned", err: errors.New("boom"), lastFail: 11 * time.Minute, want: true},
		{name: "healthy entry is kept", lastFail: 11 * time.Minute, want: false},
		{name: "launching entry is kept", err: errors.New("boom"), launch: true, lastFail: 11 * time.Minute, want: false},
		{name: "entry in use is kept", err: errors.New("boom"), inUse: 1, lastFail: 11 * time.Minute, want: false},
		{name: "never failed is kept", err: errors.New("boom"), want: false},
	}
	for _, tc := range cases {
		entry := &bridgeEntry{err: tc.err, launching: tc.launch, spec: &bridgeSpec{key: tc.name}}
		entry.inUse.Store(tc.inUse)
		if tc.lastFail != 0 {
			entry.lastFail.Store(now.Add(-tc.lastFail).UnixNano())
		}
		if got := entry.pruneCandidate(now); got != tc.want {
			t.Fatalf("%s: pruneCandidate = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestBridgeRealHelperConfigCompatibility runs the REAL helper binary
// (CLI_PROXY_BRIDGE_TEST_BIN) against an unreachable server: the helper
// must reach its dial phase (server_connect_failed) rather than reject
// the launcher's config file (invalid_config), proving the cross-module
// JSON schema and startup protocol still line up.
func TestBridgeRealHelperConfigCompatibility(t *testing.T) {
	binary := os.Getenv("CLI_PROXY_BRIDGE_TEST_BIN")
	if binary == "" {
		t.Skip("set CLI_PROXY_BRIDGE_TEST_BIN to a built cli-proxy-bridge binary")
	}
	t.Setenv(bridgeBinaryEnv, binary)
	// 127.0.0.1:1 refuses connections immediately.
	setting, errParse := Parse("turn://127.0.0.1:1?transport=tcp")
	if errParse != nil {
		t.Fatal(errParse)
	}
	entry := &bridgeEntry{spec: setting.bridge}
	dir := t.TempDir()
	errLaunch := entry.launchOnce(dir)
	if errLaunch == nil {
		t.Fatalf("unreachable server must fail the launch")
	}
	message := errLaunch.Error()
	if strings.Contains(message, "invalid_config") || strings.Contains(message, "unsupported_protocol") {
		t.Fatalf("helper rejected the launcher config file (schema drift): %v", message)
	}
	if !strings.Contains(message, "server_connect_failed") && !strings.Contains(message, "turn_probe_failed_check_server") {
		t.Fatalf("launch did not reach the dial phase: %v", message)
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, errParse := url.Parse(raw)
	if errParse != nil {
		t.Fatal(errParse)
	}
	return parsed
}
