// Byte-relay plumbing: bidirectional copy with half-close semantics and the
// idle-recycle watchdog. Split out of main.go (2026-11 P2-5, zero code
// changes).
package main

import (
	"io"
	"net"
	"sync/atomic"
	"time"
)

// relay idle-reclaim windows (2026-11 P2-7; tests may shorten them):
//
// Bidirectional copy previously closed both connections only when the
// first direction returned "with an error". Under half-close semantics
// (peer EOF, CloseWrite success, nil return), the other direction's
// io.Copy blocks forever on a silent target — the component docs
// themselves warn about "partially open TURN server connections that
// never respond after establishment". Each stuck connection pins one
// goroutine, the upstream data connection, the control connection, and
// (on the anonymous path) the ongoing refresh task; once the 128 slots
// are consumed one by one, all new connections take the refusal path and
// the process cannot self-heal, surfacing as a hard-to-diagnose
// "proxy gets slower until unusable".
var (
	// No-traffic reclaim window for the remaining direction after half-close.
	relayHalfCloseIdle = 5 * time.Minute
	// Reclaim window for connections that never moved a byte: real clients
	// send the request immediately after the SOCKS reply, so long-zero-byte
	// means dead connection.
	relayFirstByteIdle = 10 * time.Minute
	// Watchdog poll interval.
	relayIdleCheck = 15 * time.Second
)

// relayIdleTimeouts passes the watchdog's three time parameters by value
// (2026-11 fix): old tests rewrote the package-level variables above to
// shrink the windows, while a leftover watchdog goroutine from a previous
// test still read the same variable — a real data race under `go test
// -race`. Parameters flow only inside this struct; tests inject shrunken
// values and the package-level variables go back to effectively read-only.
type relayIdleTimeouts struct {
	check     time.Duration
	firstByte time.Duration
	halfClose time.Duration
}

var defaultRelayIdleTimeouts = relayIdleTimeouts{
	check:     relayIdleCheck,
	firstByte: relayFirstByteIdle,
	halfClose: relayHalfCloseIdle,
}

// countingConn counts the bytes that pass through: real traffic in
// either direction counts as activity.
type countingConn struct {
	net.Conn
	counter *atomic.Int64
}

func (c countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.counter.Add(int64(n))
	}
	return n, err
}

func (c countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.counter.Add(int64(n))
	}
	return n, err
}

// ReadFrom zero-copy delegation: rejected empirically (ENG-P3-5, 2026-11
// closing round).
//
// An implementation of "unwrap the peer countingConn → delegate to the
// underlying conn.ReadFrom (splice fast path) → accumulate n bytes on
// return" was reproduced on net.Pipe and shown to conflict with the
// watchdog contract: splice / the inner io.Copy byte count is only
// available when the whole copy returns, so during a slow long transfer
// (exactly the 4K image-generation case the watchdog protects) activity
// stays 0 and the firstByte branch kills a live connection as a dead one
// — TestRelayKeepsActiveSlowConnectionOpen fails immediately. Switching
// to "countingReader wrapping src, counting chunk by chunk" would break
// the type requirements splice places on raw *net.TCPConn, zeroing the
// gain. Keep the review verdict: a 32KB loop is acceptable for the
// loopback single-machine case; if throughput ever becomes the
// bottleneck, first rework the watchdog to a dual signal of
// "copy-goroutine heartbeat + byte count", then retry this.

// CloseWrite must be forwarded to the underlying connection when
// supported: wrapping hides the concrete CloseWrite method, so
// copyTo's type assertion falls back to the full-close branch and
// breaks the half-close semantics of "after the first direction's EOF
// the other direction can still transfer". When unsupported
// underneath, fall back to closing the whole connection, matching
// relay's original else-branch behavior.
func (c countingConn) CloseWrite() error {
	if closer, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return closer.CloseWrite()
	}
	c.Conn.Close()
	return nil
}

// relayIdleWatchdog reclaims only connections confirmed silent: never
// had traffic (idle.firstByte), or no new bytes long after half-close
// (idle.halfClose). Silence with both sides open and prior traffic is a
// legitimate state — non-streaming 4K generation can stay silent for
// 10+ minutes before the response is ready — so no mid-stream idle
// reclaim, to avoid killing slow generations.
func relayIdleWatchdog(a, b net.Conn, activity *atomic.Int64, halfClosed *atomic.Bool,
	started time.Time, finished <-chan struct{}, idle relayIdleTimeouts) {
	ticker := time.NewTicker(idle.check)
	defer ticker.Stop()
	lastCount := activity.Load()
	// Start of the half-close silence window: the tick that first observed
	// halfClosed. New bytes reset it — "active again after half-close" slow
	// generations are unaffected.
	halfClosedSince := time.Time{}
	for {
		select {
		case <-finished:
			return
		case now := <-ticker.C:
			cur := activity.Load()
			if cur != lastCount {
				lastCount = cur
				halfClosedSince = time.Time{}
				continue
			}
			if cur == 0 && now.Sub(started) >= idle.firstByte {
				a.Close()
				b.Close()
				return
			}
			if halfClosed.Load() {
				if halfClosedSince.IsZero() {
					halfClosedSince = now
					continue
				}
				if now.Sub(halfClosedSince) >= idle.halfClose {
					a.Close()
					b.Close()
					return
				}
			}
		}
	}
}

func relay(a, b net.Conn) {
	relayWithIdleTimeouts(a, b, defaultRelayIdleTimeouts)
}

func relayWithIdleTimeouts(a, b net.Conn, idle relayIdleTimeouts) {
	var activity atomic.Int64
	var halfClosed atomic.Bool
	ca := countingConn{Conn: a, counter: &activity}
	cb := countingConn{Conn: b, counter: &activity}
	done := make(chan error, 2)
	copyTo := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if closer, ok := dst.(interface{ CloseWrite() error }); ok {
			if closeErr := closer.CloseWrite(); err == nil {
				err = closeErr
			}
		} else {
			dst.Close()
		}
		done <- err
	}
	go copyTo(ca, cb)
	go copyTo(cb, ca)
	finished := make(chan struct{})
	defer close(finished)
	// The watchdog must start before the first done: a dead connection with
	// both sides open but never any traffic is exactly the case where done
	// never comes — the old implementation waited for first before starting
	// the watchdog, missing the very case it existed for (never-started
	// dead connections).
	go relayIdleWatchdog(a, b, &activity, &halfClosed, time.Now(), finished, idle)
	first := <-done
	if first == nil {
		halfClosed.Store(true)
	} else {
		a.Close()
		b.Close()
	}
	<-done
}
