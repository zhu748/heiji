package main

// ENG-P3-6 (2026-11 closing round): offline unit tests for the
// sstpPackets state machine.
//
// The SSTP forward path previously had zero offline coverage — the
// ready/closed dual channels, the attach-vs-Close race guard, Close
// idempotence (sync.Once guards against double-close panic) were only
// reached indirectly by environment-gated integration tests. This file
// follows the parameter-injection style of the relay.go watchdog tests,
// constructing LightweightNetTun offline (userspace stack, no kernel
// dependency) and verifying state by state:
//
//  1. await blocks before attach, passes after attach (ready channel
//     semantics)
//  2. Close before attach: await/Read/Write all return io.ErrClosedPipe
//  3. attach racing an already-Closed: attach closes the TUN inline
//     (race guard), later reads must fail
//  4. Close is idempotent and concurrent (8 goroutines closing at once
//     without panic)
//  5. Close unblocks a Read in progress (a read started mid-flight is
//     not left hanging forever)
//  6. real packet round trip: stack sends → Read counts sent; Write
//     injects back → counts received

import (
	"errors"
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/wireguard"
)

func newTestTun(t *testing.T) *wireguard.LightweightNetTun {
	t.Helper()
	network, err := wireguard.CreateLightweightNetTUN(
		[]netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, 1400)
	if err != nil {
		t.Fatalf("create lightweight tun: %v", err)
	}
	t.Cleanup(func() { _ = network.Close() })
	return network
}

func TestSSTPPacketsAwaitBlocksUntilAttach(t *testing.T) {
	p := newSSTPPackets()
	ready := make(chan *wireguard.LightweightNetTun, 1)
	go func() {
		network, err := p.await()
		if err != nil {
			close(ready)
			return
		}
		ready <- network
	}()
	select {
	case <-ready:
		t.Fatal("await returned before attach")
	case <-time.After(50 * time.Millisecond):
	}
	network := newTestTun(t)
	p.attach(network)
	select {
	case got := <-ready:
		if got != network {
			t.Fatal("await returned a different network instance")
		}
	case <-time.After(time.Second):
		t.Fatal("await did not return after attach")
	}
}

func TestSSTPPacketsCloseBeforeAttachFailsEveryOp(t *testing.T) {
	p := newSSTPPackets()
	if err := p.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := p.await(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("await after close = %v, want io.ErrClosedPipe", err)
	}
	if _, err := p.Read(make([]byte, 128)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("read after close = %v, want io.ErrClosedPipe", err)
	}
	if _, err := p.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write after close = %v, want io.ErrClosedPipe", err)
	}
	// Counters must not advance on failure paths.
	if p.sent.Load() != 0 || p.received.Load() != 0 {
		t.Fatalf("counters moved on closed packets: sent=%d received=%d",
			p.sent.Load(), p.received.Load())
	}
}

func TestSSTPPacketsAttachAfterCloseClosesTun(t *testing.T) {
	// Race guard: when Close lands first and attach arrives later, attach
	// must close the TUN inline — otherwise this net.Conn-shaped object
	// bypasses the once guard and leaks (the sister scenario of the
	// historical double-close panic).
	p := newSSTPPackets()
	p.Close()
	network := newTestTun(t)
	p.attach(network)

	done := make(chan error, 1)
	go func() {
		_, err := p.Read(make([]byte, 128))
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read on close-then-attach must fail (either ErrClosedPipe or net.ErrClosed)")
		}
	case <-time.After(time.Second):
		t.Fatal("read hung after close-then-attach")
	}
}

func TestSSTPPacketsCloseIsIdempotentAndConcurrent(t *testing.T) {
	p := newSSTPPackets()
	p.attach(newTestTun(t))
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = p.Close() // double close would panic; the once guard must make all safe
		}()
	}
	wg.Wait()
	_ = p.Close()
	if _, err := p.await(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("await after repeated close = %v, want io.ErrClosedPipe", err)
	}
}

func TestSSTPPacketsCloseUnblocksPendingRead(t *testing.T) {
	p := newSSTPPackets()
	p.attach(newTestTun(t))
	done := make(chan error, 1)
	go func() {
		_, err := p.Read(make([]byte, 1500))
		done <- err
	}()
	select {
	case <-done:
		t.Fatal("read returned before any packet existed")
	case <-time.After(50 * time.Millisecond):
	}
	if err := p.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("pending read must fail after close, not return empty")
		}
	case <-time.After(time.Second):
		t.Fatal("close did not unblock the pending read")
	}
}

func TestSSTPPacketsPacketRoundtripAndCounters(t *testing.T) {
	p := newSSTPPackets()
	network := newTestTun(t)
	p.attach(network)

	buf := make([]byte, 1500)
	readDone := make(chan int, 1)
	go func() {
		// Get in position first: packetPipe writes synchronously wait for a
		// reader to take over (same timing as the upstream
		// lightweight_close_test); without a reader WriteUDP would hang.
		n, err := p.Read(buf)
		if err != nil {
			readDone <- -1
			return
		}
		readDone <- n
	}()
	if _, err := network.Stack().WriteUDP(
		netip.MustParseAddrPort("192.0.2.1:1000"),
		netip.MustParseAddrPort("192.0.2.2:2000"),
		[]byte("hello-roundtrip")); err != nil {
		t.Fatalf("stack WriteUDP: %v", err)
	}
	select {
	case n := <-readDone:
		if n <= 0 {
			t.Fatal("engine did not hand the routed packet to Read")
		}
	case <-time.After(time.Second):
		t.Fatal("routed packet never reached Read")
	}
	if p.sent.Load() != 1 {
		t.Fatalf("sent counter = %d, want 1", p.sent.Load())
	}
	if _, err := p.Write(buf[:20]); err != nil {
		t.Fatalf("write back into the stack: %v", err)
	}
	if p.received.Load() != 1 {
		t.Fatalf("received counter = %d, want 1", p.received.Load())
	}
}
