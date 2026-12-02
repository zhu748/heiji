//go:build !windows

package proxyutil

import (
	"errors"
	"syscall"
)

// bridgeProcessAlive reports whether a process with the given PID exists.
// It recognizes state directories left behind by dead parents (a dead
// parent implies a dead helper, because the helper watches its stdin pipe).
func bridgeProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	errSignal := syscall.Kill(pid, 0)
	return errSignal == nil || errors.Is(errSignal, syscall.EPERM)
}
