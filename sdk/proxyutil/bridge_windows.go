//go:build windows

package proxyutil

// bridgeProcessAlive cannot cheaply probe arbitrary PIDs on Windows, so it
// conservatively assumes they are alive: stale state directories are simply
// small files in the temp directory, and their parent PIDs will not be
// reused while their own helper still needs them.
func bridgeProcessAlive(pid int) bool {
	return pid > 0
}
