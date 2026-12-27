//go:build !windows

package logx

import "os"

// adminGID is macOS's "admin" group, the one that may also drive the daemon
// (ipc.adminGID): its members read the log without sudo, nobody else does.
const adminGID = 80

func openAppend(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
}

// Private takes a log file away from the accounts that have no business
// reading it. Best effort: a file that is not there, or a daemon that is not
// root (the development runs), changes what it can.
func Private(path string) {
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {
		return
	}
	if os.Geteuid() == 0 {
		_ = os.Chown(path, 0, adminGID)
	}
	_ = os.Chmod(path, 0o640)
}
