package observer

import (
	"net"
	"syscall"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/probe"
)

// resetDelivery is how long a reset waits for what came before it to arrive on
// the other side.
const resetDelivery = 5 * time.Second

// passReset makes the coming close of the connections a reset when err says
// that one of them was reset. A plain close would tell the other side that
// everything has been said, and a cut connection would look like a finished
// one. sing-box has the same change (tools/singbox/patches/reset.patch): what
// is relayed here passes through it on both sides.
func passReset(err error, conns ...net.Conn) {
	if !probe.IsReset(err) {
		return
	}
	for _, c := range conns {
		if tc, ok := c.(*net.TCPConn); ok && delivered(tc) {
			_ = tc.SetLinger(0)
		}
	}
}

// delivered reports whether the peer has all that was written to c, waiting
// for it: a reset throws away what is still unsent, a plain close delivers it.
func delivered(c *net.TCPConn) bool {
	rc, err := c.SyscallConn()
	if err != nil {
		return false
	}
	deadline := time.Now().Add(resetDelivery)
	for wait := time.Millisecond; ; wait = min(2*wait, 50*time.Millisecond) {
		unsent := -1
		_ = rc.Control(func(fd uintptr) {
			if _, err := syscall.Getpeername(int(fd)); err != nil {
				return // the one that was reset
			}
			if n, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_NWRITE); err == nil {
				unsent = n
			}
		})
		if unsent <= 0 {
			return unsent == 0
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(wait)
	}
}
