//go:build !unix

package observer

import (
	"io"
	"net"
)

// Windows sockets are not non-blocking, so a read cannot be tried without
// waiting: the relay keeps its buffers there.
const idleCopy = false

func copyIdle(io.Writer, *net.TCPConn) error { panic("unreachable") }
