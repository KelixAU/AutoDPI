//go:build unix

package observer

import (
	"io"
	"net"
	"syscall"
)

const idleCopy = true

// copyIdle is io.CopyBuffer from a plain TCP socket that holds no buffer while
// the socket has nothing to read: most open flows (idle HTTP/2, WebSocket)
// wait far longer than they move data, and two pooled buffers per flow were
// most of what an open flow cost. The read is the one net.Conn.Read makes
// (non-blocking read, then wait in the poller), with the buffer handed back
// before the wait and taken again once there is data. Deadlines and Close
// wake the wait as they wake Read.
func copyIdle(dst io.Writer, src *net.TCPConn) error {
	rc, err := src.SyscallConn()
	if err != nil {
		return err
	}
	var bp *[]byte
	defer func() {
		if bp != nil {
			bufPool.Put(bp)
		}
	}()
	// Outside the loop: handed to rc.Read they live on the heap, and inside
	// it each read made them anew.
	var n int
	var rerr error
	read := func(fd uintptr) bool {
		if bp == nil {
			bp = bufPool.Get().(*[]byte)
		}
		for {
			n, rerr = syscall.Read(int(fd), *bp)
			if rerr != syscall.EINTR {
				break
			}
		}
		if rerr == syscall.EAGAIN {
			bufPool.Put(bp)
			bp = nil
			return false // wait for data without a buffer
		}
		return true
	}
	for {
		if err := rc.Read(read); err != nil {
			return err
		}
		if rerr != nil {
			return rerr
		}
		if n == 0 {
			return nil // EOF
		}
		w, err := dst.Write((*bp)[:n])
		if err != nil {
			return err
		}
		if w != n {
			return io.ErrShortWrite
		}
	}
}
