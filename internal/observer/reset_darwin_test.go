package observer

import (
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

// A connection that one side resets must end as a reset on the other: with a
// plain close a cut answer looks like a whole one. What was sent before the
// reset still arrives, and a normal end stays one.
func TestRelayPassesAResetOn(t *testing.T) {
	pair := func() (*net.TCPConn, *net.TCPConn) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		a, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		b, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.Close(); b.Close() })
		return a.(*net.TCPConn), b.(*net.TCPConn)
	}
	// Once the relay has taken what was sent.
	reset := func(c *net.TCPConn) {
		for !delivered(c) {
		}
		time.Sleep(50 * time.Millisecond)
		_ = c.SetLinger(0)
		c.Close()
	}
	const size = 6 << 20 // more than the buffers on the way hold
	for name, c := range map[string]struct {
		run  func(client, server *net.TCPConn) (look *net.TCPConn)
		slow bool // the side looked at reads slowly
		n    int64
		rst  bool
	}{
		"the server resets": {func(client, server *net.TCPConn) *net.TCPConn {
			_, _ = server.Write(make([]byte, 1000))
			reset(server)
			return client
		}, false, 1000, true},
		"the client resets": {func(client, server *net.TCPConn) *net.TCPConn {
			_, _ = client.Write(make([]byte, 1000))
			reset(client)
			return server
		}, false, 1000, true},
		"a whole answer, then a reset": {func(client, server *net.TCPConn) *net.TCPConn {
			go func() {
				_, _ = server.Write(make([]byte, size))
				reset(server)
			}()
			time.Sleep(300 * time.Millisecond)
			return client
		}, true, size, true},
		"a normal end": {func(client, server *net.TCPConn) *net.TCPConn {
			_, _ = server.Write(make([]byte, 1000))
			server.Close()
			return client
		}, false, 1000, false},
	} {
		t.Run(name, func(t *testing.T) {
			client, a := pair()
			b, server := pair()
			o := New(Options{Dial: (&net.Dialer{}).DialContext, Events: func(Event) {}, Mode: func(string) Mode { return Full }})
			defer o.Close()
			go o.relay(a, b)
			look := c.run(client, server)
			_ = look.SetReadDeadline(time.Now().Add(20 * time.Second))
			var n int64
			var err error
			for buf := make([]byte, 64<<10); err == nil; {
				var m int
				m, err = look.Read(buf)
				n += int64(m)
				if c.slow {
					time.Sleep(5 * time.Millisecond)
				}
			}
			if rst := errors.Is(err, syscall.ECONNRESET); n != c.n || rst != c.rst || !rst && err != io.EOF {
				t.Errorf("read %d bytes and then %v, want %d and a reset %v", n, err, c.n, c.rst)
			}
		})
	}
}
