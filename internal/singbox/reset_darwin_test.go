package singbox_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/singbox"
	"github.com/Shuushi0/AutoDPI/internal/socks"
)

// A download over plain http that is cut in the middle must not look complete:
// sing-box as released turns the server's reset into a normal end of stream
// (tools/singbox/patches/reset.patch).
func TestAResetComesThroughSingBox(t *testing.T) {
	bin, dir := area2Bin(t), t.TempDir()
	if err := singbox.WriteRuleSet(dir, "tlsrec", nil); err != nil {
		t.Fatal(err)
	}
	var port int
	startRetrying(t, bin, dir, "reset", func() ([]byte, func(*boxProc) bool) {
		port = freePort(t)
		cfg, err := singbox.Build(singbox.Options{
			Engines:      []singbox.Engine{{Name: "tlsrec", Kind: singbox.TLSRecord, Port: freePort(t)}},
			ObserverPort: freePort(t), RuleDir: dir, TestPort: port,
		})
		if err != nil {
			t.Fatal(err)
		}
		return cfg, answers(port)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	open := func() (program, server *net.TCPConn) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, err := socks.Dial(ctx, nil, fmt.Sprintf("127.0.0.1:%d", port), "127.0.0.1", ln.Addr().(*net.TCPAddr).Port)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		_, _ = io.WriteString(c, "GET / HTTP/1.0\r\n\r\n")
		s, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		_, _ = s.Read(make([]byte, 100))
		return c.(*net.TCPConn), s.(*net.TCPConn)
	}
	end := func(c *net.TCPConn) error {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err := io.Copy(io.Discard, c)
		return err
	}
	reset := func(c *net.TCPConn) { time.Sleep(50 * time.Millisecond); _ = c.SetLinger(0); c.Close() }

	program, server := open()
	_, _ = server.Write(make([]byte, 1000))
	reset(server)
	if err := end(program); !errors.Is(err, syscall.ECONNRESET) {
		t.Errorf("the server reset; the program reads %v, want a reset", err)
	}
	program, server = open()
	reset(program)
	if err := end(server); !errors.Is(err, syscall.ECONNRESET) {
		t.Errorf("the program reset; the server reads %v, want a reset", err)
	}
	program, server = open()
	_, _ = server.Write(make([]byte, 1000))
	server.Close()
	if err := end(program); err != nil {
		t.Errorf("the server was done; the program reads %v, want a normal end", err)
	}
}
