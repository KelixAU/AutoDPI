package singbox_test

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/singbox"
	"golang.org/x/sys/unix"
)

// forgetfulLine passes connections on to port and forgets each one that saw
// no packet for quiet: what it carries then goes nowhere and neither end is
// told. Phones and carriers do that to idle connections. The kernel's count
// of received packets is what tells a keepalive from silence.
func forgetfulLine(t *testing.T, port int, quiet time.Duration) int {
	t.Helper()
	// Without keepalives of its own, which would keep the connection busy.
	ln, err := (&net.ListenConfig{KeepAlive: -1}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { close(done); ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
			if err != nil {
				c.Close()
				continue
			}
			forgotten := make(chan struct{})
			go func() {
				defer func() { c.Close(); up.Close() }()
				raw, err := c.(*net.TCPConn).SyscallConn()
				if err != nil {
					return
				}
				var seen uint64
				last := time.Now()
				for time.Since(last) < quiet {
					select {
					case <-done:
						return
					case <-time.After(time.Second):
					}
					_ = raw.Control(func(fd uintptr) {
						i, err := unix.GetsockoptTCPConnectionInfo(int(fd), syscall.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
						if err == nil && i.Rxpackets != seen {
							seen, last = i.Rxpackets, time.Now()
						}
					})
				}
				close(forgotten)
				<-done
			}()
			pass := func(dst, src net.Conn) {
				buf := make([]byte, 16<<10)
				for {
					n, err := src.Read(buf)
					select {
					case <-forgotten:
						_, _ = io.Copy(io.Discard, src)
						return
					default:
					}
					_, _ = dst.Write(buf[:n])
					if err != nil {
						dst.Close()
						return
					}
				}
			}
			go pass(up, c)
			go pass(c, up)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// Nobody asked anything for a while, and the line forgot what was open. The
// next lookup waited 10 seconds for resolver connections that were gone, and
// a program's own quiet connection (SSH, a chat) was dead under it, although
// the program had asked for keepalives. It takes as long as the quiet does.
func TestConnectionsOutliveAQuietLine(t *testing.T) {
	const quiet = 70 * time.Second
	dir, testPort := t.TempDir(), freePort(t)
	if err := singbox.WriteRuleSet(dir, "tlsrec", nil); err != nil {
		t.Fatal(err)
	}
	cfg, err := singbox.Build(singbox.Options{
		Engines:      []singbox.Engine{{Name: "tlsrec", Kind: singbox.TLSRecord, Port: freePort(t)}},
		ObserverPort: freePort(t), RuleDir: dir, TestPort: testPort, LogLevel: "fatal",
	})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(cfg, &m); err != nil {
		t.Fatal(err)
	}
	for _, s := range m["dns"].(map[string]any)["servers"].([]any) {
		s := s.(map[string]any)
		s["server"], s["tls"] = "127.0.0.1", map[string]any{"insecure": true}
		s["server_port"] = forgetfulLine(t, newH2Resolver(t, "192.0.2.10", false, true).port, quiet)
	}
	probe := addDNSProbe(t, m)
	cfg, _ = json.Marshal(m)
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(area2Bin(t), "run", "-c", path)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	waitListening(t, fmt.Sprintf("127.0.0.1:%d", testPort))

	echo, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	own, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", testPort))
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	say := func(prefix []byte, skip int) error {
		_ = own.SetDeadline(time.Now().Add(8 * time.Second))
		if _, err := own.Write(append(prefix, "hello"...)); err != nil {
			return err
		}
		got := make([]byte, skip+5)
		_, err := io.ReadFull(own, got)
		return err
	}
	port := forgetfulLine(t, echo.Addr().(*net.TCPAddr).Port, quiet)
	socks := binary.BigEndian.AppendUint16([]byte{5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1}, uint16(port))
	if err := say(socks, 2+10); err != nil { // the two SOCKS replies come first
		t.Fatal(err)
	}
	if ans := probeQuery(t, probe, "before.example", 5*time.Second); len(ans.Answer) != 1 {
		t.Fatalf("before: %+v", ans)
	}

	time.Sleep(quiet + 5*time.Second)
	start := time.Now()
	if ans := probeQuery(t, probe, "after.example", 15*time.Second); len(ans.Answer) != 1 || time.Since(start) > 2*time.Second {
		t.Errorf("a lookup after a quiet spell: %+v after %v", ans, time.Since(start).Round(time.Millisecond))
	}
	if err := say(nil, 0); err != nil {
		t.Errorf("a program's connection after a quiet spell: %v", err)
	}
}
