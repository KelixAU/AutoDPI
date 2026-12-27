package singbox_test

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/singbox"
)

// A line that stalls while a connection comes up (a phone's hotspot does, for
// seconds). The program behind it was told it is connected; sing-box gave up
// after five seconds and cut it off, on every port but 443, where the
// observer waits longer. A full accept queue stands in for the line: macOS
// drops the SYNs then and takes them once there is room.
func TestAConnectionOutlivesAStallWhileItConnects(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("the stall is made with macOS's accept queue")
	}
	bin := filepath.Join(os.Getenv("AUTODPI_BINDIR"), "sing-box")
	if _, err := os.Stat(bin); err != nil {
		bin, _ = filepath.Abs(filepath.Join("..", "..", "bin", "sing-box"))
		if _, err := os.Stat(bin); err != nil {
			t.Skip("sing-box binary not available")
		}
	}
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
	if err := os.WriteFile(filepath.Join(dir, "config.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-c", filepath.Join(dir, "config.json"))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	waitListening(t, fmt.Sprintf("127.0.0.1:%d", testPort))
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	var fill []net.Conn
	for { // until one is not let in: the queue is full
		c, err := net.DialTimeout("tcp4", ln.Addr().String(), 200*time.Millisecond)
		if err != nil {
			break
		}
		if fill = append(fill, c); len(fill) > 4096 {
			t.Fatal("the accept queue never fills")
		}
	}
	time.AfterFunc(5500*time.Millisecond, func() {
		for _, c := range fill {
			c.Close()
		}
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	})

	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", testPort))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(25 * time.Second))
	start := time.Now()
	req := append([]byte{5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1}, binary.BigEndian.AppendUint16(nil, uint16(port))...)
	if _, err := c.Write(append(req, "hello"...)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 2+10+5) // the two SOCKS replies, and the echo
	if _, err := io.ReadFull(c, got); err != nil || string(got[12:]) != "hello" {
		t.Fatalf("a server that took the connection after 5.5 s: %q, %v after %v", got, err, time.Since(start).Round(time.Millisecond))
	}
}
