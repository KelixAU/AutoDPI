//go:build !windows

package observer

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/fakenet"
	"github.com/Shuushi0/AutoDPI/internal/socks"
)

// r4Hello is a minimal TLS 1.3 ClientHello record for serverName padded to
// ~size bytes.
func r4Hello(serverName string, size int) []byte {
	name := []byte(serverName)
	l := 5 + len(name)
	ext := []byte{0, 0, byte(l >> 8), byte(l), byte((l - 2) >> 8), byte(l - 2), 0, byte(len(name) >> 8), byte(len(name))}
	ext = append(ext, name...)
	ext = append(ext, 0, 0x2b, 0, 3, 2, 3, 4) // supported_versions: TLS 1.3
	body := []byte{3, 3}
	body = append(body, bytes.Repeat([]byte{7}, 32)...)
	body = append(body, 0, 0, 2, 0x13, 0x01, 1, 0)
	pad := size - 4 - len(body) - 2 - len(ext) - 4
	if pad < 0 {
		pad = 0
	}
	ext = append(ext, 0, 21, byte(pad>>8), byte(pad))
	ext = append(ext, make([]byte, pad)...)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	var out []byte
	for len(hs) > 0 {
		n := min(16384, len(hs))
		out = append(out, 0x16, 3, 1, byte(n>>8), byte(n))
		out = append(out, hs[:n]...)
		hs = hs[n:]
	}
	return out
}

var r4ServerHello = []byte{0x16, 3, 3, 0, 4, 2, 0, 0, 0}

// readRecord reads one TLS record from c.
func readRecord(c net.Conn) ([]byte, error) {
	h := make([]byte, 5)
	if _, err := io.ReadFull(c, h); err != nil {
		return nil, err
	}
	b := make([]byte, int(h[3])<<8|int(h[4]))
	_, err := io.ReadFull(c, b)
	return append(h, b...), err
}

// echoTLS answers the first record with a fake ServerHello, then echoes.
func echoTLS(t *testing.T) string {
	return rawServer(t, func(c net.Conn) {
		if _, err := readRecord(c); err != nil {
			return
		}
		if _, err := c.Write(r4ServerHello); err != nil {
			return
		}
		_, _ = io.Copy(c, c)
	})
}

// Observer.Close (daemon shutdown, maint restart, update restart) with one
// live flow whose client already half-closed (FIN) and whose server keeps its
// side open: Close waits for the server.
func TestRegressCloseHangsOnHalfClosedFlow(t *testing.T) {
	release := make(chan struct{})
	srv := rawServer(t, func(c net.Conn) {
		if _, err := readRecord(c); err != nil {
			return
		}
		c.Write(r4ServerHello)
		io.Copy(io.Discard, c) // sees the FIN ...
		<-release              // ... but keeps its side open (idle timeout of its own)
	})
	defer close(release)
	_, ps, _ := net.SplitHostPort(srv)
	var port int
	fmt.Sscan(ps, &port)
	o := New(Options{Dial: (&net.Dialer{}).DialContext, AllowLoopback: true, Ports: []int{port},
		HelloWait: 500 * time.Millisecond, ConnectTimeout: time.Second, FirstByte: time.Second})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go o.Serve(ln)
	c, err := r4Dial(t, ln.Addr().String(), srv)
	if err != nil {
		t.Fatal(err)
	}
	c.Write(r4Hello("halfclose.test", 600))
	if _, err := readRecord(c); err != nil {
		t.Fatal(err)
	}
	c.(interface{ CloseWrite() error }).CloseWrite()
	time.Sleep(200 * time.Millisecond)
	done := make(chan struct{})
	t0 := time.Now()
	go func() { o.Close(); close(done) }()
	select {
	case <-done:
		t.Logf("Close returned after %v", time.Since(t0))
	case <-time.After(10 * time.Second):
		t.Errorf("Observer.Close still blocked after 10 s: one half-closed flow holds daemon shutdown until its server closes")
		c.Close()
		select {
		case <-done:
			t.Logf("even after the CLIENT fully closed, Close returned only now (%v)", time.Since(t0))
		case <-time.After(3 * time.Second):
			t.Logf("Close still blocked 3 s after the client fully closed too")
		}
	}
}

func r4Dial(t testing.TB, proxy, target string) (net.Conn, error) {
	host, ps, _ := net.SplitHostPort(target)
	var port int
	fmt.Sscan(ps, &port)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return socks.Dial(ctx, nil, proxy, host, port)
}

// r4Engine is a SOCKS5 engine that ignores the target and connects to to.
func r4Engine(t *testing.T, ln net.Listener, to string) {
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				cc, _, err := socks.Accept(c)
				if err != nil {
					return
				}
				up, err := net.Dial("tcp", to)
				if err != nil {
					_ = socks.Reply(cc, socks.RepHostUnreachable)
					return
				}
				defer up.Close()
				_ = socks.Reply(cc, socks.RepOK)
				go func() { io.Copy(up, cc); up.(*net.TCPConn).CloseWrite() }()
				io.Copy(cc, up)
			}()
		}
	}()
}

// The DPI resets direct and the first engine; the engine that would work
// (ciadpi) is restarting for a moment. The destination is parked for DeadTTL:
// once ciadpi is back, the site still does not open.
func TestRegressEngineRestartParksSite(t *testing.T) {
	resetter := rawServer(t, func(c net.Conn) { _, _ = readRecord(c); c.(*net.TCPConn).SetLinger(0) })
	good := echoTLS(t)
	lnA, _ := net.Listen("tcp", "127.0.0.1:0")
	r4Engine(t, lnA, resetter) // "tlsrec": reaches the server, reset
	lnB, _ := net.Listen("tcp", "127.0.0.1:0")
	bAddr := lnB.Addr().String()
	lnB.Close() // "ciadpi" down
	o, addr, evs := obsFor(t, resetter, func(o *Options) {
		o.Engines = func() []Engine {
			return []Engine{{Name: "tlsrec", Addr: lnA.Addr().String()}, {Name: "ciadpi", Addr: bAddr}}
		}
		o.Hedge = 200 * time.Millisecond
		o.DeadTTL = 10 * time.Minute
	})
	try := func() (int, error) {
		c, err := r4Dial(t, addr, resetter)
		if err != nil {
			return 0, err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		c.Write(r4Hello("blocked.test", 600))
		b := make([]byte, 16)
		return c.Read(b)
	}
	n, err := try()
	t.Logf("flow 1 (ciadpi down): %d bytes, %v, dead=%d", n, err, o.DeadLen())
	// ciadpi comes back
	lnB2, err := net.Listen("tcp", bAddr)
	if err != nil {
		t.Skip("could not rebind", err)
	}
	r4Engine(t, lnB2, good)
	for i := 2; i <= 4; i++ {
		n, err = try()
		var ev string
		select {
		case e := <-evs:
			ev = string(e.Outcome) + " " + e.Engine
		case <-time.After(200 * time.Millisecond):
			ev = "none"
		}
		t.Logf("flow %d (ciadpi up): %d bytes, %v, event %s, dead=%d", i, n, err, ev, o.DeadLen())
	}
	if n == 0 {
		t.Errorf("site stays unopened for DeadTTL although an engine that opens it is up again")
	}
}

// A line that lost the ClientHello several times brings the answer late. The
// engines have started long before, so waiting for it takes nothing from them.
func TestALateAnswerIsWaitedFor(t *testing.T) {
	srv := rawServer(t, func(c net.Conn) {
		if _, err := readRecord(c); err != nil {
			return
		}
		time.Sleep(600 * time.Millisecond)
		_, _ = c.Write(r4ServerHello)
		_, _ = io.Copy(io.Discard, c)
	})
	_, addr, _ := obsFor(t, srv, func(o *Options) { o.FirstByte = 400 * time.Millisecond })
	c, err := r4Dial(t, addr, srv)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = c.Write(r4Hello("slow.test", 600))
	if _, err := readRecord(c); err != nil {
		t.Fatalf("given up before the server's answer: %v", err)
	}
}

// On a slow line an engine's answer comes first. A fatal alert there is about
// what the engine made of the ClientHello (some servers take none that is
// split): it must not end a connection the real path is about to open, nor send
// it on through the tunnel. Where the real path stays silent the alert is passed
// on: that event is what has the daemon look at the site. After a warning the
// handshake goes on, so nothing waits.
func TestAnEnginesAlertWaitsForTheRealPath(t *testing.T) {
	split, err := fakenet.NewSplitEngine()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(split.Close)
	fatal := []byte{0x15, 3, 3, 0, 2, 2, 50}
	warning := append([]byte{0x15, 3, 3, 0, 2, 1, 112}, r4ServerHello...)
	for _, tc := range []struct {
		name         string
		split, whole []byte // the server's answer to a ClientHello in pieces, and to a whole one
		firstByte    time.Duration
		want         []byte
		outcome      Outcome
		engine       string
	}{
		{"the real path is slow", fatal, r4ServerHello, 2 * time.Second, r4ServerHello, Direct, ""},
		{"the real path is silent", fatal, nil, 500 * time.Millisecond, fatal, Fallback, "split"},
		{"a warning", warning, nil, 2 * time.Second, warning, Fallback, "split"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := rawServer(t, func(c net.Conn) {
				if n, _ := c.Read(make([]byte, 4096)); n == 1 {
					_, _ = c.Write(tc.split)
				} else if tc.whole != nil {
					time.Sleep(400 * time.Millisecond)
					_, _ = c.Write(tc.whole)
				}
				_, _ = io.Copy(io.Discard, c)
			})
			tunnel, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			r4Engine(t, tunnel, echoTLS(t))
			_, addr, evs := obsFor(t, srv, func(o *Options) {
				o.FirstByte = tc.firstByte
				o.EscalateOnSilence = false // the default
				o.Engines = func() []Engine {
					return []Engine{{Name: "split", Addr: split.Addr()}, {Name: "warp", Addr: tunnel.Addr().String(), Tunnel: true}}
				}
			})
			c, err := r4Dial(t, addr, srv)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = c.Write(r4Hello("slow.test", 600))
			b := make([]byte, len(tc.want))
			if n, err := io.ReadFull(c, b); err != nil || !bytes.Equal(b, tc.want) {
				t.Fatalf("the program got % x, %v", b[:n], err)
			}
			if e := <-evs; e.Outcome != tc.outcome || e.Engine != tc.engine {
				t.Fatalf("event %+v", e)
			}
		})
	}
}
