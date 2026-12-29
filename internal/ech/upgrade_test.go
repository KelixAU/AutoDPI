package ech

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// upgradeUpstream is a site that answers one upgrade and then echoes what it
// is sent: what a WebSocket looks like from the proxy's side.
func upgradeUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "no upgrade", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "cannot hijack", http.StatusInternalServerError)
			return
		}
		c, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		go func() {
			defer c.Close()
			// The reader drains what it buffered, then reads the connection.
			io.Copy(c, brw.Reader)
		}()
	}))
	t.Cleanup(srv.Close)
	return srv
}

// inspectRig is an engine that inspects one made-up site and hands its
// connections to upstream: the site's own handshake is not what this tests.
func inspectRig(t *testing.T, upstream string) (*Server, int) {
	t.Helper()
	s, err := New(Options{Dir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	const host = "ech.test"
	// A published ECH key, so the site is inspected rather than tunnelled.
	s.ech.entry[host] = echEntry{config: []byte{0, 1, 0, 0}, expiry: time.Now().Add(time.Hour)}
	s.trs = map[string]*hostTransport{host: {tr: &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", upstream)
		},
	}}}
	s.addrs = map[string]string{host: upstream}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s, s.Port()
}

// dialThrough asks the engine for ech.test:443 the way sing-box does, over
// SOCKS5, and hands back the connection.
func dialThrough(t *testing.T, port int) net.Conn {
	t.Helper()
	const host = "ech.test"
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	req = append(req, 1, 187) // port 443, big-endian
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestUpgradeStaysOpen is the WebSocket case: once the site answers 101 the
// connection belongs to the relay, and the engine must leave it open. It used
// to be closed on the way out of handle, which ended every WebSocket the
// moment it was established (dnscheck.tools reports "an error occurred" and
// its DNSSEC table never leaves "pending", because the page's own socket is
// what carries the results).
func TestUpgradeStaysOpen(t *testing.T) {
	upstream := upgradeUpstream(t)
	s, port := inspectRig(t, strings.TrimPrefix(upstream.URL, "http://"))

	pool := x509.NewCertPool()
	pool.AddCert(s.ca.cert)
	raw := dialThrough(t, port)
	bc := tls.Client(raw, &tls.Config{ServerName: "ech.test", RootCAs: pool, NextProtos: []string{"http/1.1"}})
	if err := bc.Handshake(); err != nil {
		t.Fatalf("handshake with the engine: %v", err)
	}
	fmt.Fprintf(bc, "GET /watch/abc HTTP/1.1\r\nHost: ech.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	br := bufio.NewReader(bc)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("reading the upgrade response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}

	// The connection has to outlive the 101: what the page sends next is a
	// frame, and the site echoes it here.
	if _, err := bc.Write([]byte("ping")); err != nil {
		t.Fatalf("writing after the upgrade: %v", err)
	}
	_ = bc.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 4)
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("the connection ended after the upgrade: %v", err)
	}
	if string(got) != "ping" {
		t.Fatalf("echo = %q, want %q", got, "ping")
	}
}
