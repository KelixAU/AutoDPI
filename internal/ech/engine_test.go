package ech

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// dohAnswer is a DNS answer to query carrying an HTTPS record: ech nil means
// the site publishes no key, which is most of them.
func dohAnswer(query, ech []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	i := 12
	for i < len(query) && query[i] != 0 {
		i += 1 + int(query[i])
	}
	qEnd := i + 1 + 4
	if qEnd > len(query) {
		return nil
	}
	resp := append([]byte(nil), query[:qEnd]...)
	resp[2], resp[3] = 0x81, 0x80 // response, no error
	put16(resp[4:], 1)            // one question
	put16(resp[6:], 0)            // no answers yet
	put16(resp[8:], 0)
	put16(resp[10:], 0)
	if ech == nil {
		return resp
	}
	rdata := []byte{0, 1, 0, 0, 5, byte(len(ech) >> 8), byte(len(ech))} // priority, ".", key 5, the key list
	rdata = append(rdata, ech...)
	resp = append(resp, 0xc0, 0x0c, 0, 65, 0, 1, 0, 0, 0, 60, byte(len(rdata)>>8), byte(len(rdata)))
	resp = append(resp, rdata...)
	put16(resp[6:], 1)
	return resp
}

func put16(b []byte, v uint16) { b[0], b[1] = byte(v>>8), byte(v) }

// echoUpstream is a plain TCP echo: what a connection the engine passes
// through should reach.
func echoUpstream(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

// echoRig is an engine whose connections to a site all go to the echo
// server, with the resolver at doh (empty: the cache is seeded by the test).
func echoRig(t *testing.T, doh []string, upstream string) *Server {
	t.Helper()
	s, err := New(Options{Dir: t.TempDir(), DoH: doh, Log: quietLog(),
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// The test's resolver is on the loopback address; every other
			// address is the echo server standing in for the site.
			if h, _, _ := net.SplitHostPort(addr); h != "127.0.0.1" {
				addr = upstream
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		}})
	if err != nil {
		t.Fatal(err)
	}
	s.trs = map[string]*hostTransport{"ech.test": {tr: &http.Transport{
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", upstream)
		},
	}}}
	s.addrs = map[string]string{"ech.test": upstream}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s
}

// socksThrough asks the engine for host:port the way sing-box does, over
// SOCKS5, and hands back the connection.
func socksThrough(t *testing.T, port int, host string, destPort int) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	req = append(req, byte(destPort>>8), byte(destPort))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestNonTLSOn443IsTunnelled: 443 is not always TLS. An SSH tunnel on 443 to
// a site that publishes an ECH key used to be handed to the engine's TLS
// server, which dropped it; it has to pass through like any other connection
// the engine cannot improve.
func TestNonTLSOn443IsTunnelled(t *testing.T) {
	up := echoUpstream(t)
	s := echoRig(t, nil, up)
	s.ech.entry["ech.test"] = echEntry{config: []byte{0, 1, 0, 0}, expiry: time.Now().Add(time.Hour)}

	c := socksThrough(t, s.Port(), "ech.test", 443)
	msg := []byte("SSH-2.0-OpenSSH_9.8\r\n")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("a connection that is not TLS was not passed through: %v", err)
	}
	if string(got) != string(msg) {
		t.Fatalf("echo = %q, want %q", got, msg)
	}
}

// TestTLSOn443IsInspected: the same site with a real ClientHello is
// inspected, and the browser side answers HTTP/2, which is what Safari asks
// for first.
func TestTLSOn443IsInspected(t *testing.T) {
	up := echoUpstream(t)
	s := echoRig(t, nil, up)
	s.ech.entry["ech.test"] = echEntry{config: []byte{0, 1, 0, 0}, expiry: time.Now().Add(time.Hour)}

	pool := x509.NewCertPool()
	pool.AddCert(s.ca.cert)
	c := socksThrough(t, s.Port(), "ech.test", 443)
	tc := tls.Client(c, &tls.Config{ServerName: "ech.test", RootCAs: pool, NextProtos: []string{"h2", "http/1.1"}})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("handshake with the engine: %v", err)
	}
	if p := tc.ConnectionState().NegotiatedProtocol; p != "h2" {
		t.Fatalf("ALPN = %q, want h2", p)
	}
}

// TestLookupOncePerHost: a page load opens several connections to a host at
// once, and each of them used to ask the resolver for the same key. One
// answer serves them all.
func TestLookupOncePerHost(t *testing.T) {
	var queries atomic.Int64
	doh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries.Add(1)
		time.Sleep(100 * time.Millisecond)
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(dohAnswer(body, nil))
	}))
	defer doh.Close()
	s := echoRig(t, []string{doh.URL}, echoUpstream(t))

	const conns = 6
	var wg sync.WaitGroup
	for range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := socksThrough(t, s.Port(), "ech.test", 443)
			// What the engine waits for is the ClientHello, so send one.
			tc := tls.Client(c, &tls.Config{ServerName: "ech.test", InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
			go func() { _ = tc.Handshake() }()
			time.Sleep(500 * time.Millisecond)
		}()
	}
	wg.Wait()
	if n := queries.Load(); n != 1 {
		t.Fatalf("%d connections to one host made %d DoH queries, want 1", conns, n)
	}
}
