package ech

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"sync"
	"time"
)

// serveH2 answers a browser that negotiated HTTP/2 with the engine, and blocks
// until the connection ends.
//
// It matters more here than it looks: with HTTP/2 a browser opens one
// connection per site instead of six, and the engine's cost is one handshake
// per connection, so a page load pays it once instead of six times. The
// requests go to the site over one pooled connection, in parallel, the way the
// site would have seen them from the browser itself.
func (s *Server) serveH2(tc *tls.Conn, addr, host string, echConfig []byte) {
	srv := &http.Server{
		Handler: s.proxy(addr, host, echConfig),
		// Both, so the server's own HTTP/2 support (the one inside net/http,
		// no extra dependency) is set up for this connection.
		TLSConfig: &tls.Config{NextProtos: []string{"h2", "http/1.1"}},
		// The connection is already TLS and already handshaked: nothing here
		// may try to read a handshake of its own.
		ReadHeaderTimeout: 20 * time.Second,
		ErrorLog:          nil,
	}
	// The connection has to reach the server as the *tls.Conn it is: that is
	// how net/http knows to hand it to its own HTTP/2 support. The end of it
	// comes back through ConnState instead.
	done := make(chan struct{})
	var once sync.Once
	srv.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateClosed || st == http.StateHijacked {
			once.Do(func() { close(done) })
		}
	}
	srv.Serve(&oneConn{c: tc})
	<-done
}

// proxy forwards to one site. httputil.ReverseProxy does the parts that are
// easy to get wrong by hand: request bodies in both directions, streaming
// responses, trailers, and WebSocket upgrades.
func (s *Server) proxy(addr, host string, echConfig []byte) http.Handler {
	tr := &http.Transport{
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     90 * time.Second,
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			conn, _, err := s.dialUpstreamCtx(ctx, addr, host, echConfig)
			return conn, err
		},
	}
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = host
			pr.Out.Host = host
		},
		Transport:     tr,
		FlushInterval: -1, // stream what comes, do not wait for a buffer to fill
		ModifyResponse: func(resp *http.Response) error {
			// A proxy cannot see QUIC: the browser must not learn the site
			// would rather speak it.
			resp.Header.Del("Alt-Svc")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			s.log.Debug("ech: upstream failed", "host", host, "err", err)
			w.WriteHeader(http.StatusBadGateway)
		},
	}
}

// oneConn is a listener that hands one connection to http.Server and then
// says there are no more, which is how a single connection is served without
// taking over a port.
type oneConn struct {
	c    net.Conn
	done bool
}

func (l *oneConn) Accept() (net.Conn, error) {
	if l.done {
		return nil, io.EOF
	}
	l.done = true
	return l.c, nil
}

func (l *oneConn) Close() error   { return nil }
func (l *oneConn) Addr() net.Addr { return l.c.LocalAddr() }
