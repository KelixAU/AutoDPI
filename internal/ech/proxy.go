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

// serve answers the browser on one connection, HTTP/2 or HTTP/1.1, and blocks
// until the connection ends. It reports whether a handler took the connection
// over (an upgrade): the caller must then leave it open, because the relay
// closes it when it is done.
//
// The browser's side is a real HTTP server (net/http, including its own HTTP/2
// support) and the site's side is a real HTTP client, so keep-alive, streaming,
// request bodies and upgrades are all handled by the standard library rather
// than by hand. Both are shared per site: a browser connection is cheap, and
// the connection to the site behind it is reused.
func (s *Server) serve(tc *tls.Conn, cfg *tls.Config, host string) (takenOver bool) {
	done := make(chan struct{})
	var once sync.Once
	srv := &http.Server{
		Handler:           s.proxy(host),
		TLSConfig:         cfg,
		ReadHeaderTimeout: 20 * time.Second,
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateHijacked {
				takenOver = true
			}
			if st == http.StateClosed || st == http.StateHijacked {
				once.Do(func() { close(done) })
			}
		},
	}
	// The connection is already a *tls.Conn: net/http does the handshake
	// itself, and hands it to its HTTP/2 support when the browser asked for
	// h2. oneConn serves exactly this connection, with no port of its own.
	srv.Serve(&oneConn{c: tc})
	<-done
	return takenOver
}

// proxy forwards to one site, over that site's shared transport.
func (s *Server) proxy(host string) http.Handler {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = host
			pr.Out.Host = host
		},
		Transport:     &hedgedTransport{s: s, host: host, tr: s.transport(host)},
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

// transport is the HTTP client for one site, kept for as long as the site is
// in use. A connection to the site outlives the browser's connection to us,
// so the next page view reuses it instead of paying for another handshake
// with the site, which is what the engine costs.
func (s *Server) transport(host string) *http.Transport {
	s.trMu.Lock()
	defer s.trMu.Unlock()
	if tr, ok := s.trs[host]; ok {
		tr.last = time.Now()
		return tr.tr
	}
	tr := &http.Transport{
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     90 * time.Second,
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			conn, encrypted, err := s.dialUpstreamCtx(ctx, s.address(host), host)
			if err != nil {
				return nil, err
			}
			s.count(encrypted, !encrypted, false)
			return conn, nil
		},
	}
	if s.trs == nil {
		s.trs = map[string]*hostTransport{}
	}
	s.trs[host] = &hostTransport{tr: tr, last: time.Now()}
	if len(s.trs) > maxHosts {
		s.evictLocked()
	}
	return tr
}

// address is the address sing-box last handed over for a site, so the engine
// dials what the capture resolved rather than looking the name up again. A
// site never seen before is dialled by name.
func (s *Server) address(host string) string {
	s.trMu.Lock()
	defer s.trMu.Unlock()
	if a, ok := s.addrs[host]; ok {
		return a
	}
	return net.JoinHostPort(host, "443")
}

func (s *Server) setAddress(host, addr string) {
	s.trMu.Lock()
	defer s.trMu.Unlock()
	if s.addrs == nil {
		s.addrs = map[string]string{}
	}
	s.addrs[host] = addr
}

// evictLocked drops the site that has been idle longest, so a long uptime
// with many sites cannot grow without end. Its pooled connections close with
// it; a site in use simply gets a new one.
func (s *Server) evictLocked() {
	var oldest string
	var when time.Time
	for h, t := range s.trs {
		if oldest == "" || t.last.Before(when) {
			oldest, when = h, t.last
		}
	}
	if oldest != "" {
		s.trs[oldest].tr.CloseIdleConnections()
		delete(s.trs, oldest)
	}
}

// maxHosts bounds how many sites keep a transport (and with it, idle
// connections to the site) at once.
const maxHosts = 512

type hostTransport struct {
	tr   *http.Transport
	last time.Time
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
