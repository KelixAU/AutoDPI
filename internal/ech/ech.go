// Package ech is AutoDPI's Encrypted Client Hello engine.
//
// It speaks SOCKS5 to sing-box, which routes TCP 443 here when the engine is
// switched on. For each connection it asks a DoH resolver for the destination's
// HTTPS record:
//
//   - if the site publishes an ECH key, it terminates TLS locally with a
//     certificate from a local CA and reconnects upstream with ECH required, so
//     the name is encrypted on the wire;
//   - if it does not, the connection is tunnelled untouched, byte for byte, and
//     no certificate is involved.
//
// That second half is what makes it safe to route ordinary traffic here: push,
// captive portals, pinned apps and anything else without an ECH key never see
// the CA. Only the hosts that gain something are inspected.
package ech

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Options configures the engine.
type Options struct {
	Dir    string   // where the CA lives, usually <support>/ech
	DoH    []string // DoH resolvers, in order; the first that answers wins
	Log    *slog.Logger
	Listen string // 127.0.0.1:port; empty picks a free port
	// Dial opens the engine's own outgoing connections. It has to be one
	// that leaves by the physical interface: inside the capture, an
	// unpinned connection comes back into this engine and one connection
	// becomes thousands (see netx.Dialer).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Server is the running engine.
type Server struct {
	opts  Options
	ca    *authority
	ech   *echCache
	ln    net.Listener
	log   *slog.Logger
	dial  func(ctx context.Context, network, addr string) (net.Conn, error)
	httpc *http.Client
	sem   chan struct{} // bounds the connections served at once
	// sessions lets a site's next connection resume instead of paying for a
	// full handshake again.
	sessions tls.ClientSessionCache
	mu       sync.Mutex
	stats    Stats
	seen     map[string]bool // hosts already named in the log at Info
}

// Stats is what the status page can show.
type Stats struct {
	Encrypted int64
	Plain     int64
	Tunnelled int64
}

// New creates the engine, making the CA on first use.
func New(opts Options) (*Server, error) {
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	if opts.Dir == "" {
		return nil, errors.New("ech: no directory for the CA")
	}
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return nil, err
	}
	ca, err := loadOrCreateCA(filepath.Join(opts.Dir, "ca.pem"), filepath.Join(opts.Dir, "ca-key.pem"))
	if err != nil {
		return nil, err
	}
	dial := opts.Dial
	if dial == nil {
		nd := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		dial = nd.DialContext
	}
	return &Server{
		opts:     opts,
		ca:       ca,
		log:      opts.Log,
		ech:      &echCache{entry: map[string]echEntry{}},
		dial:     dial,
		sem:      make(chan struct{}, maxConns),
		sessions: tls.NewLRUClientSessionCache(256),
		httpc: &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{DialContext: dial, ForceAttemptHTTP2: true},
		},
	}, nil
}

// CAPath is the root certificate a user has to trust once.
func (s *Server) CAPath() string { return filepath.Join(s.opts.Dir, "ca.pem") }

// Port is the port the engine listens on.
func (s *Server) Port() int {
	if s.ln == nil {
		return 0
	}
	return s.ln.Addr().(*net.TCPAddr).Port
}

// Stats reports what the engine has done so far.
func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// Start listens and serves in the background until ctx is cancelled. It
// returns once the port is open, so Port() is usable at once.
func (s *Server) Start(ctx context.Context) error {
	addr := s.opts.Listen
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.ln = ln
	s.log.Info("ech engine listening", "addr", ln.Addr().String(), "ca", s.CAPath())
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	go s.accept(ln, ctx)
	return nil
}

func (s *Server) accept(ln net.Listener, ctx context.Context) {
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			s.log.Debug("ech: accept failed", "err", err)
			return
		}
		go s.handle(c)
	}
}

// ---- SOCKS5 ----

// maxConns bounds what the engine serves at once. It is a runaway guard, not
// a budget: every connection to port 443 comes through here, so the bound has
// to sit well above what a busy Mac holds open and well below the 16384 file
// descriptors the service is given (two per connection, see launchd). Past it
// a connection is closed at once: that fails a page, not the machine.
const maxConns = 4096

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		s.log.Warn("ech: too many connections, refusing one")
		return
	}
	host, port, br, err := socksHandshake(c)
	if err != nil {
		return
	}
	addr := net.JoinHostPort(host, fmt.Sprint(port))
	if port != 443 {
		s.tunnel(c, br, nil, addr, host, "port "+fmt.Sprint(port))
		return
	}
	// sing-box hands the destination over as an address, not a name; the name
	// ECH needs is the one in the ClientHello. It is read here, and what was
	// read goes back in front of the connection for whoever gets it next.
	name, pre := host, []byte(nil)
	if net.ParseIP(host) != nil {
		name, pre = peekSNI(c)
	}
	if name == "" || net.ParseIP(name) != nil {
		s.tunnel(c, br, pre, addr, host, "no name in the ClientHello")
		return
	}
	ech := s.echConfig(name)
	if len(ech) == 0 {
		s.tunnel(c, br, pre, addr, name, "no ECH key")
		return
	}
	s.mitm(c, br, pre, addr, name, ech)
}

// socksHandshake reads the SOCKS5 greeting and CONNECT request, answers, and
// returns the destination.
func socksHandshake(c net.Conn) (string, int, *bufio.Reader, error) {
	br := bufio.NewReader(c)
	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil {
		return "", 0, nil, err
	}
	if head[0] != 5 {
		return "", 0, nil, errors.New("socks: not version 5")
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return "", 0, nil, err
	}
	if _, err := c.Write([]byte{5, 0}); err != nil { // no authentication
		return "", 0, nil, err
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return "", 0, nil, err
	}
	if req[0] != 5 || req[1] != 1 { // CONNECT only
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", 0, nil, errors.New("socks: unsupported command")
	}
	var host string
	switch req[3] {
	case 1: // IPv4
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", 0, nil, err
		}
		host = net.IP(b).String()
	case 3: // domain
		l := make([]byte, 1)
		if _, err := io.ReadFull(br, l); err != nil {
			return "", 0, nil, err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(br, b); err != nil {
			return "", 0, nil, err
		}
		host = string(b)
	case 4: // IPv6
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", 0, nil, err
		}
		host = net.IP(b).String()
	default:
		return "", 0, nil, errors.New("socks: bad address type")
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return "", 0, nil, err
	}
	port := int(binary.BigEndian.Uint16(pb))
	// Success, with a placeholder bound address.
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return "", 0, nil, err
	}
	return host, port, br, nil
}

// replay is a connection whose first reads come from r, then from the
// connection itself: what was read to learn the name is not lost.
type replay struct {
	net.Conn
	r io.Reader
}

func (r *replay) Read(p []byte) (int, error) { return r.r.Read(p) }

// peekSNI reads the ClientHello and returns the server name in it, with the
// bytes read so they can be replayed. Empty when the connection does not
// start with a ClientHello, carries no name, or does not answer in time: the
// caller then tunnels it untouched.
func peekSNI(c net.Conn) (string, []byte) {
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer c.SetReadDeadline(time.Time{})
	head := make([]byte, 5)
	n, err := io.ReadFull(c, head)
	if err != nil {
		return "", head[:n] // whatever came: tunnelled with it
	}
	if head[0] != 0x16 || head[1] != 0x03 { // not a TLS handshake record
		return "", head
	}
	size := int(binary.BigEndian.Uint16(head[3:]))
	if size <= 0 || size > 1<<14 {
		return "", head
	}
	body := make([]byte, size)
	m, err := io.ReadFull(c, body)
	if err != nil {
		return "", append(head, body[:m]...)
	}
	return sniFromClientHello(body), append(head, body...)
}

// sniFromClientHello walks a ClientHello to its server_name extension.
func sniFromClientHello(h []byte) string {
	if len(h) < 4 || h[0] != 1 { // ClientHello
		return ""
	}
	i := 4 + 2 + 32 // header, legacy_version, random
	if i >= len(h) {
		return ""
	}
	i += 1 + int(h[i]) // session id
	if i+2 > len(h) {
		return ""
	}
	i += 2 + int(binary.BigEndian.Uint16(h[i:])) // cipher suites
	if i >= len(h) {
		return ""
	}
	i += 1 + int(h[i]) // compression
	if i+2 > len(h) {
		return ""
	}
	end := i + 2 + int(binary.BigEndian.Uint16(h[i:]))
	i += 2
	if end > len(h) {
		end = len(h)
	}
	for i+4 <= end {
		kind := binary.BigEndian.Uint16(h[i:])
		size := int(binary.BigEndian.Uint16(h[i+2:]))
		i += 4
		if i+size > len(h) {
			return ""
		}
		if kind == 0 { // server_name
			d := h[i : i+size]
			if len(d) < 5 || d[2] != 0 {
				return ""
			}
			l := int(binary.BigEndian.Uint16(d[3:]))
			if 5+l > len(d) {
				return ""
			}
			return string(d[5 : 5+l])
		}
		i += size
	}
	return ""
}

// ---- connections ----

// note logs a host's first connection at Info and the rest at Debug: a log
// that stays silent while a page loads is how one tells the rule from
// matching nothing at all.
func (s *Server) note(host, what, why string) {
	s.mu.Lock()
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	first := !s.seen[host]
	s.seen[host] = true
	s.mu.Unlock()
	if why != "" {
		s.log.Debug("ech: "+what, "host", host, "why", why)
	} else {
		s.log.Debug("ech: "+what, "host", host)
	}
	if first {
		if why != "" {
			s.log.Info("ech: "+what, "host", host, "why", why)
		} else {
			s.log.Info("ech: "+what, "host", host)
		}
	}
}

func (s *Server) count(encrypted, plain, tunnelled bool) {
	s.mu.Lock()
	if encrypted {
		s.stats.Encrypted++
	}
	if plain {
		s.stats.Plain++
	}
	if tunnelled {
		s.stats.Tunnelled++
	}
	s.mu.Unlock()
}

// tunnel passes the connection through untouched.
func (s *Server) tunnel(c net.Conn, br *bufio.Reader, pre []byte, addr, host, why string) {
	up, err := s.dial(context.Background(), "tcp", addr)
	if err != nil {
		s.log.Debug("ech: tunnel failed", "host", host, "err", err)
		return
	}
	defer up.Close()
	s.count(false, false, true)
	s.note(host, "tunnelling", why)
	go func() {
		io.Copy(up, io.MultiReader(bytes.NewReader(pre), br)) // the peeked bytes, then the rest
		up.Close()
	}()
	io.Copy(c, up)
}

// mitm terminates the client's TLS with a certificate we minted and speaks TLS
// to the real site with ECH.
func (s *Server) mitm(c net.Conn, br *bufio.Reader, pre []byte, addr, host string, echConfig []byte) {
	leaf, err := s.ca.certFor(host)
	if err != nil {
		s.log.Warn("ech: cannot mint certificate", "host", host, "err", err)
		return
	}
	// The bytes the name was read from go back in front of the handshake.
	cc := &replay{Conn: c, r: io.MultiReader(bytes.NewReader(pre), br)}
	tc := tls.Server(cc, &tls.Config{Certificates: []tls.Certificate{*leaf}, NextProtos: []string{"h2", "http/1.1"}})
	if err := tc.Handshake(); err != nil {
		s.log.Debug("ech: client handshake failed", "host", host, "err", err)
		return
	}
	s.note(host, "inspecting", "")
	if tc.ConnectionState().NegotiatedProtocol == "h2" {
		// serveH2 closes it: the server it hands the connection to does.
		s.serveH2(tc, addr, host, echConfig)
		return
	}
	defer tc.Close()

	// One connection to the site, kept for as long as both ends want it: the
	// browser opens a connection per page and puts many requests on it, and
	// closing the site's end after each one made it pay for a handshake it
	// would not otherwise have made.
	var up net.Conn
	var ur *bufio.Reader
	closeUp := func() {
		if up != nil {
			up.Close()
			up, ur = nil, nil
		}
	}
	defer closeUp()

	cr := bufio.NewReader(tc)
	for {
		req, err := http.ReadRequest(cr)
		if err != nil {
			return
		}
		req.URL.Scheme = "https"
		req.URL.Host = host
		req.RequestURI = ""

		if up == nil {
			var encrypted bool
			up, encrypted, err = s.dialUpstream(addr, host, echConfig)
			if err != nil {
				s.log.Debug("ech: upstream failed", "host", host, "err", err)
				fmt.Fprintf(tc, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				return
			}
			s.count(encrypted, !encrypted, false)
			ur = bufio.NewReader(up)
		}
		if err := req.Write(up); err != nil {
			return
		}
		resp, err := http.ReadResponse(ur, req)
		if err != nil {
			return
		}
		// A proxy cannot see QUIC, so keep the client on TCP.
		resp.Header.Del("Alt-Svc")
		if err := resp.Write(tc); err != nil {
			resp.Body.Close()
			return
		}
		upgrade := resp.StatusCode == 101
		resp.Body.Close()
		if upgrade {
			// WebSocket and the like: from here it is not HTTP any more.
			go func() {
				io.Copy(up, cr)
				up.Close()
			}()
			io.Copy(tc, ur)
			return
		}
		if resp.Close || req.Close {
			closeUp()
			if req.Close {
				return
			}
		}
	}
}

// dialUpstream connects to the site, with ECH when it publishes a key.
func (s *Server) dialUpstream(addr, host string, echConfig []byte) (net.Conn, bool, error) {
	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"},
		ClientSessionCache: s.sessions}
	if len(echConfig) > 0 {
		cfg.EncryptedClientHelloConfigList = echConfig
		cfg.MinVersion = tls.VersionTLS13
	}
	conn, err := s.tlsDial(addr, cfg)
	if err != nil {
		var rej *tls.ECHRejectionError
		if errors.As(err, &rej) && len(rej.RetryConfigList) > 0 {
			cfg.EncryptedClientHelloConfigList = rej.RetryConfigList
			conn, err = s.tlsDial(addr, cfg)
		}
	}
	if err != nil && len(cfg.EncryptedClientHelloConfigList) > 0 {
		// Never lose the page over ECH: fall back to a plain handshake, loudly.
		s.log.Warn("ech: ECH failed, falling back to plaintext", "host", host, "err", err)
		cfg.EncryptedClientHelloConfigList = nil
		cfg.MinVersion = tls.VersionTLS12
		conn, err = s.tlsDial(addr, cfg)
	}
	if err != nil {
		return nil, false, err
	}
	return conn, conn.ConnectionState().ECHAccepted, nil
}

func (s *Server) tlsDial(addr string, cfg *tls.Config) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	raw, err := s.dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c := tls.Client(raw, cfg)
	if err := c.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return c, nil
}

// ---- certificate authority ----

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	mu   sync.Mutex
	leaf map[string]*tls.Certificate
}

func newKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func loadOrCreateCA(certPath, keyPath string) (*authority, error) {
	if certPEM, err := os.ReadFile(certPath); err == nil {
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, err
		}
		cb, _ := pem.Decode(certPEM)
		kb, _ := pem.Decode(keyPEM)
		if cb == nil || kb == nil {
			return nil, errors.New("ech: unreadable CA files")
		}
		cert, err := x509.ParseCertificate(cb.Bytes)
		if err != nil {
			return nil, err
		}
		key, err := x509.ParseECPrivateKey(kb.Bytes)
		if err != nil {
			return nil, err
		}
		return &authority{cert: cert, key: key, leaf: map[string]*tls.Certificate{}}, nil
	}

	key, err := newKey()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "AutoDPI ECH CA", Organization: []string{"AutoDPI"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(5, 0, 0),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := writePEM(certPath, "CERTIFICATE", der); err != nil {
		return nil, err
	}
	if err := writePEM(keyPath, "EC PRIVATE KEY", keyDER); err != nil {
		return nil, err
	}
	return &authority{cert: cert, key: key, leaf: map[string]*tls.Certificate{}}, nil
}

func writePEM(path, kind string, der []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	return pem.Encode(f, &pem.Block{Type: kind, Bytes: der})
}

func (a *authority) certFor(host string) (*tls.Certificate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if c, ok := a.leaf[host]; ok {
		return c, nil
	}
	key, err := newKey()
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	a.leaf[host] = c
	return c, nil
}

// ---- ECH config lookup ----

type echCache struct {
	mu    sync.Mutex
	entry map[string]echEntry
}

type echEntry struct {
	config []byte
	expiry time.Time
}

func (s *Server) echConfig(host string) []byte {
	s.ech.mu.Lock()
	e, ok := s.ech.entry[host]
	s.ech.mu.Unlock()
	if ok && time.Now().Before(e.expiry) {
		return e.config
	}
	cfg, err := s.lookupECH(host)
	if err != nil {
		// One immediate retry: a single dropped query should not cost a site
		// its ECH.
		time.Sleep(150 * time.Millisecond)
		if cfg2, err2 := s.lookupECH(host); err2 == nil {
			cfg, err = cfg2, nil
		}
	}
	ttl := time.Hour
	if err != nil {
		s.log.Debug("ech: lookup failed", "host", host, "err", err)
		ttl = 30 * time.Second
	} else if len(cfg) == 0 {
		ttl = 10 * time.Minute
	}
	s.ech.mu.Lock()
	s.ech.entry[host] = echEntry{config: cfg, expiry: time.Now().Add(ttl)}
	s.ech.mu.Unlock()
	return cfg
}

func (s *Server) lookupECH(host string) ([]byte, error) {
	var firstErr error
	for _, url := range s.opts.DoH {
		if url == "" {
			continue
		}
		raw, err := s.dohQuery(url, host)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		cfg, err := parseECH(raw)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		return cfg, nil
	}
	if firstErr == nil {
		firstErr = errors.New("ech: no DoH resolver configured")
	}
	return nil, firstErr
}

// dohQuery asks a DoH resolver for the host's HTTPS record.
func (s *Server) dohQuery(url, name string) ([]byte, error) {
	var q []byte
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, errors.New("ech: bad name")
		}
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0)
	h := make([]byte, 12)
	binary.BigEndian.PutUint16(h[2:], 0x0100)
	binary.BigEndian.PutUint16(h[4:], 1)
	msg := append(append(h, q...), 0, 65, 0, 1) // type HTTPS (65), class IN

	req, err := http.NewRequest("POST", url, strings.NewReader(string(msg)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := s.httpc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("ech: DoH %s", resp.Status)
	}
	return io.ReadAll(resp.Body)
}

// parseECH pulls the ech value out of a DNS response.
func parseECH(b []byte) ([]byte, error) {
	if len(b) < 12 || b[3]&0x0F != 0 {
		return nil, errors.New("ech: bad DNS response")
	}
	i := skipName(b, 12) + 4
	for n := int(binary.BigEndian.Uint16(b[6:8])); n > 0 && i+10 <= len(b); n-- {
		i = skipName(b, i)
		if i+10 > len(b) {
			break
		}
		rtype := binary.BigEndian.Uint16(b[i:])
		rdlen := int(binary.BigEndian.Uint16(b[i+8:]))
		i += 10
		if i+rdlen > len(b) {
			break
		}
		rdata := b[i : i+rdlen]
		i += rdlen
		if rtype != 65 {
			continue
		}
		j := 2
		for j < len(rdata) && rdata[j] != 0 {
			j += 1 + int(rdata[j])
		}
		for j++; j+4 <= len(rdata); {
			key := binary.BigEndian.Uint16(rdata[j:])
			valen := int(binary.BigEndian.Uint16(rdata[j+2:]))
			j += 4
			if j+valen > len(rdata) {
				break
			}
			if key == 5 {
				return append([]byte(nil), rdata[j:j+valen]...), nil
			}
			j += valen
		}
	}
	return nil, nil
}

func skipName(b []byte, i int) int {
	for i < len(b) {
		l := int(b[i])
		if l == 0 {
			return i + 1
		}
		if l&0xC0 == 0xC0 {
			return i + 2
		}
		i += 1 + l
	}
	return i
}

// dialUpstreamCtx is dialUpstream with a context, for the HTTP/2 path where a
// request can be cancelled while its connection is being made.
func (s *Server) dialUpstreamCtx(ctx context.Context, addr, host string, echConfig []byte) (net.Conn, bool, error) {
	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"},
		ClientSessionCache: s.sessions}
	if len(echConfig) > 0 {
		cfg.EncryptedClientHelloConfigList = echConfig
		cfg.MinVersion = tls.VersionTLS13
	}
	dial := func() (*tls.Conn, error) {
		raw, err := s.dial(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		c := tls.Client(raw, cfg)
		if err := c.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		return c, nil
	}
	conn, err := dial()
	if err != nil {
		var rej *tls.ECHRejectionError
		if errors.As(err, &rej) && len(rej.RetryConfigList) > 0 {
			cfg.EncryptedClientHelloConfigList = rej.RetryConfigList
			conn, err = dial()
		}
	}
	if err != nil && len(cfg.EncryptedClientHelloConfigList) > 0 {
		// Never lose the page over ECH: fall back to a plain handshake, loudly.
		s.log.Warn("ech: ECH failed, falling back to plaintext", "host", host, "err", err)
		cfg.EncryptedClientHelloConfigList = nil
		cfg.MinVersion = tls.VersionTLS12
		conn, err = dial()
	}
	if err != nil {
		return nil, false, err
	}
	return conn, conn.ConnectionState().ECHAccepted, nil
}
