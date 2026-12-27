package sni

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// tlsHello is the ClientHello record a crypto/tls client sends.
func tlsHello(t *testing.T, max uint16) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer b.Close()
	go func() {
		_ = tls.Client(a, &tls.Config{ServerName: "site.test", InsecureSkipVerify: true, MaxVersion: max}).Handshake()
		a.Close()
	}()
	_ = b.SetDeadline(time.Now().Add(3 * time.Second))
	return tlsRecord(t, b)
}

func tlsRecord(t *testing.T, c net.Conn) []byte {
	t.Helper()
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(c, body); err != nil {
		t.Fatal(err)
	}
	return append(hdr, body...)
}

// tlsAnswer is the first record the server sends back to ch.
func tlsAnswer(t *testing.T, addr string, ch []byte) []byte {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(ch); err != nil {
		t.Fatal(err)
	}
	return tlsRecord(t, c)
}

func TestSessionIDs(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	ch := tlsHello(t, 0)
	want, ok := SessionID(ch)
	if !ok || len(want) != 32 {
		t.Fatalf("SessionID of a TLS 1.3 ClientHello: %d bytes, ok=%v", len(want), ok)
	}
	sh := tlsAnswer(t, addr, ch)
	got, tls13, ok := ServerSession(sh)
	if !ok || !tls13 || !bytes.Equal(got, want) {
		t.Fatalf("ServerSession of a TLS 1.3 ServerHello: ok=%v tls13=%v echo=%v", ok, tls13, bytes.Equal(got, want))
	}

	// The same ServerHello cut in two records reads the same.
	body := sh[5:]
	split := append([]byte{0x16, 3, 3, 0, 10}, body[:10]...)
	split = append(split, 0x16, 3, 3, byte((len(body)-10)>>8), byte(len(body)-10))
	split = append(split, body[10:]...)
	if got2, tls13, ok := ServerSession(split); !ok || !tls13 || !bytes.Equal(got2, want) {
		t.Fatal("a ServerHello spread over two records was not read")
	}

	// TLS 1.2: read, and not taken for TLS 1.3.
	ch12 := tlsHello(t, tls.VersionTLS12)
	if _, tls13, ok := ServerSession(tlsAnswer(t, addr, ch12)); !ok || tls13 {
		t.Fatalf("ServerSession of a TLS 1.2 ServerHello: ok=%v tls13=%v", ok, tls13)
	}

	// What cannot be read says so.
	for name, b := range map[string][]byte{
		"empty":         nil,
		"cut short":     sh[:30],
		"an alert":      {0x15, 3, 3, 0, 2, 2, 40},
		"a ClientHello": ch,
		"not TLS":       []byte("HTTP/1.1 400 Bad Request\r\n\r\n"),
	} {
		if _, _, ok := ServerSession(b); ok {
			t.Errorf("ServerSession read %s", name)
		}
	}
	for name, b := range map[string][]byte{"empty": nil, "a ServerHello": sh, "cut short": ch[:20]} {
		if _, ok := SessionID(b); ok {
			t.Errorf("SessionID read %s", name)
		}
	}
}
