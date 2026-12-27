//go:build !windows

package daemon

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/fakenet"
	"github.com/Shuushi0/AutoDPI/internal/netx"
)

// GitHub is blocked by its name and the DoH servers do not answer: the update
// must still be found and fetched, the way a browser on this computer would.
func TestUpdatesReachABlockedGitHub(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "release") }))
	defer srv.Close()
	censor, err := fakenet.NewCensor(srv.Listener.Addr().String(), fakenet.Reset, func(name string) bool { return name == "localhost" })
	if err != nil {
		t.Fatal(err)
	}
	defer censor.Close()
	eng, err := fakenet.NewSplitEngine()
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	d, _ := rig(t, Options{})
	d.dial = &netx.Dialer{Timeout: 5 * time.Second}
	d.doh = &netx.DoH{Client: &http.Client{}, Bases: []string{"http://127.0.0.1:1"}, Attempt: 150 * time.Millisecond}
	ap, err := net.ResolveTCPAddr("tcp", eng.Addr())
	if err != nil {
		t.Fatal(err)
	}
	d.obsPort = ap.Port
	u := newUpdater(d)
	both := u.http.Transport.(elseEngines)
	for _, rt := range []http.RoundTripper{both.direct, both.engines} {
		rt.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	_, port, _ := net.SplitHostPort(censor.Addr())
	req, _ := http.NewRequestWithContext(context.Background(), "GET", "https://localhost:"+port+"/", nil)
	if resp, err := both.direct.RoundTrip(req); err == nil {
		resp.Body.Close()
		t.Fatal("the block does not work: the direct request came through")
	}
	resp, err := u.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); string(b) != "release" {
		t.Fatalf("got %q", b)
	}
}
