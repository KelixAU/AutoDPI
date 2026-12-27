package netx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/dohtest"
)

// The Wi-Fi is slow, so somebody plugs in the cable: a connection that is still
// being made over the Wi-Fi when the network changes (Reset) works once it is
// up, and everything after it asked over the Wi-Fi.
func TestAConnectionBegunBeforeAResetIsNotUsedAfterIt(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { dohtest.A(w, r, "192.0.2.7") }))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	d := NewDoHServers(&Dialer{}, []string{"127.0.0.1"})
	d.Client.Transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	d.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
	// A name, not an address: the dialer looks for the interface first, finds
	// none, and asks for the TUN. That is where the slow connect waits.
	d.Bases = []string{strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)}

	oldUp, oldPhys := ownTunUp, lastPhysical()
	t.Cleanup(func() {
		ownTunUp = oldUp
		phys.Lock()
		phys.v = oldPhys
		phys.Unlock()
		InvalidatePhysical()
	})
	phys.Lock()
	phys.v = Iface{}
	phys.Unlock()
	lastRoute.Lock()
	lastRoute.at, lastRoute.gen, lastRoute.iface, lastRoute.err = time.Now().Add(time.Hour), RouteGen(), "", errors.New("no default route")
	lastRoute.Unlock()
	dialling, connect := make(chan struct{}, 8), make(chan struct{})
	ownTunUp = func() bool { dialling <- struct{}{}; <-connect; return false }

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	before := make(chan error, 1)
	go func() { _, err := d.LookupIPv4(ctx, "example.com"); before <- err }()
	<-dialling
	d.Reset() // another network
	close(connect)
	err := <-before
	d.mu.Lock()
	n := len(d.conns)
	d.mu.Unlock()
	if n != 0 {
		t.Errorf("%d connections made over the network before are kept (that lookup: %v)", n, err)
	}
	if _, err := d.LookupIPv4(ctx, "example.com"); err != nil {
		t.Errorf("the next lookup: %v", err)
	}
}
