package netx

import (
	"context"
	"errors"
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// While our TUN is up a socket without a pin goes into it, comes back to the
// observer and is dialled again, without end. The moment that happened was the
// default route going away (a hotspot that drops) with the TUN still there.
func TestNoUnpinnedDialWhileOurTunIsUp(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("elsewhere the capture leaves the service's processes alone by name")
	}
	oldUp, oldPhys := ownTunUp, lastPhysical()
	noRoute := errors.New("no default route")
	t.Cleanup(func() {
		ownTunUp = oldUp
		phys.Lock()
		phys.v = oldPhys
		phys.Unlock()
		InvalidatePhysical()
	})
	ownTunUp = func() bool { return true }
	dial := func(last Iface) error {
		phys.Lock()
		phys.v, phys.at = last, time.Time{}
		phys.Unlock()
		lastRoute.Lock()
		lastRoute.at, lastRoute.gen, lastRoute.iface, lastRoute.err = time.Now(), RouteGen(), "", noRoute
		lastRoute.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		c, err := (&Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", "192.0.2.1:443")
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := dial(Iface{}); !errors.Is(err, noRoute) {
		t.Errorf("no interface known: %v, want the dial refused", err)
	}
	// An interface with no way to the internet stands in for the one that has
	// just lost it.
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	if err := dial(Iface{Name: lo.Name, Index: lo.Index}); !errors.Is(err, syscall.ENETUNREACH) {
		t.Errorf("pinned to an interface without a route: %v, want ENETUNREACH", err)
	}
}
