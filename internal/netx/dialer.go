package netx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/singbox"
)

// Dialer opens sockets pinned to the physical interface with IP_BOUND_IF, so
// they leave through the real network even while our TUN (or anyone else's
// 0/1 routes) captures the default path. Loopback destinations are left alone.
//
// On macOS that pin is all that keeps the service's own connections out of the
// capture (see singbox.Build), so while our TUN is up nothing is opened
// without it: one connection that entered the TUN became 6,853 in five
// seconds. With no default route the interface that had it last is used.
type Dialer struct {
	Timeout time.Duration
}

// ownTunUp reports whether an unpinned socket would go into our own TUN. Not
// on Windows, where the capture leaves the service's processes alone by name.
// A variable for the tests.
var ownTunUp = func() bool {
	return runtime.GOOS == "darwin" && InterfaceWithIP(singbox.TunIP) != ""
}

func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	// Like sing-box's connections (singbox.lineKeepAlive). Go's own interval of
	// 15 s would end what is idle after three minutes without the line.
	nd := &net.Dialer{Timeout: d.Timeout, KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: time.Minute, Interval: 75 * time.Second}}
	if !loopback(addr) {
		ifc, err := Physical()
		if err != nil && ownTunUp() {
			if ifc = lastPhysical(); ifc.Index == 0 {
				return nil, fmt.Errorf("no interface to leave by: %w", err)
			}
			err = nil
		}
		if err == nil {
			nd.Control = bindControl(ifc.Index)
		}
	}
	return nd.DialContext(ctx, network, addr)
}

// BindAddr is the address a helper that cannot pin its sockets to an interface
// (ciadpi, which only takes an address, -I) has to send from to go around our
// TUN: a socket bound to the physical interface's address leaves through that
// interface whatever the routes say. An error means that there is none yet and
// it must not run: through the TUN sing-box would open a connection of its
// own, and of ciadpi's tricks only the split TLS record is left (measured:
// discord.com with TLS 1.2 opened 0 of 40 that way and 40 of 40 around it).
func BindAddr() (string, error) {
	p, err := Physical()
	if err != nil {
		if p = lastPhysical(); p.Index == 0 {
			return "", err
		}
	}
	ifc, err := net.InterfaceByIndex(p.Index)
	if err != nil {
		return "", err
	}
	_, gw, rerr := RecentDefaultRoute(CacheTTL(3 * time.Second))
	addrs, _ := ifc.Addrs()
	from, sure := sourceAddr(addrs, net.ParseIP(gw))
	if from == "" {
		return "", errors.New("no IPv4 address on " + p.Name)
	}
	// With the route gone for a moment nothing says which of several it is. A
	// guess read as a new address: ciadpi was started again with it, and what
	// it carried was cut.
	if rerr != nil && !sure {
		return "", rerr
	}
	return from, nil
}

// sourceAddr picks the IPv4 address that shares gw's network, or else the
// first one: a second one may be there only to reach a modem's own page, and
// nothing sent from it gets out. sure: there was no other to pick.
func sourceAddr(addrs []net.Addr, gw net.IP) (from string, sure bool) {
	sure = true
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.To4() == nil || n.IP.IsLinkLocalUnicast() {
			continue
		}
		if n.Contains(gw) {
			return n.IP.String(), true
		}
		if from != "" {
			sure = false
			continue
		}
		from = n.IP.String()
	}
	return from, sure
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// Unroutable reports destinations the observer must never relay to: loopback,
// link-local, multicast and the unspecified address.
func Unroutable(ip netip.Addr) bool {
	ip = ip.Unmap()
	return !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}
