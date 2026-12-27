package netx

import (
	"net"
	"testing"
)

func TestInterfaceWithIP(t *testing.T) {
	if got := InterfaceWithIP("127.0.0.1"); got == "" {
		t.Fatal("loopback address not found on any interface")
	}
	if got := InterfaceWithIP("203.0.113.250"); got != "" {
		t.Fatalf("TEST-NET address found on %s", got)
	}
}

func TestForeignRoute(t *testing.T) {
	const table = `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            10.39.8.15         UGScg                 en0
1                  172.19.0.1         UGSc                utun4
2/7                172.19.0.1         UGSc                utun4
10.39.8/24         link#14            UCS                   en0
127                127.0.0.1          UCS                   lo0
`
	if got := foreignRoute(table, "utun4"); got != "" {
		t.Fatalf("our own split routes reported as foreign: %s", got)
	}
	if got := foreignRoute(table, ""); got != "utun4" {
		t.Fatalf("an unknown tunnel's routes must count, got %q", got)
	}
	wg := table + "0/1                10.66.0.1          UGSc                utun7\n"
	if got := foreignRoute(wg, "utun4"); got != "utun7" {
		t.Fatalf("a wg-quick style 0/1 route on another utun must count, got %q", got)
	}
}

func TestSourceAddr(t *testing.T) {
	var addrs []net.Addr
	for _, a := range []string{"fe80::1/64", "169.254.3.4/16", "192.168.100.2/24", "192.168.1.20/24"} {
		ip, n, _ := net.ParseCIDR(a)
		addrs = append(addrs, &net.IPNet{IP: ip, Mask: n.Mask})
	}
	for gw, want := range map[string]string{"192.168.1.1": "192.168.1.20", "192.168.100.1": "192.168.100.2", "": "192.168.100.2"} {
		// Without a gateway the first of two is a guess (BindAddr must not act on it).
		if got, sure := sourceAddr(addrs, net.ParseIP(gw)); got != want || sure != (gw != "") {
			t.Errorf("gateway %q: %s (sure: %v), want %s", gw, got, sure, want)
		}
	}
	if got, sure := sourceAddr(addrs[:3], nil); got != "192.168.100.2" || !sure {
		t.Errorf("the only address: %s, sure: %v", got, sure)
	}
}
