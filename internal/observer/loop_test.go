package observer

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/fakenet"
)

// An engine whose connections go into the TUN hands them back to the observer.
// A site listed for it has no other limit (a listed name's first attempt never
// counts against MaxRacing): one connection became thousands within seconds.
func TestAConnectionThatComesBackIsNotCarriedOn(t *testing.T) {
	var back []Engine
	r, censor := newRig(t, fakenet.Reset, func(o *Options) {
		o.Engines = func() []Engine { return back }
		o.Listed = listedFor("back", "blocked.test")
	})
	back = []Engine{{Name: "back", Addr: r.addr}} // what it connects to is what the TUN makes of it
	if _, err := r.fetch(censor.Addr(), "blocked.test"); err == nil {
		t.Fatal("opened: the rig does not loop")
	}
	time.Sleep(300 * time.Millisecond)
	if n := r.obs.Stats().Conns; n != 2 {
		t.Errorf("one connection was carried %d times, want 2 (itself, and once back)", n)
	}
	r.obs.mu.Lock()
	defer r.obs.mu.Unlock()
	if len(r.obs.sent) != 0 {
		t.Errorf("%d ClientHellos are still noted as sent", len(r.obs.sent))
	}
}

// A scanner (nmap, testssl.sh) sends every server the very same ClientHello,
// to many at once. None of that has come back from anywhere.
func TestTheSameHelloToAnotherServerIsNotALoop(t *testing.T) {
	hello := captureHello(&tls.Config{ServerName: "scanned.test", InsecureSkipVerify: true})
	slow := silentListener(t).Addr().String()
	quick := rawServer(t, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 4096))
		_, _ = c.Write(rec(0x16, []byte{2, 0, 0, 0}))
	})
	_, addr, _ := obsFor(t, slow, func(o *Options) {
		_, ps, _ := net.SplitHostPort(quick)
		port, _ := net.LookupPort("tcp", ps)
		o.Ports = append(o.Ports, port)
	})
	first := socksConn(t, addr, slow)
	defer first.Close()
	first.Write(hello)
	time.Sleep(200 * time.Millisecond) // sent, and waiting for the slow server
	second := socksConn(t, addr, quick)
	defer second.Close()
	second.Write(hello)
	_ = second.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(second, make([]byte, 9)); err != nil {
		t.Fatalf("closed because the same ClientHello was on its way to another server: %v", err)
	}
}
