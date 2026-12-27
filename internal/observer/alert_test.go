package observer

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/fakenet"
	"github.com/Shuushi0/AutoDPI/internal/socks"
)

// alertEngine is an engine whose server refuses every ClientHello with a fatal
// alert, as some do one that is split.
func alertEngine(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				cc, _, err := socks.Accept(c)
				if err != nil || socks.Reply(cc, socks.RepOK) != nil {
					return
				}
				_ = cc.SetReadDeadline(time.Now().Add(3 * time.Second))
				if _, err := cc.Read(make([]byte, 4096)); err != nil {
					return
				}
				_, _ = cc.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})
				_, _ = io.Copy(io.Discard, cc)
			}()
		}
	}()
	return ln.Addr().String()
}

// A listed name whose own engine brings back an alert goes to the next engine;
// with no better answer the client gets the alert, not a closed connection.
func TestListedAlertAsksTheOtherEngines(t *testing.T) {
	r, censor := newRig(t, fakenet.Reset, func(o *Options) {
		o.Listed = listedFor("alert", "blocked.test")
		o.Hedge = 5 * time.Second
	})
	split, alert := r.engine.Addr(), alertEngine(t)
	r.obs.opt.Engines = func() []Engine { return []Engine{{Name: "alert", Addr: alert}, {Name: "split", Addr: split}} }
	if _, err := r.fetch(censor.Addr(), "blocked.test"); err != nil {
		t.Fatalf("the engine that opens it was not asked: %v", err)
	}
	// The event says that the listed engine failed: only then does the entry
	// get another look at once (daemon.askRelook).
	if e := <-r.events; e.Outcome != Fallback || e.Engine != "split" || !strings.Contains(e.Results["alert"], "TLS alert") {
		t.Fatalf("event %+v, want the engine that opened it and the alert of the listed one", e)
	}

	r.obs.opt.Engines = func() []Engine { return []Engine{{Name: "alert", Addr: alert}, {Name: "alert2", Addr: alert}} }
	_, err := r.fetch(censor.Addr(), "blocked.test")
	if err == nil || err.Error() != "remote error: tls: handshake failure" {
		t.Fatalf("got %v, want the server's alert", err)
	}
	if s := r.obs.Stats(); s.Listed != 1 {
		t.Fatalf("%+v: the alert passed on must be the listed engine's own", s)
	}
}

// So does a name that is not listed when its real path is only silent.
func TestAlertOnASilentPathAsksTheOtherEngines(t *testing.T) {
	r, censor := newRig(t, fakenet.Drop, func(o *Options) { o.Hedge = 50 * time.Millisecond })
	split, alert := r.engine.Addr(), alertEngine(t)
	r.obs.opt.Engines = func() []Engine { return []Engine{{Name: "alert", Addr: alert}, {Name: "split", Addr: split}} }
	if _, err := r.fetch(censor.Addr(), "blocked.test"); err != nil {
		t.Fatalf("the engine that opens it was not asked: %v", err)
	}
	if e := <-r.events; e.Outcome != Fallback || e.Engine != "split" {
		t.Fatalf("event %+v, want the engine that opened it", e)
	}
}

// But it is not moved to somebody else's tunnel, also not when a decoy engine
// is refused in the same way.
func TestAlertsOnASilentPathKeepOffTheTunnel(t *testing.T) {
	r, censor := newRig(t, fakenet.Drop, func(o *Options) {
		o.Hedge, o.FirstByte = 50*time.Millisecond, 300*time.Millisecond
	})
	split, alert := r.engine.Addr(), alertEngine(t)
	r.obs.opt.Engines = func() []Engine {
		return []Engine{{Name: "alert", Addr: alert}, {Name: "decoy", Addr: alert, Decoy: true}, {Name: "warp", Addr: split, Tunnel: true}}
	}
	if _, err := r.fetch(censor.Addr(), "blocked.test"); err == nil || err.Error() != "remote error: tls: handshake failure" {
		t.Fatalf("got %v, want the server's alert", err)
	}
	if e := <-r.events; e.Results["warp"] != "" {
		t.Fatalf("event %+v: the tunnel was used", e)
	}
}
