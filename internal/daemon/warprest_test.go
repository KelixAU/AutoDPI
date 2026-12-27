//go:build !windows

package daemon

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/observer"
	"github.com/Shuushi0/AutoDPI/internal/singbox"
	"github.com/Shuushi0/AutoDPI/internal/store"
	"github.com/Shuushi0/AutoDPI/internal/warp"
)

// restRig is an installed service with WARP as its last engine, connected in
// its proxy mode, and one site listed for it.
func restRig(t *testing.T) (d *Daemon, told, did *[]string) {
	t.Helper()
	told = fakeWarp(t)
	did = fakeWarpService(t)
	_, _ = warp.Run(context.Background(), "", "mode", "proxy")
	*told = nil
	answers, listens := warpAnswers, warpListens
	t.Cleanup(func() { warpAnswers, warpListens = answers, listens })
	// Its proxy listens while it is told to be connected.
	warpAnswers = func(context.Context, int) bool { return warp.Query(context.Background()).Connected }
	warpListens = warpAnswers
	d, _ = rig(t, Options{TestPort: 1, Supervised: true})
	d.cfg.WarpProxyPort, d.cfg.Engines = 40000, []string{"tlsrec", "warp"}
	d.engines = nil
	if err := d.planEngines(); err != nil {
		t.Fatal(err)
	}
	key := d.sys.network().Key
	if _, err := d.st.Touch(key, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.st.Add(key, store.Entry{Domain: "example.org", Engine: "warp", Source: store.SourceManual}); err != nil {
		t.Fatal(err)
	}
	d.applyList()
	d.capUp.Store(true)
	return d, told, did
}

// settle runs a pass and waits for what it began.
func settle(d *Daemon) {
	d.watchWarp(context.Background())
	d.warpMu.Lock()
	d.warpMu.Unlock()
}

func warpEngine(d *Daemon) (observer.Engine, bool) {
	es := d.observerEngines()
	i := slices.IndexFunc(es, func(e observer.Engine) bool { return e.Name == "warp" })
	if i < 0 {
		return observer.Engine{}, false
	}
	return es[i], true
}

// WARP is stopped while nothing uses it, started for what needs it, and
// stopped again a while later.
func TestWarpRunsOnlyWhileItIsNeeded(t *testing.T) {
	d, told, did := restRig(t)
	rules := func() string {
		b, _ := os.ReadFile(singbox.RuleSetPath(d.p.Run, "warp"))
		return string(b)
	}
	settle(d)
	if got := strings.Join(*did, "; "); got != "stop" || strings.Join(*told, "; ") != "disconnect" {
		t.Fatalf("not used: service %q, warp-cli %q", got, *told)
	}
	e, there := warpEngine(d)
	if !there || !e.Resting || d.listedEngine("example.org") != "warp" {
		t.Fatalf("stopped, it is not there to be started (engine %+v, there %v)", e, there)
	}
	if strings.Contains(rules(), "example.org") {
		t.Fatal("sing-box sends a site to a port nobody holds")
	}

	if addr := e.At(context.Background()); addr != "127.0.0.1:40000" {
		t.Fatalf("started, it is at %q", addr)
	}
	if s := d.warpStatus(); !s.Connected || s.Resting || !strings.Contains(rules(), "example.org") {
		t.Fatalf("started: %+v, rules %s", s, rules())
	}
	settle(d)
	if !d.warpUp.Load() {
		t.Fatal("stopped right after it was asked for")
	}

	d.warpUsed.Store(time.Now().Add(-warpRestAfter).UnixNano())
	busy := warp.Busy
	warp.Busy = func(context.Context, int) bool { return true }
	settle(d)
	if !d.warpUp.Load() {
		t.Fatal("stopped under an open connection")
	}
	warp.Busy = busy
	d.warpLook.Store(0)
	settle(d)
	if d.warpUp.Load() || warp.Running() {
		t.Fatal("still running when nothing used it any more")
	}
}

// A WARP somebody uses as a VPN is neither stopped nor connected, and starts
// with the computer again.
func TestWarpAsAVPNIsLeftAlone(t *testing.T) {
	d, told, did := restRig(t)
	_, _ = warp.Run(context.Background(), "", "mode", "warp")
	*told = nil
	settle(d)
	if got := strings.Join(*did, "; "); got != "restore" || len(*told) != 0 {
		t.Fatalf("service %q, warp-cli %q", got, *told)
	}
	if _, there := warpEngine(d); there || d.warpStatus().Managed {
		t.Fatal("it is still an engine")
	}
	// Back in its proxy mode it is one again, also with its app still open.
	_, _ = warp.Run(context.Background(), "", "mode", "proxy")
	warp.AppOpen = func() bool { return true }
	d.warpLook.Store(0)
	settle(d)
	if _, there := warpEngine(d); !there {
		t.Fatal("never an engine again")
	}
}

// The WARP app opened by hand gets its service, and keeps it while it is open.
func TestTheWarpAppGetsItsService(t *testing.T) {
	d, told, _ := restRig(t)
	settle(d)
	*told = nil
	warp.AppOpen = func() bool { return true }
	settle(d)
	if !warp.Running() || len(*told) != 0 {
		t.Fatalf("running %v, warp-cli was told %q", warp.Running(), *told)
	}
	d.warpLook.Store(0)
	settle(d)
	if !warp.Running() {
		t.Fatal("stopped while the app is open")
	}
}

// A name WARP did not open either does not start it again and again.
func TestADeadNameDoesNotKeepWarpAwake(t *testing.T) {
	d, _, _ := restRig(t)
	settle(d)
	e, _ := warpEngine(d)
	if !e.For("dead.example") || e.For("") {
		t.Fatal("a new name does not start it, or no name does")
	}
	dead := func(warp string) {
		d.onUnopened(observer.Event{SNI: "dead.example", Dest: "192.0.2.1:443", Results: map[string]string{"direct": "reset", "warp": warp}})
	}
	// A WARP that was not there says nothing about the site.
	dead("timeout")
	e.At(context.Background())
	dead(observer.ErrNotStarted.Error() + " (12000ms)")
	if !e.For("dead.example") {
		t.Fatal("given up on without having been tried")
	}
	dead("timeout")
	if e.For("dead.example") || !e.For("other.example") {
		t.Fatal("the dead name is tried again, or others are not any more")
	}
}

// Right after boot a WARP that is somebody's VPN does not answer yet. A site
// that needs WARP just then must not end with the VPN taken down.
func TestAVPNThatDoesNotAnswerYetIsNotStopped(t *testing.T) {
	d, told, did := restRig(t)
	_, _ = warp.Run(context.Background(), "", "mode", "warp")
	*told = nil
	run := warp.Run
	warp.Run = func(context.Context, string, ...string) ([]byte, error) { return nil, context.DeadlineExceeded }
	e, _ := warpEngine(d)
	if addr := e.At(context.Background()); addr != "" {
		t.Fatalf("at %q", addr)
	}
	warp.Run = run
	settle(d)
	if len(*told) != 0 || slices.Contains(*did, "stop") {
		t.Fatalf("service %q, warp-cli %q", *did, *told)
	}

	// Nor is one whose service has yet to start kept from starting.
	warp.Running = func() bool { return false }
	d.warpLook.Store(0)
	d.warpUsed.Store(0)
	settle(d)
	if slices.Contains(*did, "stop") {
		t.Fatalf("service %q", *did)
	}
}

// One that does not connect is not left trying, and is passed over for a while.
func TestAWarpThatDoesNotConnectIsPassedOver(t *testing.T) {
	d, _, _ := restRig(t)
	settle(d)
	warpListens = func(context.Context, int) bool { return false }
	e, _ := warpEngine(d)
	if addr := e.At(context.Background()); addr != "" {
		t.Fatalf("at %q", addr)
	}
	if _, there := warpEngine(d); there || warp.Running() {
		t.Fatalf("still offered (%v) or running (%v)", there, warp.Running())
	}
	d.warpLook.Store(0)
	settle(d)
	if _, there := warpEngine(d); !there {
		t.Fatal("never tried again")
	}
}
