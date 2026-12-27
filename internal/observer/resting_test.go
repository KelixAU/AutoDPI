package observer

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/fakenet"
)

// An engine that would have to be started is not started beside one that is
// only slow, but at once where every other path has failed, and not at all for
// a name it is not for.
func TestARestingEngineIsStartedLast(t *testing.T) {
	r, censor := newRig(t, fakenet.Reset, func(o *Options) { o.Hedge = 20 * time.Millisecond })
	split := r.engine.Addr()
	var starts atomic.Int32
	warp := Engine{Name: "warp", Tunnel: true, Resting: true,
		Wake: func(context.Context) string { starts.Add(1); return split },
		For:  func(name string) bool { return name == "blocked.test" }}
	slow := Engine{Name: "slow", Wake: func(context.Context) string { time.Sleep(300 * time.Millisecond); return split }}
	r.obs.opt.Engines = func() []Engine { return []Engine{slow, warp} }
	if _, err := r.fetch(censor.Addr(), "blocked.test"); err != nil {
		t.Fatal(err)
	}
	if e := <-r.events; e.Engine != "slow" || starts.Load() != 0 {
		t.Fatalf("opened by %s, %d starts beside an engine that was only slow", e.Engine, starts.Load())
	}

	down := Engine{Name: "down", Addr: "127.0.0.1:1"}
	r.obs.opt.Engines = func() []Engine { return []Engine{down, warp} }
	t0 := time.Now()
	if _, err := r.fetch(censor.Addr(), "blocked.test"); err != nil {
		t.Fatal(err)
	}
	if e := <-r.events; e.Engine != "warp" || time.Since(t0) >= restingAfter {
		t.Fatalf("opened by %s after %s", e.Engine, time.Since(t0))
	}

	warp.For = func(string) bool { return false }
	r.obs.opt.Engines = func() []Engine { return []Engine{down, warp} }
	starts.Store(0)
	if _, err := r.fetch(censor.Addr(), "blocked.test"); err == nil || starts.Load() != 0 {
		t.Fatalf("err %v, %d starts for a name it is not for", err, starts.Load())
	}
}
