//go:build !windows

package daemon

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// While real flows keep going through the capture, the active probe (TLS
// handshakes) runs only every probeEvery; where flows stop and nothing says
// why, it runs every health check, and a failing probe still counts.
func TestTrafficReplacesActiveProbes(t *testing.T) {
	d, f := rig(t, Options{})
	var flows atomic.Int64
	var probes atomic.Int64
	d.sys.flows = flows.Load
	d.sys.healthy = func(context.Context) error {
		probes.Add(1)
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.healthErr
	}

	pass(t, d) // engage (the pre-engage check probes too)
	pass(t, d) // first check verifies the capture: always active
	if !d.verified {
		t.Fatal("capture not verified")
	}
	base := probes.Load()

	for i := 0; i < 5; i++ { // traffic flows: no probing
		flows.Add(3)
		pass(t, d)
	}
	if n := probes.Load() - base; n != 0 {
		t.Fatalf("probed %d times while traffic flowed, want none", n)
	}

	pass(t, d) // idle: nothing new carried, so probe actively again
	if n := probes.Load() - base; n != 1 {
		t.Fatalf("idle pass: %d probes, want 1", n)
	}

	d.lastProbe = time.Now().Add(-probeEvery - time.Second) // traffic, but the last probe is old
	flows.Add(1)
	pass(t, d)
	if n := probes.Load() - base; n != 2 {
		t.Fatalf("after probeEvery with traffic: %d probes, want 2", n)
	}

	// A broken path carries nothing, so failures are seen and counted.
	f.set(func(f *fakeSys) { f.healthErr = errors.New("down") })
	pass(t, d)
	if d.badChecks != 1 {
		t.Fatalf("badChecks=%d after an idle failing probe, want 1", d.badChecks)
	}
}

// With nobody at the computer the line is asked no more often than while it
// is used. A capture that does not answer, an error from sing-box, one flow
// that was not carried, or a line that was slow: each brings the check back at
// once, and a failure counts as it does in use.
func TestAnIdleCaptureIsNotProbed(t *testing.T) {
	d, f := rig(t, Options{})
	var flows, arrived, probes atomic.Int64
	d.sys.flows, d.sys.arrived = flows.Load, arrived.Load
	d.sys.healthy = func(context.Context) error { probes.Add(1); return nil }
	pass(t, d)
	pass(t, d)
	if !d.verified {
		t.Fatal("capture not verified")
	}
	look := func(what string, want int64) {
		t.Helper()
		was := probes.Load()
		pass(t, d)
		if n := probes.Load() - was; n != want {
			t.Errorf("%s: %d probes, want %d", what, n, want)
		}
	}
	for range 5 {
		look("idle", 0)
	}
	d.sbErrs.Add(1)
	look("sing-box printed an error", 1)
	look("idle again", 0)
	arrived.Add(1)
	look("a flow that was not carried", 1)
	look("idle again", 0)

	f.set(func(f *fakeSys) { f.capErr = errors.New("no answer") })
	look("a capture that does not answer", 1)
	if d.badChecks != 1 {
		t.Fatalf("badChecks=%d, want 1", d.badChecks)
	}
	f.set(func(f *fakeSys) { f.capErr = nil })
	look("after a failed check", 1)
	look("a line that was slow", 1)
}
