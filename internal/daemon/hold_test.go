//go:build !windows

package daemon

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// With no network at all there is nothing to give the traffic back to, and a
// capture that starts anew when the network returns cuts what the programs
// have just opened on it.
func TestCaptureOutlivesHavingNoNetwork(t *testing.T) {
	d, f := rig(t, Options{})
	attached := false
	d.sys.attached = func() bool { return attached }
	engage(t, d, f)
	f.set(func(f *fakeSys) { f.net.Online, f.iface = false, "" })
	pass(t, d)
	d.offlineSince = time.Now().Add(-time.Hour)
	pass(t, d)
	wantState(t, d, StateOffline)
	if !d.running() {
		t.Fatal("released with no network to give the traffic to")
	}
	f.set(func(f *fakeSys) { f.net.Online, f.iface = true, "en0" })
	pass(t, d)
	wantState(t, d, StateActive)
	if n := f.get().starts; n != 1 {
		t.Fatalf("the capture was started %d times", n)
	}

	// Once its sing-box has died it keeps nothing. And what failed before that
	// outage does not keep it from starting when the network is back.
	f.set(func(f *fakeSys) { f.net.Online, f.iface = false, "" })
	pass(t, d)
	d.mu.Lock()
	d.sbAlive = false
	d.mu.Unlock()
	d.offlineSince = time.Now().Add(-offlineRelease - time.Second)
	pass(t, d)
	if d.running() {
		t.Fatal("a dead capture is held")
	}
	d.failOpens, d.retryAt, d.wentOffline = 5, time.Now().Add(time.Hour), time.Now().Add(-failOpenAfter)
	f.set(func(f *fakeSys) { f.net.Online, f.iface = true, "en0" })
	engage(t, d, f)

	// On a network that has no default route for us, it is released as ever.
	attached = true
	f.set(func(f *fakeSys) { f.net.Online, f.iface = false, "" })
	pass(t, d)
	d.offlineSince = time.Now().Add(-offlineRelease - time.Second)
	pass(t, d)
	if d.running() {
		t.Fatal("kept on a network without a default route")
	}
}

// A stalled line is no reason to cut what is open; resolvers that are blocked
// on a line that works are, and so is a stall that does not end. After a night
// nothing is open: a login page does not wait for the brake.
func TestFailOpenAsksWhetherTheLineIsDead(t *testing.T) {
	down := lineDown{errors.New("DoH: timeout")}
	for _, c := range []struct {
		what     string
		answers  bool
		back     bool // ... and so do the resolvers, by then
		night    bool // the first check after a long time without a network
		err      error
		since    time.Duration
		released bool
	}{
		{"nobody answers", false, false, false, down, failOpenAfter, false},
		{"nobody answers for long", false, false, false, down, deadLineAfter, true},
		{"only the resolvers are blocked", true, false, false, down, failOpenAfter, true},
		{"the stall ends as it is asked", true, true, false, down, failOpenAfter, false},
		{"it is the capture", false, false, false, errors.New("TLS through the capture: reset"), failOpenAfter, true},
		{"a login page in the morning", true, false, true, down, 0, true},
		{"a line that comes up slowly in the morning", true, true, true, down, 0, false},
		{"a dead line in the morning", false, false, true, down, 0, false},
		{"a dead line in the morning, looked at three times", false, false, true, down, 1, true},
	} {
		d, f := rig(t, Options{})
		d.sys.lineAnswers = func(context.Context) bool {
			if c.back {
				f.set(func(f *fakeSys) { f.healthErr = nil })
			}
			return c.answers
		}
		engage(t, d, f)
		f.set(func(f *fakeSys) { f.healthErr = c.err })
		if c.night {
			d.afterOutage(true)
		}
		for range failOpenChecks - 1 {
			if c.night && c.since == 0 {
				break
			}
			pass(t, d)
			d.badSince = time.Now().Add(-c.since)
		}
		pass(t, d)
		if d.running() == c.released {
			t.Errorf("%s: released = %v, want %v", c.what, !d.running(), c.released)
		}
	}
}

// After a drop of the link IPv6's address comes back seconds after IPv4's: no
// reason to build the capture anew, once without it and once with it again.
// IPv6 that stays away is one.
func TestIPv6MayComeBackLate(t *testing.T) {
	d, f := rig(t, Options{})
	f.set(func(f *fakeSys) { f.v6 = true })
	engage(t, d, f)
	v6 := func(on bool) { f.set(func(f *fakeSys) { f.v6 = on }) }
	v6(false)
	for range 4 {
		pass(t, d)
	}
	v6(true)
	pass(t, d)
	if n := f.get().starts; n != 1 {
		t.Fatalf("the capture was started %d times", n)
	}
	v6(false)
	pass(t, d)
	d.v6Since = time.Now().Add(-v6Back)
	pass(t, d)
	if d.running() {
		t.Fatal("IPv6 is gone and still captured")
	}
}

// The first check after a drop often runs before sing-box has seen the network
// again. The next one is not half a minute away.
func TestAFailedCheckIsRepeatedSoon(t *testing.T) {
	d, f := rig(t, Options{})
	engage(t, d, f)
	f.set(func(f *fakeSys) { f.capErr = errors.New("DNS through the capture: server misbehaving") })
	pass(t, d)
	if !d.unstable() {
		t.Fatal("no check failed")
	}
	f.set(func(f *fakeSys) { f.capErr = nil })
	d.lastHealth = time.Now().Add(-verifyEvery)
	d.reconcile(context.Background())
	if d.unstable() {
		t.Fatal("not looked at again")
	}
}

// Right after a wake or a move the first failed check already lets go. A line
// that is only slow (a phone's hotspot with everything on it connecting again,
// 6 s for a resolver's answer) is not a login page.
func TestASlowLineKeepsTheCaptureAfterAWake(t *testing.T) {
	d, f := rig(t, Options{})
	d.sys.lineAnswers = func(context.Context) bool { return true }
	engage(t, d, f)
	// As the real check: the resolvers (6 s), then TLS through the observer (4 s).
	d.sys.healthy = func(ctx context.Context) error {
		left := time.Hour
		if end, ok := ctx.Deadline(); ok {
			left = time.Until(end)
		}
		switch wait := d.checkWait(); {
		case min(wait, left) < 6*time.Second:
			return lineDown{errors.New("DoH (all resolvers): timeout")}
		case min(wait, left-6*time.Second) < 4*time.Second:
			return errors.New(observerSelfTest + ": timeout")
		}
		return nil
	}
	d.afterOutage(true)
	pass(t, d)
	if !d.running() {
		_, why := state(d)
		t.Fatal("released: ", why)
	}
}

// A capture that never passed a check, on a line that passes its own every
// time, has carried nothing: it is given back once it has had neverAfter.
// It was held for failOpenAfter, two minutes without internet on every
// attempt. Not sooner (a start may take a while to pass anything), and not
// when the line stumbled in between: then the capture may only be slow.
func TestACaptureThatNeverPassedIsNotHeldForLong(t *testing.T) {
	capture, self := errors.New("TLS through the capture: timeout"), errors.New(observerSelfTest+": timeout")
	for _, c := range []struct {
		what     string
		started  time.Duration // how long ago
		stumble  bool          // the line's own check fails the second time
		released bool
	}{
		{"the line is well, the capture passes nothing", neverAfter, false, true},
		{"a capture that has only just started", time.Second, false, false},
		{"the line itself stumbled", neverAfter, true, false},
	} {
		d, f := rig(t, Options{})
		f.set(func(f *fakeSys) { f.capErr = capture })
		pass(t, d) // started
		d.sbStarted = time.Now().Add(-c.started)
		for i := range failOpenChecks {
			f.set(func(f *fakeSys) {
				f.healthErr = nil
				if c.stumble && i == 1 {
					f.healthErr = self
				}
			})
			pass(t, d)
		}
		if d.running() == c.released {
			t.Errorf("%s: released = %v, want %v", c.what, !d.running(), c.released)
		}
	}
}

// A firewall that stops sing-box: every attempt costs most of a minute of
// internet, and there was one every sixteen minutes for as long as the computer
// was on. The waits go on growing, the status says what it may be, and a resume
// tries again at once.
func TestABlockedCaptureIsTriedLessAndLess(t *testing.T) {
	d, f := rig(t, Options{})
	f.set(func(f *fakeSys) { f.capErr = errors.New("TLS through the capture: timeout") })
	var waits []time.Duration
	for range 10 {
		d.retryAt = time.Time{}
		pass(t, d) // started
		d.sbStarted = time.Now().Add(-neverAfter)
		for range failOpenChecks {
			pass(t, d)
		}
		if d.running() {
			t.Fatal("not released")
		}
		waits = append(waits, d.retryWait)
	}
	if waits[0] != 30*time.Second || waits[5] != 16*time.Minute || waits[8] != 128*time.Minute || waits[9] != waits[8] {
		t.Fatalf("waits %v", waits)
	}
	if _, why := state(d); !strings.Contains(why, "firewall") {
		t.Fatalf("the status says %q", why)
	}
	d.afresh()
	if !d.retryAt.IsZero() || d.backoff() != 30*time.Second {
		t.Fatal("it does not start over")
	}
}
