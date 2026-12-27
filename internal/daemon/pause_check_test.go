//go:build !windows

package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/ipc"
	"github.com/Shuushi0/AutoDPI/internal/netid"
)

// So is a line that is given up for another one: the check of the old line held
// everything up for up to a minute, and what had been opened on the new one by
// then was cut.
func TestMovingEndsACheckUnderWay(t *testing.T) {
	d, f := rig(t, Options{})
	engage(t, d, f)
	started := make(chan struct{})
	d.sys.healthy = func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}
	d.lastHealth, d.lastProbe = time.Time{}, time.Time{}
	done := make(chan struct{})
	go func() { d.reconcile(context.Background()); close(done) }()
	<-started
	d.onNetChange(netid.Info{Key: "asn:15897", Online: true}, netid.Info{Key: "asn:3", Online: true})
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the check of the old network went on")
	}
	// Nor does one begin before the pass that sees the move.
	cctx, end := d.checkContext(context.Background())
	if cctx.Err() == nil {
		t.Error("another check of the old network began")
	}
	end()
	// And while the new line is asked before the capture is built for it,
	// which takes its time on one that does not answer, nothing is "active".
	d.stopSingBox()
	shown := ""
	d.sys.healthy = func(context.Context) error {
		d.mu.Lock()
		defer d.mu.Unlock()
		shown = d.state
		return nil
	}
	pass(t, d)
	if shown != StateStarting {
		t.Errorf("shown as %q without a capture", shown)
	}
}

// Pause is pressed when nothing answers, which is when a health check takes
// longest. It used to wait for the check: the network came back up to 40 s
// later.
func TestPauseEndsACheckUnderWay(t *testing.T) {
	for _, engaged := range []bool{true, false} {
		d, f := rig(t, Options{})
		if engaged {
			engage(t, d, f)
		}
		started := make(chan struct{})
		d.sys.healthy = func(ctx context.Context) error {
			close(started)
			<-ctx.Done()
			return ctx.Err()
		}
		d.lastHealth, d.lastProbe, d.verified = time.Time{}, time.Time{}, false
		done := make(chan struct{})
		go func() { d.reconcile(context.Background()); close(done) }()
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("no check ran")
		}
		if _, err := d.reply(context.Background(), ipc.Request{Cmd: "pause"}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the check went on after the pause")
		}
		if d.badChecks != 0 || d.standbyFails != 0 {
			t.Errorf("a check the pause ended counts as a failed one: %d, %d", d.badChecks, d.standbyFails)
		}
		pass(t, d)
		wantState(t, d, StatePaused)
		if d.running() {
			t.Error("still capturing")
		}
	}
}
