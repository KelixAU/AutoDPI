//go:build !windows

package daemon

import (
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/singbox"
)

// A VPN built on sing-box can use the address our TUN has: without a capture
// of our own running, it must not pass for ours.
func TestOwnTunOnlyWhileThereIsOne(t *testing.T) {
	d, _ := rig(t, Options{})
	if got := d.ownTun(); got != "" {
		t.Fatalf("%q before any capture", got)
	}
	d.sbStop = func() {}
	if got := d.ownTun(); got != singbox.TunIP {
		t.Fatalf("%q with the capture running", got)
	}
	d.stopSingBox()
	if got := d.ownTun(); got != singbox.TunIP {
		t.Fatalf("%q just after it stopped: its TUN may still be listed", got)
	}
	d.sbStopped = time.Now().Add(-time.Minute)
	if got := d.ownTun(); got != "" {
		t.Fatalf("%q a minute later", got)
	}
}
