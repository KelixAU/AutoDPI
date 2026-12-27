//go:build !windows

package update

import (
	"os"
	"testing"
)

// The app thrown into the Trash while an update is still being confirmed is
// the user's doing, not a move that went wrong: the copy of the version before,
// kept for a rollback, must not appear in its place, neither at the
// next look nor when the update is confirmed.
func TestAnAppThrownAwayDuringAnUpdateStaysAway(t *testing.T) {
	r := newRig(t)
	var s State
	must(t, Swap(r.p, r.stageVersion(t, "B"), "A", &s))
	_, a, s := r.reboot(t)
	if a != Confirm {
		t.Fatalf("B's start: %v", a)
	}
	must(t, os.RemoveAll(AppPath))
	Heal(r.p, &s)
	if got := r.app(); got != "<missing>" {
		t.Fatalf("the look every half minute put app %s back", got)
	}
	if _, _, s = r.reboot(t); r.app() != "<missing>" {
		t.Fatalf("a restart of the service put app %s back", r.app())
	}
	must(t, Commit(r.p, &s))
	if got := r.app(); got != "<missing>" {
		t.Fatalf("confirming the update put app %s back", got)
	}
}
