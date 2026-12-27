//go:build !windows

package update

import (
	"os"
	"testing"
)

// An install over an unconfirmed update B, after the copy of the last
// confirmed version A went missing from outside. Either a cleaner took that
// copy (B is at the path, and B is what is kept now), or an antivirus took B's
// program and Heal put A back (A is at the path and is kept). A rollback of C
// must name the version it really lands on, and a rollback cut short before
// its record must still mark C as failed at B's start.
func TestARollbackNamesTheVersionThatWasKept(t *testing.T) {
	for _, c := range []struct {
		name, lost, back string
	}{
		{"the kept copy was deleted", "kept", "B"},
		{"the new program was deleted and healed", "program", "A"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			var s State
			must(t, Swap(r.p, r.stageVersion(t, "B"), "A", &s))
			if _, a, s2 := r.reboot(t); a != Confirm {
				t.Fatalf("B's start: %v", a)
			} else {
				s = s2
			}
			if c.lost == "kept" {
				must(t, os.Remove(oldPath(r.p.Installed)))
			} else {
				must(t, os.Remove(r.p.Installed))
				Heal(r.p, &s)
			}
			must(t, Swap(r.p, r.stageVersion(t, "C"), "B", &s))
			cut := LoadState(r.file) // the record as a rollback cut short leaves it
			must(t, Rollback(r.p, &s, "test"))
			if got := r.installed(); got != c.back || s.Last == nil || s.Last.From != got {
				t.Fatalf("rolled back to %s, the record says %+v", got, s.Last)
			}
			if Resume(r.p, r.installed(), &cut); cut.Failed != "C" {
				t.Errorf("a rollback cut short before its record: C is not marked failed at %s's start (%+v)", r.installed(), cut.Pending)
			}
		})
	}
}
