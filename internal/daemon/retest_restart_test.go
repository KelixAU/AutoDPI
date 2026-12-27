//go:build !windows

package daemon

import (
	"context"
	"slices"
	"testing"

	"github.com/Shuushi0/AutoDPI/internal/store"
	"github.com/Shuushi0/AutoDPI/internal/sysdns"
	"github.com/Shuushi0/AutoDPI/internal/verdict"
)

// An engine's process ends and is back within a second while a re-test probes
// one of its sites: the site stays with it.
func TestRetestAcrossAnEnginesRestart(t *testing.T) {
	d, f := rig(t, Options{})
	pass(t, d)
	pass(t, d)
	key := "asn:15897"
	if _, err := d.st.Add(key, store.Entry{Domain: "blocked.example.com", Engine: "ciadpi", Source: store.SourceAuto}); err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeSys) {
		f.checkFn = func(_, _ string) verdict.Verdict {
			d.engineGone()
			return verdict.Verdict{Kind: verdict.Blocked, Engine: "tlsrec",
				Engines: map[string]string{"ciadpi": "reset (3ms): EOF", "tlsrec": "ok (90ms)"}}
		}
	})
	d.retest(context.Background(), key, d.st.List(key)[0])
	if e := d.st.List(key)[0]; e.Engine != "ciadpi" {
		t.Fatalf("moved to %s although ciadpi was only starting again", e.Engine)
	}
}

// The system's resolver is changed while the capture runs: one on the local
// network is asked around the TUN, so it is taken again, and what was set
// meanwhile is what comes back at the end. A public one is left alone.
func TestAChangedResolverIsTakenAgain(t *testing.T) {
	was := dnsLookAgain
	dnsLookAgain = 0
	t.Cleanup(func() { dnsLookAgain = was })
	d, f := rig(t, Options{})
	engage(t, d, f)
	now := func() (l []string) { f.set(func(f *fakeSys) { l = slices.Clone(f.dns["Wi-Fi"]) }); return l }

	f.set(func(f *fakeSys) { f.dns["Wi-Fi"] = []string{"8.8.8.8"} })
	pass(t, d)
	if got := now(); !slices.Equal(got, []string{"8.8.8.8"}) {
		t.Fatalf("a public resolver was replaced: %v", got)
	}
	f.set(func(f *fakeSys) { f.dns["Wi-Fi"] = []string{"10.0.0.53"} })
	pass(t, d)
	if got := now(); !slices.Equal(got, []string{sysdns.Capture}) {
		t.Fatalf("resolver %v while active, want it taken again", got)
	}
	d.releaseDNS()
	if got := now(); !slices.Equal(got, []string{"10.0.0.53"}) {
		t.Fatalf("resolver %v after the release, want what was set last", got)
	}
}
