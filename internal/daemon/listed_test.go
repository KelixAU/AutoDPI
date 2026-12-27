//go:build !windows

package daemon

import (
	"context"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/netid"
	"github.com/Shuushi0/AutoDPI/internal/observer"
	"github.com/Shuushi0/AutoDPI/internal/singbox"
	"github.com/Shuushi0/AutoDPI/internal/store"
	"github.com/Shuushi0/AutoDPI/internal/verdict"
)

const listedNet = "asn:15897"

// listedRig is rig with the network known to the store (the capture touches
// it when it starts) and the candidate queue Run makes.
func listedRig(t *testing.T) (*Daemon, *fakeSys) {
	t.Helper()
	d, f := rig(t, Options{})
	if _, err := d.st.Touch(listedNet, "AS15897"); err != nil {
		t.Fatal(err)
	}
	if d.cands == nil {
		d.cands = make(chan candidate, 8)
	}
	d.capUp.Store(true) // as after startSingBox; tests that engage get it from there
	return d, f
}

// listAdd lists e and publishes the list to the observer, as storeLoop does
// when the store changes.
func listAdd(t *testing.T, d *Daemon, e store.Entry) {
	t.Helper()
	if _, err := d.st.Add(listedNet, e); err != nil {
		t.Fatal(err)
	}
	d.applyList()
}

// The store's list reaches the observer through applyList, for the network
// the machine is on. (The lookup itself: TestListedEntryLookup.)
func TestListedEngineFollowsTheList(t *testing.T) {
	d, _ := listedRig(t)
	if got := d.listedEngine("discord.com"); got != "" {
		t.Fatalf("an empty list answered %q", got)
	}
	listAdd(t, d, store.Entry{Domain: "discord.com", Engine: "ciadpi", Source: store.SourceAuto})
	listAdd(t, d, store.Entry{Domain: "example.org", Source: store.SourceManual}) // no engine: the first
	listAdd(t, d, store.Entry{Domain: "cdn.discord.com", Engine: "tlsrec", Source: store.SourceManual})
	for name, want := range map[string]string{
		"updates.discord.com": "ciadpi",
		"x.cdn.discord.com":   "tlsrec", // the manual entry below the automatic one
		"www.example.org":     "tlsrec",
		"example.net":         "",
	} {
		if got := d.listedEngine(name); got != want {
			t.Errorf("listedEngine(%q) = %q, want %q", name, got, want)
		}
	}
	d.sys.network = func() netid.Info { return netid.Info{Key: "asn:9121", Online: true} }
	d.applyList()
	if got := d.listedEngine("discord.com"); got != "" {
		t.Fatalf("the list of the network left behind still answers: %q", got)
	}
}

// A site the user said to leave alone (direct_domains) is not listed for the
// observer, whatever the list says: sing-box keeps it direct, and a flow of
// its that reaches the observer all the same gets the real path first.
func TestListedEngineLeavesDirectDomainsAlone(t *testing.T) {
	d, _ := listedRig(t)
	d.cfg.DirectDomains = []string{"Updates.Discord.com"}
	listAdd(t, d, store.Entry{Domain: "discord.com", Engine: "ciadpi", Source: store.SourceAuto})
	d.applyList()
	for name, want := range map[string]string{
		"updates.discord.com":   "",
		"x.updates.discord.com": "",
		"discord.com":           "ciadpi",
		"cdn.discord.com":       "ciadpi",
	} {
		if got := d.listedEngine(name); got != want {
			t.Errorf("listedEngine(%q) = %q, want %q", name, got, want)
		}
	}
}

// With ciadpi not running its sites are taken out of the rule-sets and are
// not listed for the observer either: they get the real path and the ladder.
func TestListedEngineLeavesOutAnEngineThatIsDown(t *testing.T) {
	d, _ := listedRig(t)
	listAdd(t, d, store.Entry{Domain: "discord.com", Engine: "ciadpi", Source: store.SourceAuto})
	d.mu.Lock()
	d.ciadpiOut = true
	d.mu.Unlock()
	d.applyList()
	if got := d.listedEngine("discord.com"); got != "" {
		t.Fatalf("listed for an engine that is not running: %q", got)
	}
}

func TestObserverEnginesMarkTheDecoyEngine(t *testing.T) {
	d, _ := rig(t, Options{})
	d.engines = append(d.engines, singbox.Engine{Name: "tlsspoof", Kind: singbox.TLSSpoof, Port: 1083})
	for _, e := range d.observerEngines() {
		if e.Decoy != (e.Name == "tlsspoof") {
			t.Errorf("engine %s: Decoy = %v", e.Name, e.Decoy)
		}
	}
}

func rescued(sni, listed, by string) observer.Event {
	return observer.Event{Time: time.Now(), SNI: sni, Dest: "203.0.113.7:443", Outcome: observer.Fallback,
		Engine: by, Listed: listed, Results: map[string]string{listed: "the server answered the decoy ClientHello (40ms)", by: "ok 80ms"}}
}

// judgeNext runs the candidate the event queued, as candidateLoop would.
func judgeNext(t *testing.T, d *Daemon) {
	t.Helper()
	select {
	case c := <-d.cands:
		d.judge(context.Background(), c)
	default:
		t.Fatal("the event queued nothing to look at")
	}
}

// A connection to a listed site that its engine did not open and another one
// did: the entry is re-tested at once and moves, and a second such connection
// soon after does not test it again.
func TestListedSiteAnotherEngineOpenedIsRetested(t *testing.T) {
	d, f := listedRig(t)
	engage(t, d, f)
	listAdd(t, d, store.Entry{Domain: "discord.com", Host: "discord.com", Engine: "ciadpi", Source: store.SourceAuto})
	f.set(func(f *fakeSys) {
		f.checkFn = func(string, string) verdict.Verdict {
			return verdict.Verdict{Kind: verdict.Blocked, Engine: "tlsrec", Engines: map[string]string{"tlsrec": "ok"}}
		}
	})
	d.onEvent(rescued("updates.discord.com", "ciadpi", "tlsrec"))
	judgeNext(t, d)
	if e, _ := entry(t, d, listedNet, "discord.com"); e.Engine != "tlsrec" {
		t.Fatalf("entry after the look: %+v", e)
	}
	if got := f.get().checks; !slices.Equal(got, []string{"updates.discord.com"}) {
		t.Fatalf("checked %v, want the name that failed, once", got)
	}
	if !journalHas(d, "engine", "discord.com") {
		t.Fatal("the move is not in the journal")
	}
	if journalHas(d, "repaired", "updates.discord.com") || journalHas(d, "listed", "updates.discord.com") {
		t.Fatal("a listed site's connection was journalled as a new block")
	}

	// A connection that was under way with the old engine reports after the
	// move: the entry is no longer what that connection saw, nothing to do.
	d.onEvent(rescued("discord.com", "ciadpi", "tlsrec"))
	judgeNext(t, d)
	if n := len(f.get().checks); n != 1 {
		t.Fatalf("an entry that had already moved was tested again (%d checks)", n)
	}
}

// The re-test finds the listed engine working (that connection failed for a
// reason of its own): the entry stays, and is not tested again for judgeEvery
// whichever of its names fails next. The same name asks at most once a minute.
func TestListedSiteRetestIsPaced(t *testing.T) {
	d, f := listedRig(t)
	engage(t, d, f)
	listAdd(t, d, store.Entry{Domain: "discord.com", Engine: "ciadpi", Source: store.SourceAuto})
	f.set(func(f *fakeSys) {
		f.checkFn = func(string, string) verdict.Verdict {
			return verdict.Verdict{Kind: verdict.Blocked, Engine: "ciadpi", Engines: map[string]string{"tlsrec": "reset", "ciadpi": "ok"}}
		}
	})
	d.onEvent(rescued("a.discord.com", "ciadpi", "tlsrec"))
	judgeNext(t, d)
	d.onEvent(rescued("a.discord.com", "ciadpi", "tlsrec"))
	if len(d.cands) != 0 {
		t.Fatal("the same name queued a second look within a minute")
	}
	d.onEvent(rescued("b.discord.com", "ciadpi", "tlsrec"))
	judgeNext(t, d)
	if got := f.get().checks; !slices.Equal(got, []string{"a.discord.com"}) {
		t.Fatalf("checked %v, want one look at the entry in judgeEvery", got)
	}
	if e, _ := entry(t, d, listedNet, "discord.com"); e.Engine != "ciadpi" {
		t.Fatalf("entry moved off an engine the re-test found working: %+v", e)
	}
}

// Another engine was only faster than the listed one (the hedge): the listed
// engine's result is not in the event, and on a slow line that happens to a
// working engine now and then. Only the third such connection in judgeEvery
// asks for a look.
func TestListedSiteHedgeWinsNeedRepeating(t *testing.T) {
	d, f := listedRig(t)
	engage(t, d, f)
	listAdd(t, d, store.Entry{Domain: "discord.com", Engine: "ciadpi", Source: store.SourceAuto})
	faster := observer.Event{Time: time.Now(), SNI: "discord.com", Dest: "203.0.113.7:443", Outcome: observer.Fallback,
		Engine: "tlsrec", Listed: "ciadpi", Results: map[string]string{"tlsrec": "ok 1300ms"}}
	for i := 1; i < hedgeWins; i++ {
		d.onEvent(faster)
		if len(d.cands) != 0 {
			t.Fatalf("hedge win %d of %d already asked for a look", i, hedgeWins)
		}
	}
	d.onEvent(faster)
	judgeNext(t, d)
	if n := len(f.get().checks); n != 1 {
		t.Fatalf("%d checks after %d hedge wins, want 1", n, hedgeWins)
	}
}

// A listed site nothing opened asks for a look as well: with its engine and
// the next one silent, no other engine was tried and no connection was
// rescued, and the entry would wait for the timed re-test.
func TestListedSiteNothingOpenedIsRetested(t *testing.T) {
	d, f := listedRig(t)
	engage(t, d, f)
	listAdd(t, d, store.Entry{Domain: "discord.com", Engine: "tlsrec", Source: store.SourceAuto})
	f.set(func(f *fakeSys) {
		f.checkFn = func(string, string) verdict.Verdict {
			return verdict.Verdict{Kind: verdict.Blocked, Engine: "ciadpi", Engines: map[string]string{"tlsrec": "reset", "ciadpi": "ok"}}
		}
	})
	d.onUnopened(observer.Event{Time: time.Now(), SNI: "discord.com", Dest: "203.0.113.7:443", Listed: "tlsrec",
		Results: map[string]string{"tlsrec": "EOF (40ms)", "ciadpi": "i/o timeout (6000ms)"}})
	judgeNext(t, d)
	if e, _ := entry(t, d, listedNet, "discord.com"); e.Engine != "ciadpi" {
		t.Fatalf("entry after a connection nothing opened: %+v", e)
	}
	// A name that is not listed asks for nothing.
	d.onUnopened(observer.Event{Time: time.Now(), SNI: "example.org", Dest: "203.0.113.8:443", Results: map[string]string{"direct": "reset"}})
	if len(d.cands) != 0 {
		t.Fatal("an unlisted name nothing opened queued a look")
	}
}

// While the capture restarts, sing-box's engines refuse: a connection that
// was under way fails over to ciadpi and reports it. No look is taken then,
// and a re-test whose probes span a restart is dropped.
func TestListedSiteIsNotRetestedAcrossACaptureRestart(t *testing.T) {
	d, f := listedRig(t)
	engage(t, d, f)
	listAdd(t, d, store.Entry{Domain: "discord.com", Engine: "tlsrec", Source: store.SourceAuto})
	refused := verdict.Verdict{Kind: verdict.Blocked, Engine: "ciadpi", Engines: map[string]string{"tlsrec": "refused (connection refused)", "ciadpi": "ok"}}
	f.set(func(f *fakeSys) { f.checkFn = func(string, string) verdict.Verdict { return refused } })

	// The capture stops under the probes.
	f.set(func(f *fakeSys) {
		f.checkFn = func(string, string) verdict.Verdict { d.stopSingBox(); return refused }
	})
	d.onEvent(rescued("a.discord.com", "tlsrec", "ciadpi"))
	judgeNext(t, d)
	if e, _ := entry(t, d, listedNet, "discord.com"); e.Engine != "tlsrec" {
		t.Fatalf("entry moved by a re-test that spanned a capture stop: %+v", e)
	}
	if n := len(f.get().checks); n != 1 {
		t.Fatalf("%d checks, want the one that was dropped", n)
	}

	// The capture is down: no look at all.
	f.set(func(f *fakeSys) { f.checkFn = func(string, string) verdict.Verdict { return refused } })
	d.onEvent(rescued("b.discord.com", "tlsrec", "ciadpi"))
	if len(d.cands) != 0 {
		judgeNext(t, d)
	}
	if n := len(f.get().checks); n != 1 {
		t.Fatalf("a look was taken with the capture down (%d checks)", n)
	}
	if journalHas(d, "engine", "discord.com") {
		t.Fatal("a move that did not happen is in the journal")
	}
}

func journalHas(d *Daemon, kind, subject string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, j := range d.journal {
		if j.Kind == kind && j.Subject == subject {
			return true
		}
	}
	return false
}

// A manual entry keeps the engine the user gave it. Its connection was opened
// by the other engine all the same; nothing is tested and nothing moves.
func TestListedManualEntryKeepsItsEngine(t *testing.T) {
	d, f := listedRig(t)
	engage(t, d, f)
	listAdd(t, d, store.Entry{Domain: "discord.com", Engine: "ciadpi", Source: store.SourceManual})
	f.set(func(f *fakeSys) {
		f.checkFn = func(string, string) verdict.Verdict {
			return verdict.Verdict{Kind: verdict.Blocked, Engine: "tlsrec", Engines: map[string]string{"tlsrec": "ok"}}
		}
	})
	d.onEvent(rescued("discord.com", "ciadpi", "tlsrec"))
	judgeNext(t, d)
	if e, _ := entry(t, d, listedNet, "discord.com"); e.Engine != "ciadpi" || e.Source != store.SourceManual {
		t.Fatalf("manual entry changed: %+v", e)
	}
	if n := len(f.get().checks); n != 0 {
		t.Fatalf("a manual entry was tested (%d checks)", n)
	}
}

// While the health checks fail every engine looks broken: no look is taken,
// and the wait is not armed, so the entry is looked at once the line is back.
func TestListedSiteIsNotRetestedOnAnUnstableLine(t *testing.T) {
	d, f := listedRig(t)
	engage(t, d, f)
	listAdd(t, d, store.Entry{Domain: "discord.com", Engine: "ciadpi", Source: store.SourceAuto})
	d.mu.Lock()
	d.badAt = time.Now()
	d.mu.Unlock()
	d.onEvent(rescued("discord.com", "ciadpi", "tlsrec"))
	judgeNext(t, d)
	if n := len(f.get().checks); n != 0 {
		t.Fatalf("tested on an unstable line (%d checks)", n)
	}
	d.mu.Lock()
	d.badAt = time.Time{}
	d.mu.Unlock()
	d.onEvent(rescued("cdn.discord.com", "ciadpi", "tlsrec"))
	judgeNext(t, d)
	if n := len(f.get().checks); n != 1 {
		t.Fatalf("not tested once the line was back (%d checks)", n)
	}
}

// An engine that only timed out may be the line: the entry stays until a
// second look, judgeEvery or more later, says the same. A reset moves it at
// once (TestRetestEngineSwitchReachesRuleSets).
func TestRetestHoldsATimeoutForASecondLook(t *testing.T) {
	d, f := listedRig(t)
	engage(t, d, f)
	listAdd(t, d, store.Entry{Domain: "discord.com", Engine: "tlsrec", Source: store.SourceAuto})
	timedOut := func(string, string) verdict.Verdict {
		return verdict.Verdict{Kind: verdict.Blocked, Engine: "ciadpi", Engines: map[string]string{"tlsrec": "timeout (i/o timeout)", "ciadpi": "ok"}}
	}
	look := func() store.Entry {
		t.Helper()
		e, _ := entry(t, d, listedNet, "discord.com")
		d.retest(context.Background(), listedNet, e)
		e, _ = entry(t, d, listedNet, "discord.com")
		return e
	}
	f.set(func(f *fakeSys) { f.checkFn = timedOut })
	if e := look(); e.Engine != "tlsrec" {
		t.Fatalf("moved on the first timeout: %+v", e)
	}
	if e := look(); e.Engine != "tlsrec" {
		t.Fatalf("moved on a second look that came right away: %+v", e)
	}
	if journalHas(d, "engine", "discord.com") {
		t.Fatal("a move that did not happen is in the journal")
	}

	// The engine answers in between: the sighting is forgotten.
	f.set(func(f *fakeSys) {
		f.checkFn = func(string, string) verdict.Verdict {
			return verdict.Verdict{Kind: verdict.Blocked, Engine: "tlsrec", Engines: map[string]string{"tlsrec": "ok"}}
		}
	})
	look()
	d.mu.Lock()
	n := len(d.moveSeen)
	d.mu.Unlock()
	if n != 0 {
		t.Fatalf("the sighting outlived a round in which the engine answered (%d kept)", n)
	}

	// Timed out again; a round in which nothing worked teaches nothing and
	// keeps the sighting; still timed out secondLookAfter later: now it moves.
	f.set(func(f *fakeSys) { f.checkFn = timedOut })
	look()
	f.set(func(f *fakeSys) {
		f.checkFn = func(string, string) verdict.Verdict {
			return verdict.Verdict{Kind: verdict.Unknown, Engines: map[string]string{"tlsrec": "timeout (i/o timeout)", "ciadpi": "timeout (i/o timeout)"}}
		}
	})
	look()
	d.mu.Lock()
	_, kept := d.moveSeen[listedNet+"|discord.com|tlsrec"]
	d.moveSeen[listedNet+"|discord.com|tlsrec"] = time.Now().Add(-secondLookAfter)
	d.mu.Unlock()
	if !kept {
		t.Fatal("a round in which no engine worked wiped the sighting")
	}
	f.set(func(f *fakeSys) { f.checkFn = timedOut })
	if e := look(); e.Engine != "ciadpi" {
		t.Fatalf("not moved on the second look: %+v", e)
	}

	// An engine that refused may only have been restarting: held the same way.
	listAdd(t, d, store.Entry{Domain: "example.org", Engine: "tlsrec", Source: store.SourceAuto})
	f.set(func(f *fakeSys) {
		f.checkFn = func(string, string) verdict.Verdict {
			return verdict.Verdict{Kind: verdict.Blocked, Engine: "ciadpi", Engines: map[string]string{"tlsrec": "refused (connection refused)", "ciadpi": "ok"}}
		}
	})
	e, _ := entry(t, d, listedNet, "example.org")
	d.retest(context.Background(), listedNet, e)
	if e, _ := entry(t, d, listedNet, "example.org"); e.Engine != "tlsrec" {
		t.Fatalf("moved at once on a refusal: %+v", e)
	}
}

// The same when the engine opened the TLS 1.3 handshake and only its TLS 1.2
// one ran out of time (2026-12-18: discord.gg left tlsrec for ciadpi on a
// stalling line seconds after boot, and came back at the next round).
func TestRetestHoldsATLS12TimeoutForASecondLook(t *testing.T) {
	d, f := listedRig(t)
	engage(t, d, f)
	listAdd(t, d, store.Entry{Domain: "discord.gg", Engine: "tlsrec", Source: store.SourceAuto})
	timedOut := func(string, string) verdict.Verdict {
		return verdict.Verdict{Kind: verdict.Blocked, Engine: "ciadpi", Engines: map[string]string{"tlsrec": "tls1.3 only (tls1.2 timeout (i/o timeout))", "ciadpi": "ok"}}
	}
	f.set(func(f *fakeSys) { f.checkFn = timedOut })
	look := func() string {
		t.Helper()
		e, _ := entry(t, d, listedNet, "discord.gg")
		d.retest(context.Background(), listedNet, e)
		e, _ = entry(t, d, listedNet, "discord.gg")
		return e.Engine
	}
	if got := look(); got != "tlsrec" {
		t.Fatalf("moved to %s on one TLS 1.2 timeout", got)
	}
	// A round that did not ask the engine (the site opened without one) lies
	// between: the look after it is a first one again.
	d.mu.Lock()
	d.moveSeen[listedNet+"|discord.gg|tlsrec"] = time.Now().Add(-secondLookAfter)
	d.mu.Unlock()
	f.set(func(f *fakeSys) {
		f.checkFn = func(string, string) verdict.Verdict { return verdict.Verdict{Kind: verdict.Clean} }
	})
	look()
	f.set(func(f *fakeSys) { f.checkFn = timedOut })
	if got := look(); got != "tlsrec" {
		t.Fatalf("moved to %s on one timeout after a round that did not ask the engine", got)
	}
	// A sighting from days ago is not the first of two looks: the stall that
	// left it and this one are two separate ones.
	d.mu.Lock()
	d.moveSeen[listedNet+"|discord.gg|tlsrec"] = time.Now().Add(-72 * time.Hour)
	d.mu.Unlock()
	if got := look(); got != "tlsrec" {
		t.Fatalf("moved to %s on one timeout, days after the last", got)
	}
	// Nor is one that another engine left while the site was on it.
	d.mu.Lock()
	delete(d.moveSeen, listedNet+"|discord.gg|tlsrec")
	d.moveSeen[listedNet+"|discord.gg|tlsspoof"] = time.Now().Add(-secondLookAfter)
	d.mu.Unlock()
	if got := look(); got != "tlsrec" {
		t.Fatalf("moved to %s on tlsrec's first timeout, for a sighting of another engine", got)
	}
	d.mu.Lock()
	d.moveSeen[listedNet+"|discord.gg|tlsrec"] = time.Now().Add(-secondLookAfter)
	d.mu.Unlock()
	if got := look(); got != "ciadpi" {
		t.Fatalf("on %s after the second look, want ciadpi", got)
	}
}

// fastRetest makes the out-of-turn re-test immediate for a test.
func fastRetest(t *testing.T) {
	t.Helper()
	settle, poll, most, cool := retestSettle, retestPoll, retestWaitMax, retestCooldown
	retestSettle, retestPoll, retestWaitMax = 0, 5*time.Millisecond, 2*time.Second
	t.Cleanup(func() { retestSettle, retestPoll, retestWaitMax, retestCooldown = settle, poll, most, cool })
}

func waitChecks(t *testing.T, f *fakeSys, n int) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); len(f.get().checks) < n; {
		if time.Now().After(deadline) {
			t.Fatalf("%d checks after 3s, want %d", len(f.get().checks), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The gateway changes while the provider, and so the list, stays: the list is
// re-tested once the capture is up again, once per attachment.
func TestRetestOutOfTurnWhenTheGatewayChanges(t *testing.T) {
	fastRetest(t)
	d, f := listedRig(t)
	d.retestGap = time.Millisecond
	f.set(func(f *fakeSys) { f.net.Gateway = "192.168.1.1" })
	engage(t, d, f)
	listAdd(t, d, store.Entry{Domain: "discord.com", Engine: "ciadpi", Source: store.SourceAuto})
	f.set(func(f *fakeSys) {
		f.checkFn = func(string, string) verdict.Verdict {
			return verdict.Verdict{Kind: verdict.Blocked, Engine: "tlsrec", Engines: map[string]string{"tlsrec": "ok"}}
		}
	})
	startRetestLoop(t, d)

	d.kickRetest()
	waitChecks(t, f, 1)
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if e, _ := entry(t, d, listedNet, "discord.com"); e.Engine == "tlsrec" {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("entry after the re-test: %+v", e)
		}
	}

	// The same attachment again (a wake, a blip): not re-tested so soon.
	d.kickRetest()
	time.Sleep(100 * time.Millisecond)
	if n := len(f.get().checks); n != 1 {
		t.Fatalf("the same attachment was re-tested again (%d checks)", n)
	}

	// Another gateway, same provider and list.
	f.set(func(f *fakeSys) { f.net.Gateway = "10.167.193.79" })
	d.kickRetest()
	waitChecks(t, f, 2)
}

// startRetestLoop runs the re-test loop for the test.
func startRetestLoop(t *testing.T, d *Daemon) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); d.retestLoop(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
}

// A re-test out of turn waits for the capture, however long that takes: a
// network change with the capture held off (a login page, another tunnel) is
// still re-tested when it comes up.
func TestRetestOutOfTurnWaitsForTheCapture(t *testing.T) {
	fastRetest(t)
	retestWaitMax = 30 * time.Millisecond // the slower polling is reached too
	d, f := listedRig(t)
	d.capUp.Store(false)
	d.retestGap = time.Millisecond
	listAdd(t, d, store.Entry{Domain: "discord.com", Engine: "ciadpi", Source: store.SourceAuto})
	startRetestLoop(t, d)

	d.kickRetest() // the capture is not up
	time.Sleep(200 * time.Millisecond)
	if n := len(f.get().checks); n != 0 {
		t.Fatalf("re-tested without a capture (%d checks)", n)
	}
	engage(t, d, f)
	waitChecks(t, f, 1)
}

// ... and for its checks to pass.
func TestRetestOutOfTurnWaitsForPassingChecks(t *testing.T) {
	fastRetest(t)
	d, f := listedRig(t)
	d.retestGap = time.Millisecond
	listAdd(t, d, store.Entry{Domain: "discord.com", Engine: "ciadpi", Source: store.SourceAuto})
	engage(t, d, f)
	d.mu.Lock()
	d.badAt = time.Now() // up, but its checks fail
	d.mu.Unlock()
	startRetestLoop(t, d)
	d.kickRetest()
	time.Sleep(200 * time.Millisecond)
	if n := len(f.get().checks); n != 0 {
		t.Fatalf("re-tested while the checks fail (%d checks)", n)
	}
	d.mu.Lock()
	d.badAt = time.Time{}
	d.mu.Unlock()
	waitChecks(t, f, 1)
}

// A re-test that was cut short (the network changed under it) has not tested
// the list: coming back to that network re-tests it, cooldown or not.
func TestRetestCutShortIsNotCountedAsDone(t *testing.T) {
	fastRetest(t)
	d, f := listedRig(t)
	d.retestGap = time.Millisecond
	engage(t, d, f)
	for _, dom := range []string{"a-example.com", "b-example.net", "c-example.org"} {
		listAdd(t, d, store.Entry{Domain: dom, Engine: "tlsrec", Source: store.SourceAuto})
	}
	var cut atomic.Bool
	f.set(func(f *fakeSys) {
		f.checkFn = func(key, host string) verdict.Verdict {
			if cut.CompareAndSwap(false, true) {
				f.mu.Lock()
				f.net.Key = "asn:9121" // the machine moves during the first probe
				f.mu.Unlock()
			}
			return verdict.Verdict{Kind: verdict.Unknown}
		}
	})
	startRetestLoop(t, d)
	d.kickRetest()
	waitChecks(t, f, 1)
	time.Sleep(50 * time.Millisecond)
	if n := len(f.get().checks); n != 1 {
		t.Fatalf("kept probing after the network changed (%d checks)", n)
	}
	f.set(func(f *fakeSys) { f.net.Key = listedNet }) // and comes back
	d.kickRetest()
	waitChecks(t, f, 4)
}

// Two routers of one provider with the same gateway address (every iPhone
// hotspot has the same one) are two attachments.
func TestRetestOutOfTurnTellsRoutersApart(t *testing.T) {
	fastRetest(t)
	d, f := listedRig(t)
	d.retestGap = time.Millisecond
	f.set(func(f *fakeSys) { f.net.Gateway, f.net.GatewayKey = "172.20.10.1", "gw:aaaa" })
	engage(t, d, f)
	listAdd(t, d, store.Entry{Domain: "discord.com", Engine: "ciadpi", Source: store.SourceAuto})
	startRetestLoop(t, d)
	d.kickRetest()
	waitChecks(t, f, 1)
	f.set(func(f *fakeSys) { f.net.GatewayKey = "gw:bbbb" })
	d.kickRetest()
	waitChecks(t, f, 2)
	// Seen without its hardware address it has another key every time.
	f.set(func(f *fakeSys) { f.net.GatewayKey = "gw:?1" })
	d.kickRetest()
	waitChecks(t, f, 3)
	f.set(func(f *fakeSys) { f.net.GatewayKey = "gw:?2" })
	d.kickRetest()
	time.Sleep(100 * time.Millisecond)
	if n := len(f.get().checks); n != 3 {
		t.Fatalf("the same router was re-tested again (%d checks)", n)
	}
}

// What asks for a re-test out of turn: another network, another gateway.
func TestNetworkChangeAsksForARetest(t *testing.T) {
	d, f := listedRig(t)
	engage(t, d, f)
	drainKick := func() bool {
		select {
		case <-d.retestKick:
			return true
		default:
			return false
		}
	}
	drainKick()
	cur := netid.Info{Key: "asn:9121", Label: "AS9121", Online: true}
	f.set(func(f *fakeSys) { f.net = cur })
	d.onNetChange(netid.Info{Key: listedNet, Online: true}, cur)
	if !drainKick() {
		t.Fatal("a network change did not ask for a re-test")
	}
}

// The same provider behind another gateway: the network key and the list stay,
// the capture is rebuilt for the new gateway and the list is re-tested.
func TestGatewayChangeAsksForARetest(t *testing.T) {
	d, f := listedRig(t)
	f.set(func(f *fakeSys) { f.net.Gateway = "192.168.1.1" })
	engage(t, d, f)
	select {
	case <-d.retestKick:
	default:
	}
	f.set(func(f *fakeSys) { f.net.Gateway = "10.167.193.79" })
	pass(t, d)
	if d.running() {
		t.Fatal("the capture was not restarted for the new gateway")
	}
	select {
	case <-d.retestKick:
	default:
		t.Fatal("a gateway change did not ask for a re-test")
	}
	if d.listedEngine("discord.com") != "" {
		t.Fatal("the list still counts for the observer with the capture down")
	}
}

// A line on which the first engine opens a site at one look and is cut at the
// next: the site moves to the engine that works and stays there, instead of
// going back at every re-test. A day later the first one gets another chance.
func TestRetestKeepsTheEngineThatWorks(t *testing.T) {
	d, f := listedRig(t)
	engage(t, d, f)
	listAdd(t, d, store.Entry{Domain: "discord.com", Engine: "tlsrec", Source: store.SourceAuto})
	look := func(engines map[string]string, picked string) (engine, first string) {
		t.Helper()
		f.set(func(f *fakeSys) {
			f.checkFn = func(string, string) verdict.Verdict {
				return verdict.Verdict{Kind: verdict.Blocked, Engine: picked, Engines: engines}
			}
		})
		e, _ := entry(t, d, listedNet, "discord.com")
		d.retest(context.Background(), listedNet, e)
		e, _ = entry(t, d, listedNet, "discord.com")
		return e.Engine, f.get().first
	}
	if e, first := look(map[string]string{"tlsrec": "tls1.3 only (tls1.2 reset)", "ciadpi": "ok"}, "ciadpi"); e != "ciadpi" || first != "" {
		t.Fatalf("on %s, asked %q first", e, first)
	}
	if e, first := look(map[string]string{"ciadpi": "ok"}, "ciadpi"); e != "ciadpi" || first != "ciadpi" {
		t.Fatalf("on %s, asked %q first", e, first)
	}
	d.mu.Lock()
	d.passedOver[listedNet+"|discord.com"] = time.Now().Add(-keepEngineFor)
	d.mu.Unlock()
	if _, _, err := d.st.Edit(listedNet, "discord.com", func(e *store.Entry) bool { e.Kept = time.Now().Add(-keepEngineFor); return false }); err != nil {
		t.Fatal(err)
	}
	if e, first := look(map[string]string{"tlsrec": "ok"}, "tlsrec"); e != "tlsrec" || first != "" {
		t.Fatalf("on %s, asked %q first", e, first)
	}
}

// What was seen (an engine ahead of the entry's own was cut) is in the entry
// itself: a service that has just started, with nothing in memory, still asks
// the entry's own engine first, and no longer once the day is over.
func TestTheEngineIsKeptAcrossARestart(t *testing.T) {
	for _, c := range []struct {
		ago   time.Duration
		first string
	}{{time.Hour, "ciadpi"}, {25 * time.Hour, ""}} {
		d, f := listedRig(t)
		engage(t, d, f)
		listAdd(t, d, store.Entry{Domain: "discord.gg", Engine: "ciadpi", Source: store.SourceAuto, Kept: time.Now().Add(-c.ago)})
		f.set(func(f *fakeSys) {
			f.checkFn = func(string, string) verdict.Verdict {
				return verdict.Verdict{Kind: verdict.Blocked, Engine: "ciadpi", Engines: map[string]string{"ciadpi": "ok"}}
			}
		})
		e, _ := entry(t, d, listedNet, "discord.gg")
		d.retest(context.Background(), listedNet, e)
		if first := f.get().first; first != c.first {
			t.Fatalf("kept %v ago: the re-test asked %q first, want %q", c.ago, first, c.first)
		}
	}
}

// A site is listed by its registrable domain, whatever name was seen blocked.
// The engine that was cut in the look that listed it must be remembered under
// that domain too, or the first re-test asks it again and takes the site back.
func TestListingRemembersTheEngineThatWasCut(t *testing.T) {
	d, f := listedRig(t)
	engage(t, d, f)
	f.set(func(f *fakeSys) {
		f.checkFn = func(string, string) verdict.Verdict {
			return verdict.Verdict{Kind: verdict.Blocked, Engine: "ciadpi", Engines: map[string]string{"tlsrec": "reset (connection reset by peer)", "ciadpi": "ok"}}
		}
	})
	d.judge(context.Background(), candidate{host: "gateway.discord.gg", ip: netip.MustParseAddr("203.0.113.7"), engine: "ciadpi"})
	e, ok := entry(t, d, listedNet, "discord.gg")
	if !ok || e.Engine != "ciadpi" {
		t.Fatalf("listed: %+v, %v", e, ok)
	}
	d.retest(context.Background(), listedNet, e)
	if first := f.get().first; first != "ciadpi" {
		t.Fatalf("the re-test asked %q first, not the engine the site was listed for", first)
	}
	if e.Kept.IsZero() {
		t.Fatal("what the listing saw is not in the entry: the next start of the service forgets it")
	}
}

// Where an engine is cut only now and then, the probes of a second look can
// pass on it time after time while real connections fail. The second one cut
// within the hour sends the look to the engine that opened them.
func TestCutConnectionsCountAgainstTheEngine(t *testing.T) {
	d, f := listedRig(t)
	engage(t, d, f)
	listAdd(t, d, store.Entry{Domain: "discord.com", Engine: "tlsrec", Source: store.SourceAuto})
	f.set(func(f *fakeSys) {
		f.checkFn = func(string, string) verdict.Verdict { // what is asked first opens it
			e := f.first
			if e == "" {
				e = "tlsrec"
			}
			return verdict.Verdict{Kind: verdict.Blocked, Engine: e, Engines: map[string]string{e: "ok"}}
		}
	})
	rescue := func(result string) string {
		t.Helper()
		d.mu.Lock()
		clear(d.judged)
		clear(d.flowSeen)
		d.mu.Unlock()
		ev := rescued("discord.com", "tlsrec", "ciadpi")
		ev.Results["tlsrec"] = result
		d.onEvent(ev)
		judgeNext(t, d)
		e, _ := entry(t, d, listedNet, "discord.com")
		return e.Engine
	}
	const cut = "read tcp 10.0.0.2:5->203.0.113.7:443: read: connection reset by peer (94ms)"
	for _, r := range []string{"i/o timeout (5003ms)", "i/o timeout (5003ms)", cut} {
		if e := rescue(r); e != "tlsrec" {
			t.Fatalf("moved to %s after %q", e, r)
		}
	}
	if e := rescue(cut); e != "ciadpi" {
		t.Fatalf("still on %s after two cut connections", e)
	}
	// And it stays there: the re-test asks that engine first.
	e, _ := entry(t, d, listedNet, "discord.com")
	d.retest(context.Background(), listedNet, e)
	if e, _ = entry(t, d, listedNet, "discord.com"); e.Engine != "ciadpi" {
		t.Fatalf("the next re-test put it back on %s", e.Engine)
	}
}
