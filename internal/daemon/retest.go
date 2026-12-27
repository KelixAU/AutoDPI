package daemon

import (
	"context"
	"maps"
	"net/netip"
	"strings"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/netid"
	"github.com/Shuushi0/AutoDPI/internal/store"
	"github.com/Shuushi0/AutoDPI/internal/verdict"
)

// How a re-test out of turn (kickRetest) is paced. Variables so that tests
// need not wait.
var (
	retestSettle   = 15 * time.Second // the capture must have been up and passing its checks this long
	retestPoll     = 3 * time.Second  // how often that is looked at
	retestWaitMax  = 5 * time.Minute  // ... for this long, and five times less often after it
	retestCooldown = 30 * time.Minute // the same attachment is not re-tested again sooner
	retestUnstable = 5 * time.Minute  // a timed re-test that found the checks failing comes back after this
)

// kickRetest asks for the list to be re-tested soon: where the machine is
// attached has changed, and the engine an entry names may not work behind
// another router of the same provider (seen: a phone hotspot on which
// tlsspoof's decoy reached the servers). Waking where it slept asks for
// nothing, or a laptop would probe its whole list each time.
func (d *Daemon) kickRetest() {
	select {
	case d.retestKick <- struct{}{}:
	default:
	}
}

// settled waits until the capture has been active with passing health checks
// for retestSettle, so that a re-test does not judge engines on a connection
// that is still coming up. It waits for as long as that takes (a capture kept
// off by a login page or another tunnel may be an hour away), looking less
// often after retestWaitMax; false means ctx ended.
func (d *Daemon) settled(ctx context.Context) bool {
	var since time.Time
	for start := time.Now(); ; {
		d.mu.Lock()
		ok := d.state == StateActive && d.sbStop != nil
		d.mu.Unlock()
		ok = ok && !d.unstable() && d.sys.network().Online
		switch {
		case !ok:
			since = time.Time{}
		case since.IsZero():
			since = time.Now()
		}
		if ok && time.Since(since) >= retestSettle {
			return true
		}
		wait := retestPoll
		if time.Since(start) >= retestWaitMax {
			wait *= 5
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return false
		}
	}
}

// attachment names where the machine is attached for the re-test's cooldown:
// the network and, behind it, the router (netid's gateway key covers its
// hardware address: two phones' hotspots share a gateway address. One seen
// without it, "gw:?...", is another key every time).
func attachment(n netid.Info) string {
	if n.GatewayKey != "" && !strings.HasPrefix(n.GatewayKey, "gw:?") {
		return n.Key + "|" + n.GatewayKey
	}
	return n.Key + "|" + n.Gateway
}

func (d *Daemon) retestLoop(ctx context.Context) {
	timer := time.NewTimer(90 * time.Second)
	defer timer.Stop()
	// When each attachment's list was last re-tested to its end.
	last := map[string]time.Time{}
	// run reports whether the round got to the end of the list.
	run := func() bool {
		at := attachment(d.sys.network())
		if !d.retestAll(ctx) {
			return false // cut short: what was not asked is still to be asked
		}
		if len(last) >= 64 {
			clear(last)
		}
		last[at] = time.Now()
		return true
	}
	recent := func() bool {
		t, ok := last[attachment(d.sys.network())]
		return ok && time.Since(t) < retestCooldown
	}
	for {
		select {
		case <-timer.C:
			// On a connection whose checks fail a slow engine reads as a
			// broken one (seen: entries moved off the engine that worked
			// while the line carried a kilobyte a second).
			// With the capture down (paused, another tunnel in the way)
			// nothing can be asked: the round waits for it instead of being
			// put off by a whole interval.
			if !d.running() || d.unstable() {
				timer.Reset(retestUnstable)
				continue
			}
			// A round that was cut short (a pause, a walk asked for by
			// hand under way) comes back soon, not a whole interval later.
			if !recent() && !run() { // not right behind a re-test out of turn
				timer.Reset(retestUnstable)
				continue
			}
			timer.Reset(time.Duration(d.cfg.RetestHours) * time.Hour)
		case <-d.retestKick:
			if !d.settled(ctx) {
				return
			}
			if recent() {
				continue
			}
			d.logOnly("retest", d.sys.network().Key, "the network or its gateway changed")
			if !run() {
				// Not asked to its end (another walk was under way on the
				// network before): the new network is still to be asked.
				timer.Reset(retestUnstable)
			}
		case <-ctx.Done():
			return
		}
	}
}

// retestAll re-tests the current network's automatic entries one by one and
// reports whether it got to the end of the list.
func (d *Daemon) retestAll(ctx context.Context) bool {
	if !d.running() {
		return false
	}
	// One walk at a time: a second one asked for meanwhile (maint retest)
	// probed every entry twice, and the first to end let relook run beside
	// the other.
	if !d.retesting.CompareAndSwap(false, true) {
		return false
	}
	defer d.retesting.Store(false)
	key := d.sys.network().Key
	for _, e := range d.st.List(key) {
		if e.Source == store.SourceManual {
			continue
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(d.retestGap):
		}
		if d.sys.network().Key != key {
			return false // another network now: its probes say nothing about this list
		}
		if !d.running() {
			return false // paused or released meanwhile: the engines may be down
		}
		d.retest(ctx, key, e)
	}
	return true
}

func (d *Daemon) retest(ctx context.Context, key string, e store.Entry) {
	// Probe the host that was seen blocked: a DPI that matches only that name
	// would let the bare domain through and the entry would flap.
	host := e.Host
	if host == "" {
		host = e.Domain
	}
	d.retestHost(ctx, key, e, host, nil, "")
}

// retestHost re-tests entry e by probing host (at ips, and where it resolves).
// rescuer is the engine that opens the connections e's own engine is cut on
// (sawCut); "" when there is none.
func (d *Daemon) retestHost(ctx context.Context, key string, e store.Entry, host string, ips []netip.Addr, rescuer string) {
	// Stop at the first engine that opens it: when the entry's own engine is the
	// first that works nothing changes, otherwise the entry moves to that one.
	// Trying every engine each round cost two extra handshakes per entry.
	first := rescuer
	if first == "" && (d.keepsEngine(key+"|"+e.Domain, time.Now()) || (!e.Kept.IsZero() && time.Since(e.Kept) < keepEngineFor)) {
		first = e.Engine
	}
	gen := d.capGen.Load()
	v := d.sys.check(ctx, key, host, ips, first, false)
	if ctx.Err() != nil {
		return
	}
	if d.capGen.Load() != gen {
		// The capture or an engine stopped or started under the probes: one
		// that refused was only not there.
		d.logOnly("retest", e.Domain, "dropped: the capture or an engine restarted meanwhile")
		return
	}
	if rescuer != "" && v.Engine == rescuer && v.Engines[e.Engine] == "" {
		// Its own engine was not asked: the connections it was cut on are
		// its result.
		v.Engines = maps.Clone(v.Engines)
		v.Engines[e.Engine] = "reset (on real connections)"
	}
	d.apply(key, host, "", v, &e)
}

// applyRetest acts on a re-test verdict. The entry is read again under the
// store's lock, so a manual entry added or pinned while the probes ran is never
// touched, and a clean count never outlives a round that was not clean.
func (d *Daemon) applyRetest(key string, probed store.Entry, v verdict.Verdict) {
	now := time.Now()
	var note func()
	// An engine that only ran out of time may be the line stalling, not the
	// engine failing, and one that refused may only have been restarting: the
	// entry moves when a second look says so too. The same holds when it opened
	// the TLS 1.3 handshake and only its TLS 1.2 one got no answer.
	held := false
	switch was := v.Engines[probed.Engine]; {
	case was == "":
		// The engine was not asked this round (the site opened without one,
		// or an engine ahead opened it and the entry moves there): two looks
		// with such a round between them are not a second look.
		d.mu.Lock()
		delete(d.moveSeen, key+"|"+probed.Domain+"|"+probed.Engine)
		d.mu.Unlock()
	case gaveNoAnswer(was):
		// With no engine picked nothing was learned: the sighting stays.
		if v.Engine != "" && v.Engine != probed.Engine {
			held = !d.secondLook(key+"|"+probed.Domain+"|"+probed.Engine, now)
		}
	default: // the engine answered: what was seen before does not count
		d.mu.Lock()
		delete(d.moveSeen, key+"|"+probed.Domain+"|"+probed.Engine)
		d.mu.Unlock()
	}
	_, _, err := d.st.Edit(key, probed.Domain, func(cur *store.Entry) bool {
		if cur.Source == store.SourceManual {
			return false
		}
		switch v.Kind {
		case verdict.Clean:
			if cur.OK+1 >= 2 {
				note = func() { d.note("removed", probed.Domain, "real path works again") }
				return true
			}
			cur.OK, cur.Checked = cur.OK+1, now
		case verdict.Blocked, verdict.Suspect: // already listed: timeout-only still keeps the entry alive
			engine := cur.Engine
			if engine == "" {
				engine = d.eng()[0].Name
			}
			// Its engine stopped working: move to the one Check picked. One that
			// still opens the TLS 1.3 handshake moves only to an engine that opened
			// TLS 1.2 as well (verdict.Check): when every engine looked TLS 1.3
			// only this round (a TLS 1.2 probe timing out once), Check's pick is
			// no better, and moving would only swap engines back and forth.
			was := v.Engines[engine]
			switched := !strings.HasPrefix(was, "ok") && v.Engine != engine && !(held && engine == probed.Engine) &&
				(!strings.HasPrefix(was, "tls1.3 only") || strings.HasPrefix(v.Engines[v.Engine], "ok"))
			cur.OK, cur.Checked = 0, now
			if cur.Engine == "" || switched {
				cur.Engine = v.Engine
			}
			switch {
			case switched && strings.HasPrefix(was, "tls1.3 only"):
				note = func() { d.note("engine", probed.Domain, engine+" opens it only with TLS 1.3, now "+v.Engine) }
			case switched && was == "": // not asked: one ahead of it opened the site first
				note = func() { d.note("engine", probed.Domain, v.Engine+" opens it and comes before "+engine) }
			case switched:
				note = func() { d.note("engine", probed.Domain, engine+" no longer opens it, now "+v.Engine) }
			case held && engine == probed.Engine:
				how := ""
				if strings.HasPrefix(was, "tls1.3 only") {
					how = " with TLS 1.2"
				}
				note = func() {
					d.logOnly("engine", probed.Domain, engine+" gave no answer"+how+" and "+v.Engine+" opened it; moves if that is so again in "+secondLookAfter.String()+" or more")
				}
			default:
				note = func() { d.logOnly("confirmed", probed.Domain, "engine "+engine) }
			}
		default:
			cur.OK, cur.Checked = 0, now
		}
		return false
	})
	if err != nil {
		d.log.Error("retest update", "domain", probed.Domain, "err", err)
	}
	if note != nil {
		note()
	}
}

// gaveNoAnswer reports whether a probe through an engine ended with nothing
// coming back (a timeout, or the engine not reaching the server), which a line
// that stalled or dropped does to every engine alike. An engine that opened the
// TLS 1.3 handshake is judged by what its TLS 1.2 one met.
func gaveNoAnswer(was string) bool {
	was = strings.TrimPrefix(was, "tls1.3 only (tls1.2 ")
	return strings.HasPrefix(was, "timeout") || strings.HasPrefix(was, "refused")
}

// secondLookAfter is how far apart the two looks of secondLook must be. Less
// than judgeEvery, which paces relook from before its probes while a sighting
// is stamped after them: at judgeEvery the second look of a name in use came
// seconds too early and cost another round.
const secondLookAfter = judgeEvery / 2

// secondLook reports whether id (network|domain|engine) was already seen with
// that engine giving no answer, secondLookAfter or more ago; if not, it
// remembers this sighting. One older than three re-test rounds does not
// count: a stall days later is a first sighting again.
func (d *Daemon) secondLook(id string, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if t, ok := d.moveSeen[id]; ok {
		if now.Sub(t) <= 3*time.Duration(d.cfg.RetestHours)*time.Hour {
			if now.Sub(t) < secondLookAfter {
				return false
			}
			delete(d.moveSeen, id)
			return true
		}
		delete(d.moveSeen, id) // too old to count: this look is the first
	}
	if d.moveSeen == nil || len(d.moveSeen) >= maxJudged {
		d.moveSeen = map[string]time.Time{}
	}
	d.moveSeen[id] = now
	return false
}

// keepEngineFor is how long a site stays on an engine that works for it after
// one ahead of that engine failed it. On some lines the first engine opens a
// site at one look and is cut at the next: every re-test put the site back on
// it, and its connections then failed there first until the next look moved it
// away again. Once a day the engine ahead gets another chance.
const keepEngineFor = 24 * time.Hour

// sawPassedOver remembers that the engine v picked was reached past one that
// did not open the site, and reports whether that was so. An engine that gave
// no answer does not count: that may have been the line.
func (d *Daemon) sawPassedOver(id string, v verdict.Verdict, now time.Time) bool {
	if !strings.HasPrefix(v.Engines[v.Engine], "ok") {
		return false
	}
	for name, was := range v.Engines {
		if name == v.Engine || !wasCut(was) {
			continue
		}
		d.mu.Lock()
		if d.passedOver == nil || len(d.passedOver) >= maxJudged {
			d.passedOver = map[string]time.Time{}
		}
		d.passedOver[id] = now
		d.mu.Unlock()
		return true
	}
	return false
}

// keep writes what sawPassedOver saw into the entry, so that it outlives the
// service: after every start (an update, a reboot) the first re-test asked the
// ladder from the top and took the site back to the engine that had been cut.
func (d *Daemon) keep(key, site string) {
	_, _, _ = d.st.Edit(key, site, func(cur *store.Entry) bool {
		if cur.Source != store.SourceManual {
			cur.Kept = time.Now()
		}
		return false
	})
}

// keepsEngine reports whether the entry's own engine is to be asked first.
func (d *Daemon) keepsEngine(id string, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	t, ok := d.passedOver[id]
	return ok && now.Sub(t) < keepEngineFor
}
