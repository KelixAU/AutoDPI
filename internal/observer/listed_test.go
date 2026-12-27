package observer

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/fakenet"
	"github.com/Shuushi0/AutoDPI/internal/socks"
)

// listedFor makes the given names listed for engine.
func listedFor(engine string, names ...string) func(string) string {
	return func(sni string) string {
		for _, n := range names {
			if n == sni {
				return engine
			}
		}
		return ""
	}
}

// goneEngine is the address of an engine that is not running.
func goneEngine(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func drainSeen(c *fakenet.Censor) (names []string) {
	for {
		select {
		case n := <-c.Seen:
			names = append(names, n)
		default:
			return names
		}
	}
}

// A listed name starts at its engine: the real path, which is known not to
// open it, is not tried, and a flow its own engine opens is nothing to report.
func TestListedNameStartsAtItsEngine(t *testing.T) {
	r, censor := newRig(t, fakenet.Reset, func(o *Options) { o.Listed = listedFor("split", "blocked.test") })
	for i := 0; i < 3; i++ {
		if body, err := r.fetch(censor.Addr(), "blocked.test"); err != nil || !strings.HasSuffix(body, "hello") {
			t.Fatalf("listed flow %d: body=%q err=%v", i, body, err)
		}
	}
	noEvent(t, r)
	// The censor reads a name only when the ClientHello comes whole, that is
	// on the real path: the engine splits it.
	if seen := drainSeen(censor); len(seen) != 0 {
		t.Fatalf("the real path was tried for a listed name: %v", seen)
	}
	if s := r.obs.Stats(); s.Listed != 3 || s.Fallback != 0 || s.Direct != 0 {
		t.Fatalf("stats %+v, want 3 flows opened by the listed engine and nothing else", s)
	}
}

// The engine a name is listed for does not open it any more: the next engine
// does, on the same connection, and the event names both.
func TestListedEngineThatFailsHandsOverAtOnce(t *testing.T) {
	gone := goneEngine(t)
	r, censor := newRig(t, fakenet.Reset, func(o *Options) {
		o.Listed = listedFor("gone", "blocked.test")
		o.Hedge = 5 * time.Second // the handover must not wait for the hedge
	})
	split := r.engine
	r.obs.opt.Engines = func() []Engine {
		return []Engine{{Name: "split", Addr: split.Addr()}, {Name: "gone", Addr: gone}}
	}
	t0 := time.Now()
	if body, err := r.fetch(censor.Addr(), "blocked.test"); err != nil || !strings.HasSuffix(body, "hello") {
		t.Fatalf("body=%q err=%v", body, err)
	}
	if took := time.Since(t0); took > 2*time.Second {
		t.Fatalf("handover took %v: it waited for the hedge", took)
	}
	e := r.event()
	if e.Outcome != Fallback || e.Engine != "split" || e.Listed != "gone" || e.Blocked {
		t.Fatalf("event %+v", e)
	}
	if e.Results["gone"] == "" || e.Results["direct"] != "" {
		t.Fatalf("results %v: want the listed engine's failure and no direct attempt", e.Results)
	}
	if seen := drainSeen(censor); len(seen) != 0 {
		t.Fatalf("the real path was tried for a listed name: %v", seen)
	}
	if s := r.obs.Stats(); s.Fallback != 1 || s.Listed != 0 {
		t.Fatalf("stats %+v", s)
	}
}

// The listed engine is only silent: the next one starts after the hedge and
// the flow still opens.
func TestListedEngineThatIsSilentIsHedged(t *testing.T) {
	stuck := silentListener(t)
	r, censor := newRig(t, fakenet.Reset, func(o *Options) {
		o.Listed = listedFor("stuck", "blocked.test")
		o.FirstByte, o.ConnectTimeout = 3*time.Second, 3*time.Second
		o.Hedge = 150 * time.Millisecond
	})
	split := r.engine
	r.obs.opt.Engines = func() []Engine {
		return []Engine{{Name: "split", Addr: split.Addr()}, {Name: "stuck", Addr: stuck.Addr().String()}}
	}
	t0 := time.Now()
	if _, err := r.fetch(censor.Addr(), "blocked.test"); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(t0); took > 2*time.Second {
		t.Fatalf("took %v: the flow waited for the silent engine", took)
	}
	if e := r.event(); e.Outcome != Fallback || e.Engine != "split" || e.Listed != "stuck" {
		t.Fatalf("event %+v", e)
	}
}

// With every engine failing the flow ends once: each engine is tried a single
// time, nothing is reported as an Event, and the attempts reach Unopened.
func TestListedNameNoEngineOpensIsTriedOnce(t *testing.T) {
	gone1, gone2 := goneEngine(t), goneEngine(t)
	unopened := make(chan Event, 4)
	r, censor := newRig(t, fakenet.Reset, func(o *Options) {
		o.Listed = listedFor("b", "blocked.test")
		o.Unopened = func(e Event) { unopened <- e }
		o.Engines = func() []Engine { return []Engine{{Name: "a", Addr: gone1}, {Name: "b", Addr: gone2}} }
	})
	if _, err := r.fetch(censor.Addr(), "blocked.test"); err == nil {
		t.Fatal("the flow opened with no engine running")
	}
	select {
	case e := <-unopened:
		if len(e.Results) != 2 || e.Results["a"] == "" || e.Results["b"] == "" || e.Listed != "b" {
			t.Fatalf("unopened %+v: want one failure per engine", e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("nothing reached Unopened")
	}
	noEvent(t, r)
	// An engine that is not running proves nothing about the server.
	if n := r.obs.DeadLen(); n != 0 {
		t.Fatalf("remembered as dead (%d) on engines that were down", n)
	}
}

// A listed destination that every engine reached and the server turned away is
// remembered; while it is, the one attempt left goes through the listed
// engine, not the real path.
func TestListedDeadDestinationIsRetriedThroughItsEngine(t *testing.T) {
	srv := newRejector(t, "")
	eng, err := fakenet.NewSplitEngine()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)
	unopened := make(chan Event, 8)
	_, ps, _ := net.SplitHostPort(srv.ln.Addr().String())
	port, _ := net.LookupPort("tcp", ps)
	o, addr, _ := obsFor(t, srv.ln.Addr().String(), func(o *Options) {
		o.Engines = func() []Engine { return []Engine{{Name: "split", Addr: eng.Addr()}} }
		o.Listed = listedFor("split", "dead.test")
		o.Unopened = func(e Event) { unopened <- e }
	})
	try := func() {
		c, err := socks.Dial(context.Background(), nil, addr, "127.0.0.1", port)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		_ = tls.Client(c, &tls.Config{ServerName: "dead.test", InsecureSkipVerify: true}).Handshake()
	}
	try()
	first := <-unopened
	if first.Remembered || first.Results["split"] == "" || first.Results["direct"] != "" {
		t.Fatalf("first flow %+v", first)
	}
	if o.DeadLen() != 1 {
		t.Fatalf("DeadLen = %d, want the destination remembered", o.DeadLen())
	}
	before := len(eng.Hits)
	try()
	second := <-unopened
	if !second.Remembered || second.Results["split"] == "" || second.Results["direct"] != "" || second.Blocked {
		t.Fatalf("second flow %+v: want one attempt through the listed engine", second)
	}
	if got := len(eng.Hits) - before; got != 1 {
		t.Fatalf("the remembered destination was tried %d times through the engine, want 1", got)
	}
	// An engine that failed is not the real path failing: it may only be the
	// wrong engine for where the machine is now. The memory goes, and the next
	// flow has every engine again.
	if o.DeadLen() != 0 {
		t.Fatalf("DeadLen = %d after the listed engine failed on a remembered destination, want 0", o.DeadLen())
	}
	try()
	if third := <-unopened; third.Remembered {
		t.Fatalf("third flow %+v: still held to one attempt", third)
	}
}

// closingEngine is an engine whose connections reach a server that reads the
// ClientHello and closes: what a reset upstream of sing-box's engine inbound
// looks like from the observer (a plain close, no reset).
func closingEngine(t *testing.T, asked string) *fakenet.SplitEngine {
	t.Helper()
	srv := newRejector(t, "")
	eng, err := fakenet.NewSplitEngine()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)
	eng.Rewrite = map[string]string{asked: srv.ln.Addr().String()}
	return eng
}

// The listed engine and the next one are both closed on by the path; the
// third opens the name. For a listed name a close is enough to go on: there is
// no direct attempt to supply the reset that opens the ladder otherwise.
func TestListedNameGetsTheWholeLadderWhenEnginesAreClosedOn(t *testing.T) {
	r, censor := newRig(t, fakenet.Reset, func(o *Options) {
		o.Listed = listedFor("a", "blocked.test")
		o.Hedge = 5 * time.Second // every step must come from a failure, not from the hedge
	})
	a, b := closingEngine(t, censor.Addr()), closingEngine(t, censor.Addr())
	split := r.engine
	r.obs.opt.Engines = func() []Engine {
		return []Engine{{Name: "a", Addr: a.Addr()}, {Name: "b", Addr: b.Addr()}, {Name: "split", Addr: split.Addr()}}
	}
	if body, err := r.fetch(censor.Addr(), "blocked.test"); err != nil || !strings.HasSuffix(body, "hello") {
		t.Fatalf("body=%q err=%v", body, err)
	}
	e := r.event()
	if e.Outcome != Fallback || e.Engine != "split" || e.Listed != "a" || e.Results["a"] == "" || e.Results["b"] == "" {
		t.Fatalf("event %+v", e)
	}
}

// slowProxy relays to target after delay.
func slowProxy(t *testing.T, target string, delay time.Duration) string {
	t.Helper()
	ln := mustListen(t)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				time.Sleep(delay)
				up, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer up.Close()
				go io.Copy(up, c)
				io.Copy(c, up)
			}()
		}
	}()
	return ln.Addr().String()
}

// A listed engine gets twice the hedge before another engine is started
// beside it: it was seen to open the name, so slow is likelier than broken.
func TestListedEngineGetsTwiceTheHedge(t *testing.T) {
	slow, err := fakenet.NewSplitEngine()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(slow.Close)
	const hedge = 300 * time.Millisecond
	r, censor := newRig(t, fakenet.Reset, func(o *Options) {
		o.Listed = listedFor("slow", "blocked.test")
		o.Hedge = hedge
		o.FirstByte, o.ConnectTimeout = 3*time.Second, 3*time.Second
	})
	// Past the censor: the proxy would hand it the split ClientHello whole.
	slow.Rewrite = map[string]string{censor.Addr(): slowProxy(t, r.origin.Listener.Addr().String(), hedge+hedge/3)}
	split := r.engine
	r.obs.opt.Engines = func() []Engine {
		return []Engine{{Name: "split", Addr: split.Addr()}, {Name: "slow", Addr: slow.Addr()}}
	}
	if body, err := r.fetch(censor.Addr(), "blocked.test"); err != nil || !strings.HasSuffix(body, "hello") {
		t.Fatalf("body=%q err=%v", body, err)
	}
	noEvent(t, r)
	if n := len(split.Hits); n != 0 {
		t.Fatalf("another engine was started beside a listed engine slower than one hedge (%d)", n)
	}
	if s := r.obs.Stats(); s.Listed != 1 {
		t.Fatalf("stats %+v", s)
	}
}

// The connection through the decoy engine ends inside the server's first
// record: not a connection to hand to the client while another engine can
// open the name.
func TestDecoyEngineCutInsideTheFirstRecordIsAFailedAttempt(t *testing.T) {
	cut := mustListen(t)
	t.Cleanup(func() { cut.Close() })
	go func() {
		for {
			c, err := cut.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				_, _ = c.Read(make([]byte, 16<<10))
				_, _ = c.Write([]byte{0x16, 3, 3, 0, 0x7a, 2, 0, 0}) // the start of a ServerHello, then nothing
			}()
		}
	}()
	r, censor, spoof := decoyRig(t, true, nil)
	spoof.Rewrite = map[string]string{censor.Addr(): cut.Addr().String()}
	if body, err := r.fetch(censor.Addr(), "blocked.test"); err != nil || !strings.HasSuffix(body, "hello") {
		t.Fatalf("body=%q err=%v", body, err)
	}
	e := r.event()
	if e.Outcome != Fallback || e.Engine != "split" || !strings.Contains(e.Results["spoof"], "cut") {
		t.Fatalf("event %+v", e)
	}
}

// clientHello is the ClientHello record a crypto/tls client sends for name.
func clientHello(t *testing.T, name string, max uint16) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer b.Close()
	go func() {
		_ = tls.Client(a, &tls.Config{ServerName: name, InsecureSkipVerify: true, MaxVersion: max}).Handshake()
		a.Close()
	}()
	_ = b.SetDeadline(time.Now().Add(3 * time.Second))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(b, hdr); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(b, body); err != nil {
		t.Fatal(err)
	}
	return append(hdr, body...)
}

// firstRecord sends hello to the TLS server at addr and returns the first
// record it answers with.
func firstRecord(t *testing.T, addr string, hello []byte) []byte {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(hello); err != nil {
		t.Fatal(err)
	}
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(c, body); err != nil {
		t.Fatal(err)
	}
	return append(hdr, body...)
}

func TestDecoyTaken(t *testing.T) {
	r, _ := newRig(t, fakenet.Reset, nil)
	origin := r.origin.Listener.Addr().String()
	mine := clientHello(t, "site.test", 0)
	other := clientHello(t, "www.decoy.test", 0)

	reply13 := firstRecord(t, origin, mine)
	if decoyTaken(mine, reply13) {
		t.Fatal("a TLS 1.3 ServerHello to the client's own ClientHello read as an answer to the decoy")
	}
	if !decoyTaken(other, reply13) {
		t.Fatal("a TLS 1.3 ServerHello to another ClientHello was not recognised")
	}
	if decoyTaken(other, reply13[:40]) {
		t.Fatal("a ServerHello cut short was judged")
	}

	// A HelloRetryRequest carries the session ID as well.
	hrrSrv := tls.NewListener(mustListen(t), &tls.Config{
		Certificates:     r.origin.TLS.Certificates,
		CurvePreferences: []tls.CurveID{tls.CurveP384},
	})
	t.Cleanup(func() { hrrSrv.Close() })
	go func() {
		for {
			c, err := hrrSrv.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _ = c.(*tls.Conn).Handshake() }()
		}
	}()
	hrr := firstRecord(t, hrrSrv.Addr().String(), mine)
	if decoyTaken(mine, hrr) || !decoyTaken(other, hrr) {
		t.Fatalf("HelloRetryRequest: own=%v other=%v, want false and true", decoyTaken(mine, hrr), decoyTaken(other, hrr))
	}

	// TLS 1.2: the server picks its own session ID, which says nothing.
	mine12 := clientHello(t, "site.test", tls.VersionTLS12)
	reply12 := firstRecord(t, origin, mine12)
	if decoyTaken(other, reply12) || decoyTaken(mine12, reply12) {
		t.Fatal("a TLS 1.2 ServerHello was judged by its session ID")
	}

	alert := func(level, desc byte) []byte { return []byte{0x15, 3, 3, 0, 2, level, desc} }
	for desc, want := range map[byte]bool{40: true, 112: true, 70: false, 0: false, 80: false} {
		if got := decoyTaken(mine, alert(2, desc)); got != want {
			t.Errorf("alert %d: decoyTaken = %v, want %v", desc, got, want)
		}
	}
	// A warning-level unrecognized_name comes ahead of a handshake that goes on.
	if decoyTaken(mine, alert(1, 112)) || decoyTaken(mine, alert(1, 40)) {
		t.Error("a warning-level alert was judged")
	}
	if decoyTaken(mine, []byte{0x15, 3, 3, 0, 2, 2}) || decoyTaken(mine, nil) {
		t.Error("a reply too short to read was judged")
	}
}

func mustListen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// decoyRig is a rig with a second engine, "spoof", that sends a decoy ahead
// of the client's ClientHello on a path where the decoy is not dropped: it
// connects to the origin itself, past the censor.
func decoyRig(t *testing.T, decoy bool, mut func(*Options)) (*rig, *fakenet.Censor, *fakenet.SplitEngine) {
	t.Helper()
	spoof, err := fakenet.NewSplitEngine()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(spoof.Close)
	spoof.Decoy = "www" + fakenet.DecoySuffix
	r, censor := newRig(t, fakenet.Reset, mut)
	spoof.Rewrite = map[string]string{censor.Addr(): r.origin.Listener.Addr().String()}
	split := r.engine
	r.obs.opt.Engines = func() []Engine {
		return []Engine{{Name: "spoof", Addr: spoof.Addr(), Decoy: decoy}, {Name: "split", Addr: split.Addr()}}
	}
	return r, censor, spoof
}

// The server answers the decoy with an alert (it does not serve that name):
// through a decoy engine that is a failed attempt, and the next engine opens
// the flow on the same connection.
func TestDecoyAnsweredWithAnAlertIsAFailedAttempt(t *testing.T) {
	r, censor, _ := decoyRig(t, true, nil)
	if body, err := r.fetch(censor.Addr(), "blocked.test"); err != nil || !strings.HasSuffix(body, "hello") {
		t.Fatalf("body=%q err=%v", body, err)
	}
	e := r.event()
	if e.Outcome != Fallback || e.Engine != "split" {
		t.Fatalf("event %+v", e)
	}
	if !strings.Contains(e.Results["spoof"], "decoy") {
		t.Fatalf("results %v: the decoy engine's failure should say why", e.Results)
	}
}

// The same answer through an engine that sends no decoy may be the server's
// own. The name is blocked on the real path, so the other engines are asked on
// the same connection; where none does better the client gets the alert.
func TestAlertThroughAnEngineWithoutDecoyAsksTheOthers(t *testing.T) {
	r, censor, spoof := decoyRig(t, false, func(o *Options) { o.Hedge = 5 * time.Second })
	if body, err := r.fetch(censor.Addr(), "blocked.test"); err != nil || !strings.HasSuffix(body, "hello") {
		t.Fatalf("the engine that opens it was not asked: body=%q err=%v", body, err)
	}
	if e := r.event(); e.Outcome != Fallback || e.Engine != "split" || !e.Blocked || !strings.Contains(e.Results["spoof"], "TLS alert") {
		t.Fatalf("event %+v, want the engine that opened it and the other one's alert", e)
	}

	gone := goneEngine(t)
	r.obs.opt.Engines = func() []Engine { return []Engine{{Name: "spoof", Addr: spoof.Addr()}, {Name: "gone", Addr: gone}} }
	if _, err := r.fetch(censor.Addr(), "blocked.test"); err == nil || !strings.HasPrefix(err.Error(), "remote error: tls:") {
		t.Fatalf("got %v, want the server's alert", err)
	}
	if e := r.event(); e.Outcome != Fallback || e.Engine != "spoof" {
		t.Fatalf("event %+v", e)
	}
}

// The server answers the decoy with a TLS 1.3 ServerHello: it carries the
// decoy's session ID, not the client's.
func TestDecoyAnsweredWithAServerHelloIsAFailedAttempt(t *testing.T) {
	r, censor, spoof := decoyRig(t, true, nil)
	spoof.DecoyRaw = clientHello(t, "www.decoy.test", 0)
	if body, err := r.fetch(censor.Addr(), "blocked.test"); err != nil || !strings.HasSuffix(body, "hello") {
		t.Fatalf("body=%q err=%v", body, err)
	}
	e := r.event()
	if e.Outcome != Fallback || e.Engine != "split" || !strings.Contains(e.Results["spoof"], "decoy") {
		t.Fatalf("event %+v", e)
	}
}

// A name listed for the decoy engine, on a path where the decoy is answered:
// the other engine takes the connection, and the event asks for another look.
func TestListedDecoyEngineHandsOver(t *testing.T) {
	r, censor, _ := decoyRig(t, true, func(o *Options) { o.Listed = listedFor("spoof", "blocked.test") })
	if body, err := r.fetch(censor.Addr(), "blocked.test"); err != nil || !strings.HasSuffix(body, "hello") {
		t.Fatalf("body=%q err=%v", body, err)
	}
	e := r.event()
	if e.Outcome != Fallback || e.Engine != "split" || e.Listed != "spoof" || e.Results["direct"] != "" {
		t.Fatalf("event %+v", e)
	}
	if seen := drainSeen(censor); len(seen) != 0 {
		t.Fatalf("the real path was tried for a listed name: %v", seen)
	}
}

// Where the decoy is dropped on the way, as it is meant to be, the decoy
// engine's answers are the server's own: TLS 1.3 and TLS 1.2 both pass.
func TestDecoyEngineThatWorksIsNotMistaken(t *testing.T) {
	r, censor, spoof := decoyRig(t, true, func(o *Options) { o.Listed = listedFor("spoof", "blocked.test") })
	spoof.Rewrite = nil // through the censor, which drops the decoy and lets the flow be
	if body, err := r.fetch(censor.Addr(), "blocked.test"); err != nil || !strings.HasSuffix(body, "hello") {
		t.Fatalf("TLS 1.3: body=%q err=%v", body, err)
	}
	host, ps, _ := net.SplitHostPort(censor.Addr())
	port, _ := net.LookupPort("tcp", ps)
	c, err := socks.Dial(context.Background(), nil, r.addr, host, port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	if err := tls.Client(c, &tls.Config{ServerName: "blocked.test", InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}).Handshake(); err != nil {
		t.Fatalf("TLS 1.2 through the decoy engine: %v", err)
	}
	noEvent(t, r)
	if s := r.obs.Stats(); s.Listed != 2 || s.Fallback != 0 {
		t.Fatalf("stats %+v, want both flows opened by the listed engine", s)
	}
}

// An answer to the decoy says the server is there: it is not what "no path
// opens this destination" means, and the destination is not remembered.
func TestDecoyTakenIsNotTheServerTurningTheFlowAway(t *testing.T) {
	decoy := outcome{name: "spoof", err: errDecoyTaken, connected: true}
	reset := outcome{name: "split", err: errors.New("connection reset by peer"), connected: true}
	if turnedAway([]outcome{decoy, reset}, 2, true) {
		t.Fatal("a decoy the server answered counted as the server turning the flow away")
	}
	if !turnedAway([]outcome{reset, {name: "b", err: io.EOF, connected: true}}, 2, true) {
		t.Fatal("two engines the server turned away no longer count")
	}
}
