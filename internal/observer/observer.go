// Package observer is the local SOCKS5 endpoint sing-box hands TCP/443 flows
// to. It reads the client's TLS ClientHello, tries the real path first and,
// when the server never answers (reset, drop, injected junk), replays the very
// same ClientHello through the bypass engines so even the first connection
// opens. A flow to a listed name starts at the engine it is listed for
// instead, and goes on to the others when that one does not open it. What it
// saw is reported as Events.
package observer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/hoststate"
	"github.com/Shuushi0/AutoDPI/internal/netx"
	"github.com/Shuushi0/AutoDPI/internal/probe"
	"github.com/Shuushi0/AutoDPI/internal/sni"
	"github.com/Shuushi0/AutoDPI/internal/socks"
)

// Engine is a local SOCKS5 endpoint that applies a DPI-evasion technique.
type Engine struct {
	Name string
	Addr string
	// Decoy says the engine sends a ClientHello for another name ahead of the
	// client's, for the DPI to read and the server to drop (tls_spoof). Where
	// the server takes it instead, what comes back answers the decoy and the
	// client's handshake fails: such an answer is a failed attempt (decoyTaken).
	Decoy bool
	// Tunnel says the engine does not get past the DPI but goes around it,
	// through somebody else's network (WARP). It opens everything, so the
	// verdict takes it only for a site no other engine opens at all.
	Tunnel bool
	// Wake, when set, has an engine that does not run while nothing uses it
	// start, and returns the address it then listens on (see At).
	Wake func(ctx context.Context) string
	// Resting says the engine does not run now and takes seconds to start: it
	// is not started beside attempts that may still open the site (see
	// restingAfter).
	Resting bool
	// For, when set, says whether the engine is tried for a server name that
	// is not listed for it.
	For func(name string) bool
}

// ErrNotStarted is an attempt whose engine had to be started and was not.
var ErrNotStarted = errors.New("the engine could not be started")

// restingAfter is how long the other attempts have before a resting engine is
// started beside them.
const restingAfter = 4 * time.Second

// tryFor returns the engines to try for the server name.
func tryFor(engines []Engine, name string) []Engine {
	out := make([]Engine, 0, len(engines))
	for _, e := range engines {
		if e.For == nil || e.For(name) {
			out = append(out, e)
		}
	}
	return out
}

// At returns the engine's address, with the engine running.
func (e Engine) At(ctx context.Context) string {
	if e.Wake == nil {
		return e.Addr
	}
	return e.Wake(ctx)
}

type Outcome string

const (
	Direct   Outcome = "direct"   // the real path delivered
	Fallback Outcome = "fallback" // real path failed, an engine delivered
	// Failed means nothing delivered. It is reported only for a name that was in
	// Light mode (so its owner can take it out of that mode); any other flow no
	// path could open is neither reported nor counted, see Options.DeadTTL.
	Failed      Outcome = "failed"
	Passthrough Outcome = "passthrough" // not observed (not TLS, or no first flight)
)

// Mode is how a flow is handled; see Options.Mode.
type Mode int

const (
	Full  Mode = iota // direct first, hedge to the engines, report an Event
	Light             // direct only, until it fails
)

type Event struct {
	Time    time.Time
	SNI     string
	Dest    string // ip:port the client asked for
	Outcome Outcome
	Engine  string // winning engine when Outcome is Fallback
	// Listed is the engine the name is listed for, when it is (Options.Listed).
	// Such a flow is an Event only when another engine had to open it.
	Listed string
	// Blocked says the direct attempt was reset or answered with something
	// that is not TLS, which is what a DPI does. A Fallback without it is an
	// engine that won while the direct attempt was merely slow (the hedge) or
	// failed in another way: an engine delivered, but nothing was repaired.
	Blocked bool
	// Results is each attempt's outcome by name. It is nil for a flow the direct
	// attempt alone served.
	Results map[string]string
	// Remembered marks an Unopened flow that got no engines because no path
	// opened its destination lately (Options.DeadTTL).
	Remembered bool
	Took       time.Duration
}

type Options struct {
	Engines func() []Engine
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	Events  func(Event)
	// Unopened is told about each flow nothing delivered, with its Results. Such
	// flows are no Event and no count; this is for the log, the one place that
	// can show why a site does not open. It runs on the flow's goroutine.
	Unopened       func(Event)
	Ports          []int
	HelloWait      time.Duration // how long to wait for the client's first flight
	ConnectTimeout time.Duration
	FirstByte      time.Duration // per attempt, time to the first server byte (see path.patient)
	Hedge          time.Duration // start the next engine alongside a slow attempt
	// EscalateOnSilence opens the whole ladder without DPI evidence: each hedge
	// tick starts the next engine (config escalate_on_silence).
	EscalateOnSilence bool
	// Mode says how a flow to this server name (lower-case SNI) is handled.
	// Light dials the server directly and relays: no hedge timer, no engine
	// attempts, no Event. It is for names the daemon has seen open directly
	// again and again. If that one attempt fails before the first server byte
	// the very same ClientHello continues on the full path (engines at once)
	// and the flow's Event reports it, which is how the daemon learns the name
	// is no longer open. A nil Mode means Full for everything.
	Mode func(sni string) Mode
	// Listed returns the engine a server name (lower-case SNI) is listed for,
	// "" for a name that is not listed. That engine takes the place of the
	// direct attempt and the others follow it, at once when it fails and after
	// twice Hedge when it is slow (it is more likely slow than broken). A flow
	// it opens is no Event; one another engine had to open is a Fallback Event
	// naming both, so that the entry gets another look. A nil Listed, or an
	// engine that is not among Engines, means not listed.
	Listed func(sni string) string
	// DeadTTL is how long a destination (SNI plus ip:port) that no path could
	// open is remembered: the direct attempt and an engine that did reach the
	// server all failed, and not just by running out of time. Such a destination
	// is then only tried directly, with no engine attempts and no Event, until
	// the entry expires or the direct attempt works again. Zero means 10 minutes,
	// a negative value turns the cache off. Failures that prove nothing about the
	// server (no engine configured, engine down, racing cap, timeouts) are never
	// remembered, so a bypass that is only temporarily unavailable costs nothing.
	DeadTTL time.Duration
	// MaxRacing caps concurrent flows per destination that have escalated to the
	// engines. A flow that loops back into the observer (an engine's own traffic
	// recaptured by the TUN) would otherwise multiply without bound. Flows the
	// direct attempt serves never count, and neither does a listed name's first
	// attempt through its engine: without it the flow has no path at all.
	MaxRacing int
	Log       *slog.Logger

	// AllowLoopback lets flows target 127.0.0.0/8. Loopback is never a valid
	// destination in production (sing-box keeps it direct); loopback test rigs
	// need it.
	AllowLoopback bool
}

// Stats counts flows. Flows no path could open are not counted: like their
// events, they carry nothing worth showing.
type Stats struct {
	Conns, Direct, Fallback, Passthrough int64
	// Listed counts the flows to listed names that the engine they are listed
	// for opened. Those another engine had to open are in Fallback.
	Listed int64
}

type Observer struct {
	opt    Options
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	ln     net.Listener
	racing map[string]int
	capped atomic.Int64
	// sent counts the attempts that have sent a ClientHello and wait for the
	// server (see cameBack).
	sent     map[sentHello]int
	returned atomic.Int64
	dead     *hoststate.Dead // nil when DeadTTL < 0
	// deadGen counts ForgetDead calls: a flow that began under an earlier one
	// failed on another network and must not be remembered. Changed under mu.
	deadGen atomic.Uint64

	evOnce    sync.Once
	evq       chan Event
	evDropped atomic.Int64

	total, direct, fallback, pass, listed atomic.Int64
}

func New(o Options) *Observer {
	if o.HelloWait == 0 {
		o.HelloWait = 2 * time.Second
	}
	if o.ConnectTimeout == 0 {
		// Long enough for a line that stalls for a few seconds: a browser on
		// its own waits far longer than this, and an attempt cut short here is
		// a "connection closed" page it would not have shown.
		o.ConnectTimeout = 12 * time.Second
	}
	if o.FirstByte == 0 {
		o.FirstByte = 6 * time.Second
	}
	if o.Hedge == 0 {
		o.Hedge = 1200 * time.Millisecond
	}
	if o.MaxRacing == 0 {
		o.MaxRacing = 48
	}
	if o.DeadTTL == 0 {
		o.DeadTTL = 10 * time.Minute
	}
	if len(o.Ports) == 0 {
		o.Ports = []int{443}
	}
	if o.Engines == nil {
		o.Engines = func() []Engine { return nil }
	}
	if o.Log == nil {
		o.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	ctx, cancel := context.WithCancel(context.Background())
	ob := &Observer{opt: o, ctx: ctx, cancel: cancel, conns: map[net.Conn]struct{}{}, racing: map[string]int{}, sent: map[sentHello]int{}}
	if o.DeadTTL > 0 {
		ob.dead = hoststate.NewDead(o.DeadTTL, 1024)
	}
	return ob
}

// ForgetDead empties the negative cache (the network changed, so what failed
// there says nothing about here) and returns how many destinations it held.
func (o *Observer) ForgetDead() int {
	if o.dead == nil {
		return 0
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.deadGen.Add(1)
	return o.dead.Reset()
}

// rememberDead adds key unless the cache was emptied since the flow began (gen).
func (o *Observer) rememberDead(key hoststate.DeadKey, gen uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.deadGen.Load() == gen {
		o.dead.Add(key)
	}
}

func (o *Observer) unopened(e Event) {
	if o.opt.Unopened != nil && o.ctx.Err() == nil {
		o.opt.Unopened(e)
	}
}

// DeadLen is the number of destinations currently in the negative cache.
func (o *Observer) DeadLen() int {
	if o.dead == nil {
		return 0
	}
	return o.dead.Len()
}

func (o *Observer) Stats() Stats {
	return Stats{
		Conns: o.total.Load(), Direct: o.direct.Load(), Fallback: o.fallback.Load(),
		Passthrough: o.pass.Load(), Listed: o.listed.Load(),
	}
}

// Serve accepts connections until the listener closes.
func (o *Observer) Serve(ln net.Listener) error {
	o.mu.Lock()
	if o.ctx.Err() != nil { // Close came first and could not close ln
		o.mu.Unlock()
		ln.Close()
		return nil
	}
	o.ln = ln
	o.mu.Unlock()
	var delay time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if o.ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Anything else passes (the computer is out of file descriptors
			// for a moment). Ending here left the port open with nobody
			// behind it: new connections hung, and the capture did not come
			// back until the service was restarted.
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			select {
			case <-time.After(delay):
			case <-o.ctx.Done():
				return nil
			}
			continue
		}
		delay = 0
		o.mu.Lock()
		if o.ctx.Err() != nil { // Close is (or will be) waiting: add nothing
			o.mu.Unlock()
			c.Close()
			return nil
		}
		o.wg.Add(1)
		o.mu.Unlock()
		go func() {
			defer o.wg.Done()
			o.handle(c)
		}()
	}
}

// Close stops accepting, tears down live flows and waits for them.
func (o *Observer) Close() {
	o.mu.Lock()
	o.cancel()
	if o.ln != nil {
		o.ln.Close()
	}
	for c := range o.conns {
		c.Close()
	}
	o.mu.Unlock()
	o.wg.Wait()
}

func (o *Observer) track(c net.Conn) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.ctx.Err() != nil {
		return false
	}
	o.conns[c] = struct{}{}
	return true
}

func (o *Observer) untrack(c net.Conn) {
	o.mu.Lock()
	delete(o.conns, c)
	o.mu.Unlock()
}

func (o *Observer) allowed(port int) bool {
	for _, p := range o.opt.Ports {
		if p == port {
			return true
		}
	}
	return false
}

// emit hands e to the Events callback on a goroutine of its own, so a slow or
// stuck callback never holds up a flow (or Close). Events are dropped, with a
// warning, when the callback falls 256 behind; pending ones are dropped on Close.
func (o *Observer) emit(e Event) {
	if o.opt.Events == nil {
		return
	}
	o.evOnce.Do(func() {
		o.evq = make(chan Event, 256)
		go func() {
			for {
				select {
				case e := <-o.evq:
					o.opt.Events(e)
				case <-o.ctx.Done():
					return
				}
			}
		}()
	})
	select {
	case o.evq <- e:
	default:
		if n := o.evDropped.Add(1); n == 1 || n%1000 == 0 {
			o.opt.Log.Warn("event consumer is falling behind; dropping events", "dropped", n)
		}
	}
}

func (o *Observer) handle(raw net.Conn) {
	if !o.track(raw) {
		raw.Close()
		return
	}
	defer o.untrack(raw)
	defer raw.Close()
	o.total.Add(1)
	keepSmall(raw)

	c, req, err := socks.Accept(raw)
	if err != nil {
		return
	}
	if !o.allowed(req.Port) {
		_ = socks.Reply(c, socks.RepNotAllowed)
		return
	}
	ip, isIP := req.IP()
	if !isIP {
		// Resolve ourselves: handing a name to an engine would send it through
		// the (possibly poisoned) system resolver.
		if o.opt.Resolve == nil {
			_ = socks.Reply(c, socks.RepHostUnreachable)
			return
		}
		ctx, cancel := context.WithTimeout(o.ctx, 5*time.Second)
		ips, err := o.opt.Resolve(ctx, req.Host)
		cancel()
		if err != nil || len(ips) == 0 {
			_ = socks.Reply(c, socks.RepHostUnreachable)
			return
		}
		ip = ips[0]
	}
	ip = ip.Unmap()
	if netx.Unroutable(ip) && !(o.opt.AllowLoopback && ip.IsLoopback()) {
		_ = socks.Reply(c, socks.RepNotAllowed)
		return
	}
	dest := netip.AddrPortFrom(ip, uint16(req.Port)).String()

	// Answer now: the client will not send its ClientHello before it believes
	// the tunnel is up, and we need that ClientHello to decide anything.
	if err := socks.Reply(c, socks.RepOK); err != nil {
		return
	}

	first, isTLS, err := sni.ReadFirstFlight(c, o.opt.HelloWait)
	if len(first) == 0 && err != nil {
		// A silent client may be waiting for a server-first protocol, and one
		// that half-closed without sending still wants the server's answer:
		// just relay. Any other error means the client is already gone.
		var ne net.Error
		switch {
		case errors.Is(err, io.EOF):
			o.passthrough(c, dest, nil)
		case errors.As(err, &ne) && ne.Timeout():
			o.late(c, dest, ip, req.Port)
		}
		return
	}
	if err != nil && isTLS {
		// The client stopped inside its ClientHello. One that is gone gets
		// nothing. One that only paused (longer than HelloWait between two
		// writes) is relayed as it is, like the silent client above: closing
		// on it broke a connection that opens without us.
		if isTimeout(err) {
			o.passthrough(c, dest, first)
		}
		return
	}
	if !isTLS {
		o.passthrough(c, dest, first)
		return
	}
	name, _ := sni.Parse(first)
	o.observe(c, dest, ip, req.Port, name, first)
}

// late serves a client that said nothing for HelloWait. The server is dialled
// and whoever speaks first decides: the server, and the flow is relayed
// unobserved; the client, and it is read as a first flight after all. A
// browser that opens connections ahead of use sends its ClientHello seconds
// later: relayed blindly, a blocked site's was cut with no engine tried.
func (o *Observer) late(c net.Conn, dest string, ip netip.Addr, port int) {
	ctx, cancel := context.WithTimeout(o.ctx, o.opt.ConnectTimeout)
	up, err := o.opt.Dial(ctx, "tcp", dest)
	cancel()
	if err != nil {
		return
	}
	defer up.Close()
	stop := context.AfterFunc(o.ctx, func() {
		c.Close()
		up.Close()
	})
	defer stop()

	type said struct {
		n   int
		err error
	}
	var one [1]byte
	bp := bufPool.Get().(*[]byte)
	client, server := make(chan said, 1), make(chan said, 1)
	go func() { n, err := c.Read(one[:]); client <- said{n, err} }()
	go func() { n, err := up.Read(*bp); server <- said{n, err} }()
	// The other read is woken by a deadline in the past and waited for, so
	// that nothing reads either connection beside what follows.
	var cl, sv said
	select {
	case cl = <-client:
		_ = up.SetReadDeadline(time.Now())
		sv = <-server
	case sv = <-server:
		_ = c.SetReadDeadline(time.Now())
		cl = <-client
	}
	_ = c.SetReadDeadline(time.Time{})
	_ = up.SetReadDeadline(time.Time{})
	// A read that ended with an error other than its end or the wake-up above:
	// that side is gone.
	gone := func(r said) bool { return r.n == 0 && r.err != nil && !errors.Is(r.err, io.EOF) && !isTimeout(r.err) }
	if gone(cl) || gone(sv) {
		bufPool.Put(bp)
		return
	}
	if cl.n > 0 && sv.n == 0 && isTimeout(sv.err) {
		// The client spoke first, into a server still silent.
		bufPool.Put(bp)
		first, isTLS, err := sni.ReadFirstFlight(&prefixed{Conn: c, pre: one[:1]}, o.opt.HelloWait)
		if err == nil && isTLS {
			up.Close()
			name, _ := sni.Parse(first)
			o.observe(c, dest, ip, port, name, first)
			return
		}
		if err != nil && !isTimeout(err) {
			return // the client is gone
		}
		// Not a ClientHello, or one it paused inside: to the server as it is.
		o.pass.Add(1)
		if _, err := up.Write(first); err != nil {
			return
		}
		o.relay(c, up)
		return
	}
	// The server spoke first (or both at once): unobserved, as before.
	o.pass.Add(1)
	if sv.n > 0 {
		_, err = c.Write((*bp)[:sv.n])
	}
	bufPool.Put(bp)
	if err != nil {
		return
	}
	if cl.n > 0 {
		if _, err := up.Write(one[:1]); err != nil {
			return
		}
	}
	o.relay(c, up)
}

// prefixed is a connection read from after bytes that were already taken off it.
type prefixed struct {
	net.Conn
	pre []byte
}

func (p *prefixed) Read(b []byte) (int, error) {
	if len(p.pre) > 0 {
		n := copy(b, p.pre)
		p.pre = p.pre[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

func (o *Observer) passthrough(c net.Conn, dest string, first []byte) {
	o.pass.Add(1)
	ctx, cancel := context.WithTimeout(o.ctx, o.opt.ConnectTimeout)
	up, err := o.opt.Dial(ctx, "tcp", dest)
	cancel()
	if err != nil {
		return
	}
	defer up.Close()
	if len(first) > 0 {
		if _, err := up.Write(first); err != nil {
			return
		}
	}
	o.relay(c, up)
}

type attempt struct {
	name  string
	conn  net.Conn
	first []byte // the server's first bytes; aliases buf
	buf   *[]byte
	err   error
	took  time.Duration
	// connected: the dial succeeded, so what failed afterwards was the server (or
	// the path through it), not our ability to reach it. For an engine that means
	// the engine itself opened the connection upstream.
	connected bool
}

// path is one way to the server: the real one, or through an engine.
type path struct {
	name    string
	dial    func(context.Context) (net.Conn, error)
	decoy   bool // Engine.Decoy
	patient bool // twice the time: another path starts beside it
}

func (o *Observer) directPath(dest string) path {
	return path{name: "direct", dial: func(ctx context.Context) (net.Conn, error) { return o.opt.Dial(ctx, "tcp", dest) }}
}

func enginePath(e Engine, ip netip.Addr, port int) path {
	return path{name: e.Name, decoy: e.Decoy, dial: func(ctx context.Context) (net.Conn, error) {
		at := e.At(ctx)
		if at == "" {
			return nil, ErrNotStarted
		}
		c, err := socks.Dial(ctx, nil, at, ip.String(), port)
		if err == nil {
			keepSmall(c)
		}
		return c, err
	}}
}

// release returns the read buffer to the pool; first is invalid afterwards.
func (a *attempt) release() {
	if a.buf != nil {
		helloBufPool.Put(a.buf)
		a.buf, a.first = nil, nil
	}
}

var helloBufPool = sync.Pool{New: func() any { b := make([]byte, 16<<10); return &b }}

// enter claims a racing slot for dest; false means the cap is reached.
func (o *Observer) enter(dest string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.racing[dest] >= o.opt.MaxRacing {
		return false
	}
	o.racing[dest]++
	return true
}

func (o *Observer) leave(dest string) {
	o.mu.Lock()
	if o.racing[dest]--; o.racing[dest] <= 0 {
		delete(o.racing, dest)
	}
	o.mu.Unlock()
}

// sentHello is a ClientHello, by its random value, and where it was sent.
type sentHello struct {
	random [32]byte
	dest   string
}

// sending notes that an attempt with this ClientHello begins (n 1) or ends (-1).
func (o *Observer) sending(id sentHello, n int) {
	o.mu.Lock()
	if o.sent[id] += n; o.sent[id] <= 0 {
		delete(o.sent, id)
	}
	o.mu.Unlock()
}

// cameBack reports whether hello is one that an attempt of ours has sent and is
// waiting on: the connection of an engine that went into the TUN instead of out
// to the server. Carried on, it would go to the same engine and come back again,
// without end. Nothing else sends one server the same ClientHello twice at the
// same time: its random value is new for every connection. (A scanner sends
// many servers the same one.)
func (o *Observer) cameBack(hello []byte, dest string) bool {
	random, ok := sni.Random(hello)
	if !ok {
		return false
	}
	o.mu.Lock()
	back := o.sent[sentHello{random, dest}] > 0
	o.mu.Unlock()
	if !back {
		return false
	}
	if n := o.returned.Add(1); n == 1 || n%100 == 0 {
		o.opt.Log.Warn("routing loop: a connection of our own came back through the capture and was closed", "dest", dest, "times", n)
	}
	return true
}

// light is the one-attempt path: dial lead (the real path of an open name, or
// the only path left to a destination nothing opened lately), send the
// ClientHello, relay. It reports whether the flow is finished; otherwise the
// attempt failed and its result is returned for the full path to build on.
func (o *Observer) light(c net.Conn, dest string, lead path, hello []byte, opened func()) (done bool, failed *outcome) {
	a := o.try(o.ctx, dest, lead, hello)
	if a.err != nil {
		if o.ctx.Err() != nil {
			return true, nil
		}
		return false, &outcome{name: lead.name, err: a.err, took: a.took, connected: a.connected}
	}
	if lead.name == "direct" {
		o.direct.Add(1)
	} else {
		o.listed.Add(1)
	}
	if opened != nil {
		opened()
	}
	defer a.conn.Close()
	_, werr := c.Write(a.first)
	a.release()
	if werr != nil {
		return true, nil
	}
	o.relay(c, a.conn)
	return true, nil
}

// outcome is one failed attempt, kept as is until a report is needed.
type outcome struct {
	name      string
	err       error
	took      time.Duration
	connected bool
}

// String is the attempt's error and duration for the journal. A reset is
// named as one even where Windows words it in another language, so the
// daemon's summary still reads it as a reset.
func (f outcome) String() string {
	msg := fmt.Sprint(f.err)
	if probe.IsReset(f.err) && !strings.Contains(msg, "reset") {
		msg = "connection reset: " + msg
	}
	return fmt.Sprintf("%s (%dms)", msg, f.took.Milliseconds())
}

// directEvidence is blockEvidence for the direct attempt, which also counts a
// clean close (EOF) before the server's first byte: some DPI boxes end a flow
// with a FIN instead of a reset, and probe.classify reads it the same way. An
// engine's EOF is left out: it may be the engine's own upstream giving up.
func directEvidence(err error) bool {
	return blockEvidence(err) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// blockEvidence reports whether a failed attempt looks like what a DPI does:
// the connection was reset, or answered with something that is not TLS.
// Silence and timeouts are also what a stalled link produces.
func blockEvidence(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errInjected) || probe.IsReset(err) {
		return true
	}
	// The server answered and the flow was then cut: a server that has
	// started its handshake does not stop halfway. Silence there may still be
	// the link.
	if errors.Is(err, errCutInFlight) && !isTimeout(err) {
		return true
	}
	// The code can be lost on the way (an error rebuilt from text); the
	// English messages of macOS and Go are the fallback.
	msg := err.Error()
	return strings.Contains(msg, "connection reset") || strings.Contains(msg, "forcibly closed")
}

func (o *Observer) observe(c net.Conn, dest string, ip netip.Addr, port int, name string, hello []byte) {
	if o.cameBack(hello, dest) {
		return
	}
	t0 := time.Now()
	gen := o.deadGen.Load()
	key := hoststate.DeadKey{Host: name, Dest: dest}
	// The first attempt: the real path, or for a listed name its engine, with
	// the rest of the ladder behind it.
	lead, listed := o.directPath(dest), ""
	var rest []Engine
	if name != "" && o.opt.Listed != nil {
		if want := o.opt.Listed(name); want != "" {
			all := o.opt.Engines()
			for i, e := range all {
				if e.Name == want {
					lead, listed = enginePath(e, ip, port), want
					rest = tryFor(append(append(make([]Engine, 0, len(all)-1), all[:i]...), all[i+1:]...), name)
					break
				}
			}
		}
	}
	if o.dead != nil && o.dead.Has(key) {
		// No path opened this destination lately: one attempt, nothing else. If
		// it works the server recovered and the entry goes.
		if _, failed := o.light(c, dest, lead, hello, func() { o.dead.Forget(key) }); failed != nil {
			if listed != "" {
				// The real path says whether the server is back. An engine may
				// only be the wrong one for where the machine is now: the next
				// flow tries them all again.
				o.dead.Forget(key)
			}
			o.unopened(Event{Time: t0, SNI: name, Dest: dest, Listed: listed, Remembered: true,
				Blocked: listed == "" && directEvidence(failed.err), Results: map[string]string{lead.name: failed.String()}, Took: time.Since(t0)})
		}
		return
	}
	var directFailed *outcome
	if listed == "" && name != "" && o.opt.Mode != nil && o.opt.Mode(name) == Light {
		var done bool
		if done, directFailed = o.light(c, dest, lead, hello, nil); done {
			return
		}
	}
	win, results, rejected, blocked := o.race(dest, ip, port, name, hello, lead, directFailed, listed != "", rest)
	if win == nil {
		if rejected && o.dead != nil && o.ctx.Err() == nil {
			o.rememberDead(key, gen)
		}
		o.unopened(Event{Time: t0, SNI: name, Dest: dest, Listed: listed, Blocked: blocked, Results: results, Took: time.Since(t0)})
		// Nothing delivered: no event, no count. The one exception is a name that
		// was in light mode, whose owner has to learn it is not open any more.
		if directFailed != nil {
			o.emit(Event{Time: t0, SNI: name, Dest: dest, Outcome: Failed, Took: time.Since(t0)})
		}
		return
	}

	ev := Event{Time: t0, SNI: name, Dest: dest, Listed: listed, Results: results, Took: time.Since(t0), Blocked: blocked}
	switch {
	case listed == "" && win.name == "direct":
		ev.Outcome = Direct
		o.direct.Add(1)
	case listed != "" && win.name == listed:
		o.listed.Add(1) // the list is right: nothing to tell
	default:
		ev.Outcome, ev.Engine = Fallback, win.name
		o.fallback.Add(1)
	}
	defer win.conn.Close()
	// The client's first byte goes before the report: emit can wake the
	// consumer's goroutine, which the flow need not wait for.
	_, werr := c.Write(win.first)
	win.release()
	if o.opt.Log.Enabled(o.ctx, slog.LevelDebug) {
		o.opt.Log.Debug("observed", "sni", name, "dest", dest, "outcome", ev.Outcome, "engine", ev.Engine, "listed", listed, "results", results)
	}
	if ev.Outcome != "" {
		o.emit(ev)
	}
	if werr != nil {
		return
	}
	o.relay(c, win.conn)
}

// race starts the lead attempt (the real path, or a listed name's engine),
// then escalates through the engines: at once when an attempt fails, or after
// Hedge when one is merely slow. The first attempt that yields server bytes
// wins and the rest are torn down; only an engine's fatal alert waits for a
// better answer (see alert below). A non-nil leadFailed is a lead attempt
// already made (an open name that stopped working). listed says the lead is
// an engine and rest holds the others.
//
// Only DPI evidence (a reset, an injected reply) or a decoy the server took
// opens the whole ladder; without it the flow gets one engine behind its lead,
// because a stalled line times out on every path. For a listed name any
// failure that is not silence opens it: a reset upstream of sing-box's engine
// inbound arrives here as a plain close.
//
// When nothing delivered, the report holds only the failures. rejected says the
// server itself turned the flow away: every engine of the ladder opened the
// connection upstream, sent the ClientHello and was answered by a reset, a
// close or junk, not by silence (see turnedAway). That, unlike "no engine
// configured", "engine down", a full racing cap or a plain timeout, is proof
// that no path will open this destination for now.
// blocked says the direct attempt failed with DPI evidence (Event.Blocked).
//
// The first escalation takes one of the destination's racing slots (held until
// the race ends); with none free the flow goes on without engines.
func (o *Observer) race(dest string, ip netip.Addr, port int, name string, hello []byte, lead path, leadFailed *outcome, listed bool, rest []Engine) (win *attempt, report map[string]string, rejected, blocked bool) {
	ctx, cancel := context.WithCancel(o.ctx)
	defer cancel()

	var failures []outcome // attempts that failed
	evidence := false
	// Room for the direct attempt and every engine of any ladder (five at most).
	results := make(chan *attempt, 8)
	launched, received, next := 0, 0, 0
	began := time.Now()
	// The first fatal alert an engine brought back waits here while another
	// path may do better. Some servers take no ClientHello that is split, as
	// engines do it: their answer to the client's own may still be to come, and
	// where the name is blocked another engine may get through. It is passed on
	// when no path did better.
	var alert *attempt
	drop := func(a *attempt) {
		if a != nil && a.conn != nil {
			a.conn.Close()
			a.release()
		}
	}
	engines, fetched := rest, listed
	slot, capped := false, false
	defer func() {
		if slot {
			o.leave(dest)
		}
	}()

	start := func(p path) {
		launched++
		go func() { results <- o.try(ctx, dest, p, hello) }()
	}
	escalate := func() {
		if !fetched {
			engines, fetched = tryFor(o.opt.Engines(), name), true
		}
		if next >= len(engines) || launched >= cap(results) || capped {
			return
		}
		// An alert says that the line is not stalled, not that the name is
		// blocked: worth the next engine, but not somebody else's tunnel.
		answered := alert != nil && !engines[next].Tunnel
		if next >= 1 && !evidence && !answered && !o.opt.EscalateOnSilence {
			return
		}
		if engines[next].Resting && launched > received && time.Since(began) < restingAfter {
			return // the hedge comes back to it, and so does the last attempt that fails
		}
		if !slot {
			if slot = o.enter(dest); !slot {
				capped = true
				if n := o.capped.Add(1); n == 1 || n%100 == 0 {
					o.opt.Log.Warn("racing cap reached for one destination: possible routing loop; not using engines", "dest", dest, "times", n)
				}
				return
			}
		}
		next++
		start(enginePath(engines[next-1], ip, port))
	}
	var refused []outcome // the engines' alerts, for the report
	fail := func(f outcome) {
		failures = append(failures, f)
		ev := blockEvidence(f.err) || (errors.Is(f.err, errDecoyTaken) && alert == nil) || (listed && !isTimeout(f.err))
		if f.name == "direct" {
			ev = directEvidence(f.err)
			blocked = blocked || ev
		}
		evidence = evidence || ev
	}
	if leadFailed != nil {
		fail(*leadFailed)
		escalate()
	} else {
		// On a line that lost the ClientHello four times the answer comes
		// after some 15 s, and without us the program would still be there.
		lead.patient = true
		start(lead)
	}

	first := o.opt.Hedge
	if listed {
		first *= 2 // see Options.Listed
	}
	hedge := time.NewTimer(first)
	defer hedge.Stop()

loop:
	for received < launched {
		select {
		case a := <-results:
			received++
			if a.err == nil && fatalAlert(a.first) && (listed || a.name != lead.name) {
				refused = append(refused, outcome{name: a.name, err: errAlert, took: a.took, connected: true})
				if alert == nil {
					alert = a
				} else {
					drop(a)
				}
				evidence = evidence || listed
				escalate()
				continue
			}
			if a.err == nil {
				win = a
				break loop
			}
			fail(outcome{name: a.name, err: a.err, took: a.took, connected: a.connected})
			escalate()
		case <-hedge.C:
			escalate()
			hedge.Reset(o.opt.Hedge)
		case <-o.ctx.Done():
			break loop
		}
	}
	if win == nil && o.ctx.Err() == nil {
		win, alert = alert, nil // no path did better
	}
	for _, f := range refused {
		if win != nil && win.name != f.name {
			failures = append(failures, f)
		}
	}
	cancel()
	drop(alert)
	if pending := launched - received; pending > 0 {
		go func() {
			for i := 0; i < pending; i++ {
				drop(<-results)
			}
		}()
	}
	if win != nil && len(failures) == 0 && win.name == lead.name {
		return win, nil, false, false // served by the lead attempt alone: nothing to report
	}
	report = make(map[string]string, len(failures)+1)
	for _, f := range failures {
		report[f.name] = f.String()
	}
	if win == nil {
		ladder := len(engines)
		if listed {
			ladder++ // the lead is an engine as well
		}
		return nil, report, turnedAway(failures, ladder, fetched), blocked
	}
	report[win.name] = fmt.Sprintf("ok %dms", win.took.Milliseconds())
	return win, report, false, blocked
}

// turnedAway reports whether the server itself rejected the flow on every
// path there is: each engine of the ladder was tried, opened the connection
// upstream and got an answer that was not silence. One engine that was down,
// never started or ran out of time leaves the question open: it may be the
// one that opens this destination (seen: the name parked for ten minutes
// because the engine that works was restarting for a second).
func turnedAway(failures []outcome, engines int, fetched bool) bool {
	if !fetched || engines == 0 {
		return false
	}
	n := 0
	for _, f := range failures {
		if f.name == "direct" {
			continue
		}
		if !f.connected || isTimeout(f.err) {
			return false
		}
		if errors.Is(f.err, errCutInFlight) || errors.Is(f.err, errDecoyTaken) {
			return false // the server answered: what failed is the way there, another path may pass
		}
		n++
	}
	return n == engines
}

var errInjected = errors.New("non-TLS reply to ClientHello")

// errAlert marks an engine that brought back a fatal TLS alert where another
// path was taken: the event says so, and for a listed name's own engine the
// entry gets another look at once.
var errAlert = errors.New("the server answered with a TLS alert")

// errCutInFlight marks an attempt the server answered and something on the
// way cut while the rest of the server's first flight was coming: the DPI
// that resets a TLS 1.2 flow at the certificate. It wraps what ended the
// read.
var errCutInFlight = errors.New("cut during the server's first flight")

// errDecoyTaken marks an attempt through a decoy engine (Engine.Decoy) that was
// answered for the decoy: the server is there, this engine does not reach it
// with the client's ClientHello.
var errDecoyTaken = errors.New("the server answered the decoy ClientHello")

// decoyTaken reports whether reply, the server's first record on an attempt
// through a decoy engine, answers the decoy instead of hello: a TLS 1.3
// ServerHello with another session ID (a server sends back the one it was
// sent), or a fatal handshake_failure or unrecognized_name alert, which is
// what a server says to a name it does not serve. A TLS 1.2 answer names
// nothing of the ClientHello and cannot be told apart.
func decoyTaken(hello, reply []byte) bool {
	if len(reply) < 7 {
		return false
	}
	if reply[0] == 0x15 {
		return fatalAlert(reply) && (reply[6] == 40 || reply[6] == 112)
	}
	got, tls13, ok := sni.ServerSession(reply)
	if !ok || !tls13 {
		return false
	}
	want, ok := sni.SessionID(hello)
	return ok && !bytes.Equal(got, want)
}

// fatalAlert reports whether reply is an alert that ends the handshake.
func fatalAlert(reply []byte) bool {
	return len(reply) >= 7 && reply[0] == 0x15 && reply[3] == 0 && reply[4] == 2 && reply[5] == 2
}

// isTimeout reports whether err is silence (a deadline) rather than an answer.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.ErrNoProgress) || (errors.As(err, &ne) && ne.Timeout())
}

// tlsPrefix reports whether b (at least one byte) can still be the start of a
// TLS handshake or alert record.
func tlsPrefix(b []byte) bool {
	return (b[0] == 0x16 || b[0] == 0x15) && (len(b) < 2 || b[1] == 0x03)
}

// try dials, sends the ClientHello and waits for the first server bytes. On
// success the returned attempt owns an open conn with deadlines cleared and a
// pooled buffer holding the bytes (release it when they are written).
//
// For a client that offers TLS 1.2 at most it waits for the server's whole
// first flight instead: the certificate then travels unencrypted, and a DPI
// may cut the connection when it sees a blocked name in it, after the server's
// first bytes have already come. Judged on those, the attempt would pass while
// the client's handshake fails, and the next engine would never be tried.
func (o *Observer) try(ctx context.Context, dest string, p path, hello []byte) *attempt {
	t0 := time.Now()
	a := &attempt{name: p.name}
	fail := func(err error) *attempt {
		a.err, a.took = err, time.Since(t0)
		if a.conn != nil {
			a.conn.Close()
			a.conn = nil
		}
		a.release()
		return a
	}

	if random, ok := sni.Random(hello); ok {
		id := sentHello{random, dest}
		o.sending(id, 1)
		defer o.sending(id, -1)
	}
	connect, firstByte := o.opt.ConnectTimeout, o.opt.FirstByte
	if p.patient {
		connect, firstByte = 2*connect, 2*firstByte
	}
	dctx, cancel := context.WithTimeout(ctx, connect)
	conn, err := p.dial(dctx)
	cancel()
	if err != nil {
		return fail(err)
	}
	a.conn, a.connected = conn, true
	// Cancelling the race must unblock the I/O below.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if ctx.Err() != nil {
		// Cancelled before the deadline above was set: it wrote over the one
		// that was to unblock the write below.
		return fail(context.Canceled)
	}
	if _, err := conn.Write(hello); err != nil {
		return fail(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(firstByte))
	if ctx.Err() != nil {
		// The same for the read below.
		return fail(context.Canceled)
	}
	a.buf = helloBufPool.Get().(*[]byte)
	buf := *a.buf
	// A real server answers a ClientHello with a handshake record or an alert.
	// Judge only once a whole record header (5 bytes) is in: the first segment
	// may be shorter, and a valid prefix is not a reason to give up.
	n := 0
	for idle := 0; n < 5; {
		m, err := conn.Read(buf[n:])
		n += m
		if n > 0 && !tlsPrefix(buf[:n]) {
			return fail(errInjected)
		}
		if n >= 5 {
			break
		}
		if err != nil {
			return fail(err)
		}
		if m == 0 {
			if idle++; idle >= 100 {
				return fail(io.ErrNoProgress)
			}
		}
	}
	if p.decoy {
		// Whose ClientHello this answers shows only in the whole first record,
		// which comes in the same round trip. A connection that ends inside
		// it is not one to hand to the client while another engine may open.
		for idle, want := 0, min(5+(int(buf[3])<<8|int(buf[4])), len(buf)); n < want; {
			m, err := conn.Read(buf[n:])
			n += m
			if n >= want {
				break
			}
			if err != nil {
				return fail(fmt.Errorf("%w: %w", errCutInFlight, err))
			}
			if m == 0 {
				if idle++; idle >= 100 {
					return fail(io.ErrNoProgress)
				}
			}
		}
		if decoyTaken(hello, buf[:n]) {
			return fail(errDecoyTaken)
		}
	}
	if !sni.OffersTLS13(hello) {
		// The rest of the flight comes in the same round trip, so waiting for
		// it costs no time. A buffer full before the end is taken as it is.
		for idle := 0; !serverFlightDone(buf[:n]) && n < len(buf); {
			m, err := conn.Read(buf[n:])
			n += m
			if serverFlightDone(buf[:n]) {
				break
			}
			if err != nil {
				return fail(fmt.Errorf("%w: %w", errCutInFlight, err))
			}
			if m == 0 {
				if idle++; idle >= 100 {
					return fail(io.ErrNoProgress)
				}
			}
		}
	}
	if !stop() {
		// The race was cancelled under us: the deadline poison may have landed.
		return fail(context.Canceled)
	}
	_ = conn.SetDeadline(time.Time{})
	a.first, a.took = buf[:n], time.Since(t0)
	return a
}

// serverFlightDone reports whether b, the server's bytes so far on a TLS 1.2
// handshake, hold its whole first flight: a ServerHelloDone, a
// ChangeCipherSpec (a resumed session, no certificate), an alert, or anything
// that is not a handshake record. Handshake messages may span records.
func serverFlightDone(b []byte) bool {
	var hs []byte
	for len(b) >= 5 {
		typ, n := b[0], int(b[3])<<8|int(b[4])
		if typ != 0x16 {
			return true
		}
		if len(b)-5 < n {
			break // the record is still on its way
		}
		hs = append(hs, b[5:5+n]...)
		b = b[5+n:]
	}
	for len(hs) >= 4 {
		if hs[0] == 0x0e { // ServerHelloDone
			return true
		}
		n := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if len(hs)-4 < n {
			break
		}
		hs = hs[4+n:]
	}
	return false
}

// localBuffer is how much one connection may hold in each direction on its way
// through this machine, between sing-box, us and an engine. macOS lets every
// socket buffer grow to 4 MB, and a loopback connection fills it at once,
// however slow the line behind it is: an upload was taken in whole while the
// line had most of it still to carry, the program stood at 100 % and waited for
// an answer until it gave up. This much still passes 1 GB/s.
const localBuffer = 128 << 10

// keepSmall holds a local connection to localBuffer. Only on macOS, where this
// was measured.
func keepSmall(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok && runtime.GOOS == "darwin" {
		_ = tc.SetReadBuffer(localBuffer)
		_ = tc.SetWriteBuffer(localBuffer)
	}
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	c.Close()
}

// bufPool holds relay buffers, one per direction of a flow that is moving
// data (copyIdle gives it back while its side waits; elsewhere a flow keeps
// both for its whole life), so their size multiplies by the flow count.
// 16 KiB matches the largest TLS record: a bigger buffer only adds memory,
// since a read rarely returns more than one record's worth anyway.
var bufPool = sync.Pool{New: func() any { b := make([]byte, 16<<10); return &b }}

// relay shuttles bytes both ways. A clean EOF half-closes the other side; an
// error tears both down (a reset as a reset, see passReset), and so does
// Close: only the client's socket is tracked, and after a client that
// half-closed the copy from the server reads on with nothing left to wake it
// (seen: a shutdown that waited on one such flow for as long as its server
// kept the connection).
func (o *Observer) relay(a, b net.Conn) {
	stop := context.AfterFunc(o.ctx, func() {
		a.Close()
		b.Close()
	})
	defer stop()
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		var err error
		if tc, ok := src.(*net.TCPConn); ok && idleCopy {
			err = copyIdle(dst, tc)
		} else {
			bp := bufPool.Get().(*[]byte)
			// Bare, so that the pooled buffer is the one used: a *net.TCPConn
			// offers ReadFrom and WriteTo, which io.CopyBuffer prefers and
			// which, where the system has nothing faster (macOS, Windows), copy
			// through a buffer of their own, 32 KiB allocated for each
			// direction of each flow.
			_, err = io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, *bp)
			bufPool.Put(bp)
		}
		if err != nil {
			passReset(err, a, b)
			a.Close()
			b.Close()
			return
		}
		closeWrite(dst)
	}
	wg.Add(2)
	go cp(a, b)
	cp(b, a) // on the flow's own goroutine, which would only wait: one stack less per flow
	wg.Wait()
	a.Close()
	b.Close()
}
