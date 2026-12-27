package daemon

import (
	"context"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Shuushi0/AutoDPI/internal/config"
	"github.com/Shuushi0/AutoDPI/internal/observer"
	"github.com/Shuushi0/AutoDPI/internal/paths"
	"github.com/Shuushi0/AutoDPI/internal/singbox"
	"github.com/Shuushi0/AutoDPI/internal/store"
	"github.com/Shuushi0/AutoDPI/internal/warp"
)

// WARP's proxy as an engine: last whatever the file says, on WARP's own port,
// and with WARP's own traffic kept out of the capture.
func TestWarpProxyEngine(t *testing.T) {
	cfg := config.Default()
	cfg.Engines, cfg.WarpProxyPort = []string{"warp", "tlsrec"}, 40000
	d := New(cfg, paths.Set{}, "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := d.planEngines(); err != nil {
		t.Fatal(err)
	}
	e := d.eng()
	if len(e) != 2 || e[0].Name != "tlsrec" || e[1].Name != "warp" || e[1].Kind != singbox.Socks || e[1].Port != 40000 {
		t.Fatalf("engines %+v", e)
	}
	if procs, domains := d.warpDirect(); !slices.Equal(procs, warp.Processes()) || !slices.Equal(domains, warp.Domains()) || len(procs)+len(domains) == 0 {
		t.Fatalf("warpDirect = %v, %v", procs, domains)
	}
	d.warpOut.Store(false) // WARP's own proxy found there (watchWarp)
	if !d.observerEngines()[1].Tunnel {
		t.Fatal("the observer does not know warp is the tunnel")
	}
}

// A program that is not WARP listening on WARP's port is not the warp engine:
// nothing authenticates the engine, and it would be handed the destinations
// and names of the sites listed for it. Once WARP's own proxy is back the
// engine is used again.
func TestAStandInOnWarpsPortIsNotTheEngine(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	find := warp.Find
	t.Cleanup(func() { warp.Find = find })
	warp.Find = func() string { return "/Applications/Cloudflare WARP.app/Contents/Resources/warp-cli" }

	dir := t.TempDir()
	cfg := config.Default()
	cfg.Engines, cfg.WarpProxyPort = []string{"tlsrec", "warp"}, ln.Addr().(*net.TCPAddr).Port
	d := New(cfg, paths.Set{Run: dir}, "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if d.st, err = store.Open(filepath.Join(dir, "state.json")); err != nil {
		t.Fatal(err)
	}
	if err := d.planEngines(); err != nil {
		t.Fatal(err)
	}
	offered := func() bool {
		return slices.ContainsFunc(d.observerEngines(), func(e observer.Engine) bool { return e.Name == "warp" })
	}
	d.watchWarp(context.Background())
	if offered() || d.warpStatus().Connected {
		t.Fatalf("a listener that is not WARP's is the engine (connected %v)", d.warpStatus().Connected)
	}

	// Who listens there is asked with a program of its own: not on every pass
	// while the same stand-in stays, whether a site is listed for WARP or not.
	listens := warpListens
	t.Cleanup(func() { warpListens = listens })
	looks := 0
	warpListens = func(context.Context, int) bool { looks++; return true }
	for _, listed := range []bool{false, true} {
		d.warpListed.Store(listed)
		for range 5 {
			d.watchWarp(context.Background())
		}
	}
	if looks != 0 || offered() {
		t.Fatalf("%d looks within a minute of the last one", looks)
	}

	d.warpSeen = d.warpSeen.Add(-warpLookAgain)
	d.watchWarp(context.Background())
	if !offered() || !d.warpStatus().Connected {
		t.Fatal("WARP's own proxy is not used again")
	}
}

// A ladder of which nothing can run here (only warp, with no proxy to run on)
// runs on the default ladder and says so, instead of a start that fails and is
// made again every ten seconds.
func TestNoUsableEngineRunsOnTheDefaultLadder(t *testing.T) {
	cfg := config.Default()
	cfg.Engines = []string{"warp"}
	d := New(cfg, paths.Set{}, "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := d.planEngines(); err != nil {
		t.Fatal(err)
	}
	if names := d.engineNames(); len(names) == 0 || slices.Contains(names, "warp") || d.configLine(func(_, en string) string { return en }) == "" {
		t.Fatalf("engines %v, status line %q", names, d.configLine(func(_, en string) string { return en }))
	}
}
