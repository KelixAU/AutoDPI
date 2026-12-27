package config

import (
	"slices"
	"testing"
)

func TestWarpEngine(t *testing.T) {
	c := Default()
	c.Engines = []string{"warp", "tlsrec", "ciadpi"}
	if c.Validate() == nil {
		t.Fatal("warp without WARP's proxy port was accepted")
	}
	c.WarpProxyPort = 40000
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if !c.WarpProxy() {
		t.Fatal("WarpProxy() is false with the port set and the engine in the ladder")
	}
	if got := TunnelLast(c.Engines); !slices.Equal(got, []string{"tlsrec", "ciadpi", "warp"}) {
		t.Fatalf("TunnelLast = %v", got)
	}
}
