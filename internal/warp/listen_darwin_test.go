package warp

import (
	"slices"
	"testing"
)

// Every process listening where 127.0.0.1:port lands is named, one that
// listens beside WARP included: it is the one that must not pass as WARP.
func TestListenerPIDs(t *testing.T) {
	const out = "p412\nf9\nn127.0.0.1:40000\nf10\nn[::1]:40000\np977\nf5\nn*:40000\np12\nf3\nn127.0.0.1:4000\n"
	if got := listenerPIDs(out, 40000); !slices.Equal(got, []int{412, 977}) {
		t.Fatalf("listeners = %v", got)
	}
	if got := listenerPIDs("pabc\nn127.0.0.1:40000\n", 40000); got != nil {
		t.Fatalf("a line that was not understood gave %v", got)
	}
}
