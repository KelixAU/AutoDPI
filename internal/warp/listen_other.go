//go:build !darwin && !windows

package warp

import "context"

// listenerIsWARP is never so here: WARP's proxy is only an engine on macOS and
// Windows.
func listenerIsWARP(context.Context, string, int) bool { return false }
