package daemon

import (
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
)

// The helpers are Go programs too and, left alone, let their heaps grow to
// twice the live size before collecting. Idle machines should not pay for that.
// A GOGC already present in the daemon's environment wins, so the number can
// still be overridden from the launchd plist.
//
// No memory limit beside it: once what is in use comes near it, the collector
// never stops (measured: 85 s of CPU instead of 8 with 1,000 UDP sessions
// open, to save 11 MB).
const gcPercent = 50

// procs is how many processors the daemon and sing-box each run Go code on.
// Go takes all there are and keeps memory for every one; four carry more than
// any line this is used on (2 MB less at rest, 5 after a load, on ten).
func procs() int { return min(4, runtime.NumCPU()) }

// TuneRuntime sets the daemon's own GC pacing and processors.
func TuneRuntime() {
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(gcPercent)
	}
	if os.Getenv("GOMAXPROCS") == "" {
		runtime.GOMAXPROCS(procs())
	}
}

// helperGoEnv is the extra environment for sing-box: the same, as the
// variables its Go runtime reads at start.
func helperGoEnv() []string {
	var env []string
	if os.Getenv("GOGC") == "" {
		env = append(env, fmt.Sprintf("GOGC=%d", gcPercent))
	}
	if os.Getenv("GOMAXPROCS") == "" {
		env = append(env, fmt.Sprintf("GOMAXPROCS=%d", procs()))
	}
	return env
}
