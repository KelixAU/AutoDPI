package netid

import (
	"context"
	"log/slog"
	"testing"
	"time"
)

// onMessage runs hook when a record with msg is logged.
type onMessage struct {
	slog.Handler
	msg  string
	hook func()
}

func (h onMessage) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == h.msg {
		h.hook()
	}
	return nil
}

// The AS lookup lands and, before its change is handed on, the poll sees the
// Mac on another network. OnChange is called from the poll's goroutine and from
// the lookup's: the lookup's (provisional -> AS) arrived after the poll's (AS ->
// the new network), so the last change the daemon heard named the network it
// had left. The daemon kept that network's open names for the observer (a name
// open there went direct here, unescalated) until the next change.
func TestChangesArriveInTheOrderTheyHappened(t *testing.T) {
	f := &fakeNet{route: "en0|10.0.0.1", asn: map[string]int{"en0|10.0.0.1": 9121, "en5|172.20.10.1": 15897}, block: make(chan struct{})}
	m := f.monitor()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	moved := false
	m.Log = slog.New(onMessage{Handler: slog.NewTextHandler(nopWriter{}, nil), msg: "network identified", hook: func() {
		if moved {
			return
		}
		moved = true
		// The route moves now and the monitor's own goroutine polls it.
		f.setRoute("en5|172.20.10.1")
		go m.poll(ctx)
		deadline := time.Now().Add(300 * time.Millisecond)
		for time.Now().Before(deadline) {
			f.mu.Lock()
			n := len(f.changes)
			f.mu.Unlock()
			if n >= 2 {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}})
	m.poll(ctx) // provisional en0, its lookup waiting
	close(f.block)
	waitFor(t, func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return len(f.changes) >= 3
	})
	time.Sleep(100 * time.Millisecond)
	f.mu.Lock()
	changes := append([]struct{ old, cur Info }(nil), f.changes...)
	f.mu.Unlock()
	for i := 1; i < len(changes); i++ {
		if changes[i].old.Key != changes[i-1].cur.Key {
			t.Errorf("change %d is from %s, the one before it went to %s", i, changes[i].old.Key, changes[i-1].cur.Key)
		}
	}
	if last, cur := changes[len(changes)-1].cur.Key, m.Current().Key; last != cur {
		t.Fatalf("the last change named %s, the network is %s", last, cur)
	}
}

type nopWriter struct{}

func (nopWriter) Write(b []byte) (int, error) { return len(b), nil }
