package ui

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// KeepOld falls back to the temporary folder, which may be the shared /tmp:
// another account can put a link there under the name it will use (the name
// is the time, to the second). The copy must not be written through it.
func TestKeepOldDoesNotWriteThroughALink(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for s := 0; s < 3; s++ {
		name := filepath.Base(cfg) + ".broken-" + now.Add(time.Duration(s)*time.Second).Format("20060102-150405")
		if err := os.Symlink(victim, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	KeepOld(cfg, []byte("old settings"))
	if b, _ := os.ReadFile(victim); string(b) != "mine" {
		t.Fatalf("the copy was written through a link: the linked file now holds %q", b)
	}
}
