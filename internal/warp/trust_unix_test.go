//go:build !windows

package warp

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A name that only leads to a root-owned program is not that program: the
// folder it is in belongs to whoever made the link.
func TestALinkToRootsProgramIsNotTrusted(t *testing.T) {
	const roots = "/bin/ls"
	fi, err := os.Stat(roots)
	if err != nil {
		t.Skip(err)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
		t.Skipf("%s is not root's alone here", roots)
	}
	dir := filepath.Join(t.TempDir(), "Cloudflare WARP.app", "Contents", "Resources")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "warp-cli")
	if err := os.Symlink(roots, link); err != nil {
		t.Fatal(err)
	}
	if trusted(link) {
		t.Fatalf("%s -> %s is trusted: the link is not root's", link, roots)
	}
}

// The app checked by Find is not the one run later if, meanwhile, it was
// renamed away and another put at its name (/Applications lets an
// administrator's programs do that without a password).
func TestAnAppSwappedAfterTheCheckIsNotRun(t *testing.T) {
	if _, err := os.Stat("/.vol"); err != nil {
		t.Skip("no /.vol here")
	}
	owner = uint32(os.Getuid()) // stands in for root
	t.Cleanup(func() { owner = 0 })
	base := t.TempDir()
	app := filepath.Join(base, "Cloudflare WARP.app")
	cli := filepath.Join(app, "Contents", "Resources", "warp-cli")
	makeApp := func(say string, mode os.FileMode) {
		if err := os.MkdirAll(filepath.Dir(cli), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cli, []byte("#!/bin/sh\necho "+say+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{cli, filepath.Dir(cli), filepath.Dir(filepath.Dir(cli)), app} {
			if err := os.Chmod(p, mode); err != nil {
				t.Fatal(err)
			}
		}
	}
	makeApp("real", 0o755)
	if !trusted(cli) {
		t.Fatal("the real app is not trusted")
	}
	if out, err := Run(context.Background(), cli); err != nil || strings.TrimSpace(string(out)) != "real" {
		t.Fatalf("the real app's program did not run: %q %v", out, err)
	}
	if err := os.Rename(app, filepath.Join(base, "aside.app")); err != nil {
		t.Fatal(err)
	}
	makeApp("other", 0o777) // not "root's": writable by others
	if out, _ := Run(context.Background(), cli); strings.Contains(string(out), "other") {
		t.Fatalf("ran the app put at the name after the check: %q", out)
	}
}
