package ui

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// "Hide site names": no name may be left in an event, and what is no name
// (addresses, versions, times) stays readable.
func TestVeilHidesNamesOnly(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node")
	}
	src, err := os.ReadFile(filepath.Join("web", "common.js"))
	if err != nil {
		t.Fatal(err)
	}
	js := regexp.MustCompile(`(?m)^const (NAMES|DOTS|veil) = .*$`).FindAllString(string(src), -1)
	if len(js) != 3 {
		t.Fatalf("found %d of the 3 lines in common.js", len(js))
	}
	for in, want := range map[string]string{
		"example.com":           "••••••",
		"cdn-1.a_b.example.com": "••••••",
		"xn--rnek-4qa.com.tr":   "••••••",
		"listed for example.com, opened via ciadpi, direct reset 63ms": "listed for ••••••, opened via ciadpi, direct reset 63ms",
		"en0: resolver -> 172.19.0.2, answered by DoH":                 "en0: resolver -> 172.19.0.2, answered by DoH",
		"opens it only with TLS 1.3, after 1.5s":                       "opens it only with TLS 1.3, after 1.5s",
	} {
		cmd := exec.Command(node, "-e", strings.Join(js, "\n")+"\nprocess.stdout.write(veil(process.argv[1]))", in)
		if out, err := cmd.Output(); err != nil || string(out) != want {
			t.Errorf("%q: %q (%v), want %q", in, out, err, want)
		}
	}
}
