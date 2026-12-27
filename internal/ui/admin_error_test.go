package ui

import "testing"

// What the page shows of a command that failed under the administrator prompt.
func TestPlainError(t *testing.T) {
	for in, want := range map[string]string{
		"0:112: execution error: Stopping the service...\rerror: not removed: busy (3)":  "not removed: busy",
		"0:98: execution error: Could not find service \"x\" in domain for system (113)": `Could not find service "x" in domain for system`,
		"0:9: execution error: Servis durduruluyor\rhata: biri\rhata: öteki (1)":         "öteki",
		"osascript: no such file": "osascript: no such file",
		"error: at once":          "at once",
	} {
		if got := plainError(in); got != want {
			t.Errorf("plainError(%q) = %q, want %q", in, got, want)
		}
	}
}
