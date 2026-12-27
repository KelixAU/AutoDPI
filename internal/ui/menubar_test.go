package ui

import (
	"strings"
	"testing"
)

// The app's looks are its own preferences, switched from the page at once;
// where there are none the page has no such switches.
func TestLookSwitches(t *testing.T) {
	h := newHarness(t)
	if c, _ := h.do(t, "POST", "/api/look", `{"name":"color","on":true}`, nil); c != 404 {
		t.Errorf("without the app's preferences: %d", c)
	}
	if _, b := h.do(t, "GET", "/api/config", "", nil); strings.Contains(b, `"looks"`) {
		t.Errorf("config offers the switches where there are none: %s", b)
	}
	prefs := map[string]bool{"color": false, "text": false}
	h.srv.Looks = func() map[string]bool {
		out := map[string]bool{}
		for k, v := range prefs {
			out[k] = v
		}
		return out
	}
	h.srv.SetLook = func(name string, on bool) error { prefs[name] = on; return nil }
	if _, b := h.do(t, "GET", "/api/config", "", nil); !strings.Contains(b, `"looks":{"color":false,"text":false}`) {
		t.Errorf("config does not show the switches: %s", b)
	}
	if c, b := h.do(t, "POST", "/api/look", `{"name":"text","on":true}`, nil); c != 200 || !strings.Contains(b, `"text":true`) || !prefs["text"] {
		t.Errorf("text on: %d %s", c, b)
	}
	if c, _ := h.do(t, "POST", "/api/look", `{"name":"size","on":true}`, nil); c != 400 {
		t.Errorf("unknown setting: %d", c)
	}
	if prefs["color"] {
		t.Error("color changed with text")
	}
}

// "Try the states" goes to the service as maint show-state with the state.
func TestShowStateGoesToTheService(t *testing.T) {
	h := newHarness(t)
	h.do(t, "POST", "/api/show-state", `{"state":"error"}`, nil)
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.reqs {
		if r.Cmd == "maint" && r.Action == "show-state" && r.State == "error" {
			return
		}
	}
	t.Fatalf("not sent to the service: %+v", h.reqs)
}
