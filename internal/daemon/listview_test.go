package daemon

import "testing"

// The observer's question about the list, on every system the daemon runs on
// (the tests that drive a whole daemon are not built on Windows).
func TestListedEntryLookup(t *testing.T) {
	d := &Daemon{}
	if dom, eng := d.listedEntry("discord.com"); dom != "" || eng != "" {
		t.Fatalf("no list yet: %q %q", dom, eng)
	}
	d.listCur.Store(&listView{
		names: []string{"tlsrec", "ciadpi", "tlsspoof"},
		entries: map[string]listed{
			"discord.com":         {engine: 1},
			"cdn.discord.com":     {engine: 2, manual: true},
			"eu.cdn.discord.com":  {engine: 0, manual: true},
			"example.org":         {engine: 0, manual: true},
			"media.example.org":   {engine: 1},
			"direct.discord.com":  {engine: 1},
			"placeholder.invalid": {engine: 0},
		},
		direct: []string{"direct.discord.com"},
	})
	cases := []struct{ name, dom, engine string }{
		{"discord.com", "discord.com", "ciadpi"},
		{"updates.discord.com", "discord.com", "ciadpi"},
		{"cdn.discord.com", "cdn.discord.com", "tlsspoof"},
		{"x.cdn.discord.com", "cdn.discord.com", "tlsspoof"},
		{"eu.cdn.discord.com", "eu.cdn.discord.com", "tlsrec"}, // the nearest manual entry
		{"a.eu.cdn.discord.com", "eu.cdn.discord.com", "tlsrec"},
		{"media.example.org", "example.org", "tlsrec"}, // a manual entry before an automatic one
		{"notdiscord.com", "", ""},                     // a label boundary
		{"com", "", ""},
		{"", "", ""},
		{"direct.discord.com", "", ""}, // direct_domains
		{"a.direct.discord.com", "", ""},
	}
	for _, c := range cases {
		if dom, eng := d.listedEntry(c.name); dom != "" || eng != "" {
			t.Errorf("capture down: listedEntry(%q) = %q, %q", c.name, dom, eng)
		}
	}
	d.capUp.Store(true)
	for _, c := range cases {
		if dom, eng := d.listedEntry(c.name); dom != c.dom || eng != c.engine {
			t.Errorf("listedEntry(%q) = %q, %q, want %q, %q", c.name, dom, eng, c.dom, c.engine)
		}
		if got := d.listedEngine(c.name); got != c.engine {
			t.Errorf("listedEngine(%q) = %q, want %q", c.name, got, c.engine)
		}
	}
}
