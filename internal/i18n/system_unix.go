//go:build !windows

package i18n

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// systemLanguage is the language the user chose: an explicit LC_ALL or
// LC_MESSAGES, then (macOS) the first of the preferred languages in System
// Settings, then LANG.
func systemLanguage() string {
	for _, k := range []string{"LC_ALL", "LC_MESSAGES"} {
		if v := os.Getenv(k); v != "" && v != "C" && v != "POSIX" {
			return v
		}
	}
	if runtime.GOOS == "darwin" {
		// The user's choice, then the Mac's own. The service is root, which has
		// none: it put its question about the missing app and its audit's
		// findings in English on a Turkish Mac.
		for _, domain := range []string{"-g", "/Library/Preferences/.GlobalPreferences"} {
			out, err := exec.Command("/usr/bin/defaults", "read", domain, "AppleLanguages").Output()
			if err != nil {
				continue
			}
			// ( "tr-TR", "en-US" )
			for _, f := range strings.FieldsFunc(string(out), func(r rune) bool { return strings.ContainsRune("()\", \n\t", r) }) {
				return f
			}
		}
	}
	return os.Getenv("LANG")
}
