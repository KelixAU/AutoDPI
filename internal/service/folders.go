package service

import (
	"os"

	"github.com/Shuushi0/AutoDPI/internal/sysx"
)

// OwnFolders drops AUTODPI_HOME in a program that runs as administrator
// without having been started that way by hand. A variable of the user's own
// (HKCU\Environment) reaches a program behind the Windows permission prompt:
// any program of theirs could have had the service installed into, and then
// run as SYSTEM from, a folder it can change. `sudo AUTODPI_HOME=...` stays.
func OwnFolders() {
	if sysx.IsRoot() && os.Getenv("SUDO_UID") == "" {
		os.Unsetenv("AUTODPI_HOME")
	}
}
