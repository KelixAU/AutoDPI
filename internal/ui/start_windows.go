package ui

import (
	"errors"
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/Shuushi0/AutoDPI/internal/i18n"
	"github.com/Shuushi0/AutoDPI/internal/paths"
)

// HostActions are what a plain `autodpi ui` can do to the installed service
// beside talking to it (Server.Tray). On Windows the rest (the emergency
// brake, removing) is the tray app's, which serves the page there.
func HostActions(paths.Set) map[string]func() error {
	return map[string]func() error{"start-service": StartService}
}

// StartService starts the installed service through a UAC prompt: the tray
// app's "Start the service", and the compact view's start button in a plain
// `autodpi ui`.
func StartService() error {
	sc := "sc.exe"
	if sys, err := windows.GetSystemDirectory(); err == nil {
		sc = filepath.Join(sys, sc) // not from PATH: this runs elevated
	}
	code, err := RunElevated(sc, "start "+paths.ServiceName, true)
	if errors.Is(err, windows.ERROR_CANCELLED) {
		return errors.New(i18n.T("yönetici izni verilmedi, servis başlatılmadı", "administrator permission was not given; the service was not started"))
	}
	if err != nil {
		return fmt.Errorf(i18n.T("servis başlatılamadı: %w", "the service did not start: %w"), err)
	}
	// sc.exe ends with the service manager's error: disabled, its program gone.
	if e := windows.Errno(code); e != 0 && e != windows.ERROR_SERVICE_ALREADY_RUNNING {
		return fmt.Errorf(i18n.T("servis başlatılamadı: %w (%d)", "the service did not start: %w (%d)"), e, code)
	}
	return nil
}
