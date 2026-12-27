package warp

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"
)

// cliPath asks Windows for Program Files and does not read it from the
// environment, which the user can set: a removal runs what is found there as
// administrator.
func cliPath() string {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DEFAULT)
	if err != nil {
		dir = `C:\Program Files`
	}
	return filepath.Join(dir, "Cloudflare", "Cloudflare WARP", "warp-cli.exe")
}

// trusted reports whether the program is there. Program Files is writable by
// administrators only, so nothing more is asked.
func trusted(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

// pin has nothing to hold here: in Program Files the name is the program.
func pin(path string) (string, func(), error) { return path, func() {}, nil }

// hide keeps a console window from flashing up.
func hide(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
}
