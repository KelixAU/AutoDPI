//go:build !windows

package warp

import (
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// owner is who the program and its folders must belong to: root. Tests put
// their own user in.
var owner uint32 = 0

var errUntrusted = errors.New("warp-cli is not root's program in root's app")

func cliPath() string { return "/Applications/Cloudflare WARP.app/Contents/Resources/warp-cli" }

// trusted reports whether the program is root's and only root can change it,
// and the same for the three folders of the app it sits in (Resources,
// Contents, the app itself). The installer puts them there like that.
func trusted(path string) bool {
	_, release, err := pin(path)
	if err == nil {
		release()
	}
	return err == nil
}

// pin checks the program for one run and names the file that was checked by
// its volume and file number (/.vol/DEV/FILE), which no rename can change:
// /Applications lets an administrator's programs rename what is in it, root's
// app included, so one checked by name could be swapped before it is run. Each
// level from the app down is opened without following a link. The file stays
// open until release, so its number cannot pass to another meanwhile.
func pin(path string) (string, func(), error) {
	app := filepath.Dir(filepath.Dir(filepath.Dir(path)))
	rel, err := filepath.Rel(app, path)
	if err != nil {
		return "", nil, err
	}
	var held []int
	release := func() {
		for _, fd := range held {
			_ = unix.Close(fd)
		}
	}
	fd, err := unix.Open(app, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", nil, err
	}
	held = append(held, fd)
	st, ok := rootOnly(fd, unix.S_IFDIR)
	names := strings.Split(rel, "/")
	for i := 0; ok && i < len(names); i++ {
		flags, kind := unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_DIRECTORY, uint16(unix.S_IFDIR)
		if i == len(names)-1 {
			flags, kind = unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, unix.S_IFREG
		}
		if fd, err = unix.Openat(fd, names[i], flags, 0); err != nil {
			break
		}
		held = append(held, fd)
		st, ok = rootOnly(fd, kind)
	}
	if err != nil || !ok {
		release()
		return "", nil, errUntrusted
	}
	// Where the volume cannot be asked for a file by its number, the program
	// counts as not there: by name it is not run, and a client that looked
	// usable would fail at every run.
	vol := fmt.Sprintf("/.vol/%d/%d", st.Dev, st.Ino)
	var at unix.Stat_t
	if unix.Stat(vol, &at) != nil || at.Dev != st.Dev || at.Ino != st.Ino {
		release()
		return "", nil, errUntrusted
	}
	return vol, release, nil
}

// rootOnly reports whether fd is of that kind, owned by root and writable by
// nobody else.
func rootOnly(fd int, kind uint16) (unix.Stat_t, bool) {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return st, false
	}
	return st, uint16(st.Mode)&unix.S_IFMT == kind && st.Uid == owner && st.Mode&0o022 == 0
}

func hide(*exec.Cmd) {}
