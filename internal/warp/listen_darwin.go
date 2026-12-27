package warp

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// listenerIsWARP reports whether every socket listening where a connection to
// 127.0.0.1:port lands belongs to a root process started from inside the app
// whose warp-cli Find checked. lsof names the processes (libproc's socket
// questions need cgo); the kernel is then asked about each. Not netstat:
// started by a program it printed no TCP socket at all on macOS 27.
func listenerIsWARP(ctx context.Context, cli string, port int) bool {
	// Nothing there (WARP disconnected): no program to start for that.
	c, err := (&net.Dialer{Timeout: 300 * time.Millisecond}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return false
	}
	c.Close()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Exit status 1 with nothing printed is "no such socket". An error with
	// text is a list that may have been cut short (the time limit): a
	// listener missing from it must not pass unseen.
	out, err := exec.CommandContext(ctx, "/usr/sbin/lsof", "-nP", "-iTCP:"+strconv.Itoa(port), "-sTCP:LISTEN", "-Fpn").Output()
	if err != nil {
		return false
	}
	pids := listenerPIDs(string(out), port)
	if len(pids) == 0 {
		return false
	}
	inApp := filepath.Dir(filepath.Dir(filepath.Dir(cli))) + "/Contents/"
	for _, pid := range pids {
		if !rootProgramIn(pid, inApp) {
			return false
		}
	}
	return true
}

// listenerPIDs reads `lsof -Fpn` (a line "p<pid>" for each process, then
// "n<address>" for each of its sockets) for the sockets listening on
// 127.0.0.1:port or on every address at port, and returns their processes.
func listenerPIDs(text string, port int) []int {
	local, all := "127.0.0.1:"+strconv.Itoa(port), "*:"+strconv.Itoa(port)
	var pids []int
	pid := 0
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		ln := sc.Text()
		switch {
		case strings.HasPrefix(ln, "p"):
			var err error
			if pid, err = strconv.Atoi(ln[1:]); err != nil || pid <= 0 {
				return nil // a line not understood: no answer rather than a wrong one
			}
		case strings.HasPrefix(ln, "n") && (ln[1:] == local || ln[1:] == all):
			if pid == 0 {
				return nil
			}
			if !slices.Contains(pids, pid) {
				pids = append(pids, pid)
			}
		}
	}
	return pids
}

// rootProgramIn reports whether the process runs as root (real and effective)
// and was started from a program inside the app.
func rootProgramIn(pid int, inApp string) bool {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || int(kp.Proc.P_pid) != pid || kp.Eproc.Pcred.P_ruid != owner || kp.Eproc.Ucred.Uid != owner {
		return false
	}
	// kern.procargs2: the argument count, then the path the program was
	// started from.
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(raw) < 5 {
		return false
	}
	end := bytes.IndexByte(raw[4:], 0)
	if end <= 0 {
		return false
	}
	exe := string(raw[4 : 4+end])
	return strings.HasPrefix(exe, inApp) && filepath.Clean(exe) == exe
}
