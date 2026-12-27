package warp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

const (
	serviceJob   = "system/com.cloudflare.1dot1dot1dot1.macos.warp.daemon"
	servicePlist = "/Library/LaunchDaemons/com.cloudflare.1dot1dot1dot1.macos.warp.daemon.plist"
	appName      = "Cloudflare WARP"
)

func launchctl(ctx context.Context, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, runMax)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/launchctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl %s: %w (%s)", args[0], err, firstLine(out))
	}
	return nil
}

func running() bool { return launchctl(context.Background(), "print", serviceJob) == nil }

func start(ctx context.Context) error {
	if err := restore(ctx); err != nil {
		return err
	}
	// Only the next start of the computer looks at this.
	return launchctl(ctx, "disable", serviceJob)
}

func stop(ctx context.Context) error {
	err := launchctl(ctx, "disable", serviceJob)
	if !running() {
		return err
	}
	err = launchctl(ctx, "bootout", serviceJob)
	// bootout may return before the job is gone, and a start that still finds
	// it there would start nothing.
	for end := time.Now().Add(10 * time.Second); running(); {
		if ctx.Err() != nil || time.Now().After(end) {
			return errors.Join(err, errors.New("WARP's service did not stop"))
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil
}

func restore(ctx context.Context) error {
	// First: launchd loads no job that is disabled.
	if err := launchctl(ctx, "enable", serviceJob); err != nil {
		return err
	}
	if running() {
		return nil
	}
	return launchctl(ctx, "bootstrap", "system", servicePlist)
}

func appOpen() bool {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return false
	}
	for i := range procs {
		if name, _, _ := bytes.Cut(procs[i].Proc.P_comm[:], []byte{0}); string(name) == appName {
			return true
		}
	}
	return false
}

func busy(ctx context.Context, port int) bool {
	ctx, cancel := context.WithTimeout(ctx, runMax)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/lsof", "-nP", "-t", "-iTCP@127.0.0.1:"+strconv.Itoa(port), "-sTCP:ESTABLISHED").Output()
	if len(bytes.TrimSpace(out)) > 0 {
		return true
	}
	// Exit status 1 with nothing printed is "no such socket".
	e, ok := err.(*exec.ExitError)
	return err != nil && (!ok || e.ExitCode() != 1 || ctx.Err() != nil)
}

// noLogin has nothing to do for root: the login item is the user's, and the
// menu bar app takes it out (macos-app/Sources/Warp.swift).
func noLogin() {}
