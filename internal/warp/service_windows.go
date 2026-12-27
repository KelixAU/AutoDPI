package warp

import (
	"context"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/Shuushi0/AutoDPI/internal/sysx"
)

const (
	serviceName = "CloudflareWARP"
	appName     = "Cloudflare WARP.exe"
)

// withService runs f on the client's service.
func withService(f func(*mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("open service %s: %w", serviceName, err)
	}
	defer s.Close()
	return f(s)
}

// running counts a service on its way up. It reads the state with no more than
// the right to ask for it.
func running() bool {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(m)
	name, err := windows.UTF16PtrFromString(serviceName)
	if err != nil {
		return false
	}
	h, err := windows.OpenService(m, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(h)
	var st windows.SERVICE_STATUS
	return windows.QueryServiceStatus(h, &st) == nil && (st.CurrentState == windows.SERVICE_RUNNING || st.CurrentState == windows.SERVICE_START_PENDING)
}

// startType sets whether Windows starts the service with the computer.
func startType(s *mgr.Service, want uint32) error {
	c, err := s.Config()
	if err != nil || c.StartType == want {
		return err
	}
	c.StartType = want
	return s.UpdateConfig(c)
}

func run(ctx context.Context, want uint32) error {
	return withService(func(s *mgr.Service) error {
		if err := startType(s, want); err != nil {
			return err
		}
		// On its way up it cannot be started a second time.
		if st, err := s.Query(); err != nil || st.State != svc.Running && st.State != svc.StartPending {
			if err := s.Start(); err != nil {
				return err
			}
		}
		return reach(ctx, s, svc.Running)
	})
}

func start(ctx context.Context) error   { return run(ctx, mgr.StartManual) }
func restore(ctx context.Context) error { return run(ctx, mgr.StartAutomatic) }

func stop(ctx context.Context) error {
	return withService(func(s *mgr.Service) error {
		if err := startType(s, mgr.StartManual); err != nil {
			return err
		}
		if st, err := s.Query(); err != nil || st.State != svc.Stopped && st.State != svc.StopPending {
			if _, err := s.Control(svc.Stop); err != nil {
				return err
			}
		}
		return reach(ctx, s, svc.Stopped)
	})
}

// reach waits until the service is in the state.
func reach(ctx context.Context, s *mgr.Service, want svc.State) error {
	for end := time.Now().Add(runMax); ; {
		st, err := s.Query()
		if err != nil || st.State == want {
			return err
		}
		if time.Now().After(end) {
			return fmt.Errorf("service %s is in state %d", serviceName, st.State)
		}
		select {
		case <-time.After(100 * time.Millisecond):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func appOpen() bool { return sysx.ProcessRunning(appName) }

const tcpTableOwnerPIDConnections = 4 // TCP_TABLE_OWNER_PID_CONNECTIONS

func busy(_ context.Context, port int) bool {
	b, ok := tcpTable(tcpTableOwnerPIDConnections)
	return !ok || establishedTo(b, port)
}

// establishedTo reads the same table as parseTCPTable for a connection open to
// 127.0.0.1:port.
func establishedTo(b []byte, port int) bool {
	const row, established = 24, 5 // MIB_TCP_STATE_ESTAB
	if len(b) < 4 {
		return true
	}
	n := int(binary.LittleEndian.Uint32(b))
	if n < 0 || n > (len(b)-4)/row {
		return true
	}
	for i := range n {
		r := b[4+i*row : 4+(i+1)*row]
		if binary.LittleEndian.Uint32(r) == established && [4]byte(r[12:16]) == [4]byte{127, 0, 0, 1} && int(r[16])<<8|int(r[17]) == port {
			return true
		}
	}
	return false
}

// tcpTable returns the system's IPv4 TCP table of that class.
func tcpTable(class uintptr) ([]byte, bool) {
	var size uint32
	for range 4 { // the table may grow between the two calls
		buf := make([]byte, max(size, 4))
		size = uint32(len(buf))
		r, _, _ := procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, class, 0)
		switch r {
		case 0:
			return buf[:min(int(size), len(buf))], true
		case errInsufficientBuffer:
			continue
		default:
			return nil, false
		}
	}
	return nil, false
}

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`

// noLogin takes the app out of what Windows opens at sign-in, for the computer
// and for everybody signed in now. Told by the program an entry starts: its
// name is the installer's to choose.
func noLogin() {
	clean := func(root registry.Key, path string) {
		k, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.SET_VALUE)
		if err != nil {
			return
		}
		defer k.Close()
		names, _ := k.ReadValueNames(-1)
		for _, n := range names {
			if v, _, err := k.GetStringValue(n); err == nil && startsApp(v) {
				_ = k.DeleteValue(n)
			}
		}
	}
	clean(registry.LOCAL_MACHINE, runKey)
	clean(registry.LOCAL_MACHINE, `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`)
	users, _ := registry.USERS.ReadSubKeyNames(-1)
	for _, u := range users {
		clean(registry.USERS, u+`\`+runKey)
	}
}

// startsApp reports whether a sign-in command runs the WARP app.
func startsApp(command string) bool {
	return strings.Contains(strings.ToLower(command), strings.ToLower(filepath.Join("Cloudflare WARP", appName)))
}
