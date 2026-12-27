package warp

import (
	"context"
	"encoding/binary"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

var procGetExtendedTcpTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

const (
	tcpTableOwnerPIDListener = 3 // TCP_TABLE_OWNER_PID_LISTENER
	errInsufficientBuffer    = 122
)

// listenerIsWARP reports whether every IPv4 socket listening where a
// connection to 127.0.0.1:port lands belongs to warp-svc.exe, the service
// beside the warp-cli.exe Find returned (Program Files, which only
// administrators can change).
func listenerIsWARP(_ context.Context, cli string, port int) bool {
	pids, ok := tcpListeners(port)
	if !ok || len(pids) == 0 {
		return false
	}
	want := filepath.Join(filepath.Dir(cli), Processes()[0])
	for _, pid := range pids {
		if got, ok := imagePath(pid); !ok || !strings.EqualFold(got, want) {
			return false
		}
	}
	return true
}

// tcpListeners returns the owners of the IPv4 TCP listeners on 127.0.0.1:port
// and on 0.0.0.0:port; ok is false when the table could not be read.
func tcpListeners(port int) (pids []uint32, ok bool) {
	b, ok := tcpTable(tcpTableOwnerPIDListener)
	if !ok {
		return nil, false
	}
	return parseTCPTable(b, port)
}

// parseTCPTable reads a MIB_TCPTABLE_OWNER_PID: the row count, then rows of six
// DWORDs (state, local address, local port, remote address, remote port,
// owning process). Addresses and ports are in network order.
func parseTCPTable(b []byte, port int) ([]uint32, bool) {
	if len(b) < 4 {
		return nil, false
	}
	n := int(binary.LittleEndian.Uint32(b))
	const row = 24
	if n < 0 || n > (len(b)-4)/row {
		return nil, false
	}
	var pids []uint32
	for i := 0; i < n; i++ {
		r := b[4+i*row : 4+(i+1)*row]
		addr := [4]byte(r[4:8])
		p := int(r[8])<<8 | int(r[9])
		if p != port || (addr != [4]byte{127, 0, 0, 1} && addr != [4]byte{}) {
			continue
		}
		pids = append(pids, binary.LittleEndian.Uint32(r[20:24]))
	}
	return pids, true
}

// imagePath is the full path of the program a process runs.
func imagePath(pid uint32) (string, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", false
	}
	return windows.UTF16ToString(buf[:n]), true
}
