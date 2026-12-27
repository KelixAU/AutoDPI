package main

import (
	"testing"
	"unsafe"
)

// NOTIFYICONDATAW on 64-bit Windows: 976 bytes, szInfoTitle at 820 and
// dwInfoFlags at 948 (uTimeout and uVersion share 816..820).
func TestNotifyIconDataLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("64-bit layout")
	}
	var n notifyIconData
	if s, title, flags := unsafe.Sizeof(n), unsafe.Offsetof(n.InfoTitle), unsafe.Offsetof(n.InfoFlags); s != 976 || title != 820 || flags != 948 {
		t.Fatalf("size %d, szInfoTitle at %d, dwInfoFlags at %d; want 976, 820, 948", s, title, flags)
	}
}
