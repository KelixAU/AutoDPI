package observer

import (
	"bytes"
	"context"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/socks"
)

// The relay hands its buffer back while a side has nothing to read and takes
// one again when data comes. Many flows at once, each pausing between bursts:
// a buffer reused while still holding a flow's bytes, bytes lost or repeated
// across a wait, or a wait that never wakes would all show here. The server
// answers the client's half-close with a trailer, so half-close must still
// pass both ways.
func TestRelayKeepsBytesAcrossIdleWaits(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
				_, _ = io.WriteString(c, "BYE")
			}()
		}
	}()
	port := echo.Addr().(*net.TCPAddr).Port
	o := New(Options{
		Dial:          (&net.Dialer{}).DialContext,
		Events:        func(Event) {},
		Mode:          func(string) Mode { return Full },
		AllowLoopback: true,
		Ports:         []int{port},
		HelloWait:     time.Second,
	})
	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = o.Serve(pl) }()
	defer o.Close()

	var wg sync.WaitGroup
	for f := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := rand.New(rand.NewPCG(uint64(f), 7))
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			c, err := socks.Dial(ctx, nil, pl.Addr().String(), "127.0.0.1", port)
			cancel()
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(20 * time.Second))
			var sent, got bytes.Buffer
			for i := range 30 {
				chunk := make([]byte, 1+r.IntN(40<<10))
				for j := range chunk {
					chunk[j] = byte(r.Uint32())
				}
				if i == 0 {
					chunk[0] = 'P' // not TLS: the flow is passed through
				}
				sent.Write(chunk)
				if _, err := c.Write(chunk); err != nil {
					t.Error(err)
					return
				}
				if _, err := io.CopyN(&got, c, int64(len(chunk))); err != nil {
					t.Errorf("flow %d round %d: %v", f, i, err)
					return
				}
				if r.IntN(3) == 0 {
					time.Sleep(time.Duration(r.IntN(20)) * time.Millisecond)
				}
			}
			_ = c.(*net.TCPConn).CloseWrite()
			rest, err := io.ReadAll(c)
			if err != nil {
				t.Errorf("flow %d after half-close: %v", f, err)
				return
			}
			got.Write(rest)
			sent.WriteString("BYE")
			if !bytes.Equal(sent.Bytes(), got.Bytes()) {
				t.Errorf("flow %d: %d bytes sent, %d came back, or not the same", f, sent.Len(), got.Len())
			}
		}()
	}
	wg.Wait()
}
