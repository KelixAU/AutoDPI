package daemon

import (
	"context"
	"net"
	"time"
)

// ciadpi is the one engine that is a program of its own; the others are
// settings inside sing-box. It runs only where it is of use: while a site is
// listed for it on this network, or once something asked to try it
// (wakeCiadpi). It starts in a few milliseconds.
//
// Started, it stays until the computer is on another network. Stopping it
// ends the connections it carries, and only then are there none left.

// ciadpiWakeMax bounds how long one attempt waits for it to listen: less than
// the attempt has to connect (12 s), more than a start takes on a busy machine
// or right after an update, when the system looks the program over first.
const ciadpiWakeMax = 5 * time.Second

// ciadpiRestAfter: asked for this recently, it is in use on the new network
// already and is left running.
const ciadpiRestAfter = 30 * time.Second

func (d *Daemon) ciadpiWanted() bool {
	return d.ciadpiListed.Load() || d.ciadpiAsked.Load() != 0
}

// wakeCiadpi has ciadpi running and returns its address. With ciadpi unable
// to start the address refuses, as it did when it was always meant to run.
func (d *Daemon) wakeCiadpi(ctx context.Context) string {
	d.ciadpiAsked.Store(time.Now().UnixNano())
	if !d.ciadpiUp.Load() && !d.st.Paused() {
		d.kickCiadpi()
		out := func() bool { // it does not start (engineWatch): nothing to wait for
			d.mu.Lock()
			defer d.mu.Unlock()
			return d.ciadpiOut
		}
		for end := time.Now().Add(ciadpiWakeMax); !out() && !d.ciadpiUp.Load() && ctx.Err() == nil && time.Now().Before(end); {
			time.Sleep(2 * time.Millisecond)
		}
	}
	for _, e := range d.eng() { // read last: a start may have moved its port (checkPorts)
		if e.Name == "ciadpi" {
			return e.Addr()
		}
	}
	return ""
}

// restCiadpi is told that the computer moved to another network.
func (d *Daemon) restCiadpi() {
	if at := d.ciadpiAsked.Load(); at != 0 && time.Since(time.Unix(0, at)) > ciadpiRestAfter && d.ciadpiAsked.CompareAndSwap(at, 0) {
		d.kickCiadpi()
	}
}

func (d *Daemon) kickCiadpi() {
	select {
	case d.pauseKick <- struct{}{}:
	default:
	}
}

// listening waits until something takes connections at addr; false when done
// closes first or it takes longer than most.
func listening(addr string, done <-chan struct{}, most time.Duration) bool {
	for end := time.Now().Add(most); time.Now().Before(end); {
		if c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond); err == nil {
			c.Close()
			return true
		}
		select {
		case <-done:
			return false
		case <-time.After(2 * time.Millisecond):
		}
	}
	return false
}
