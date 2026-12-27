//go:build !darwin && !windows

package warp

import (
	"context"
	"errors"
)

var errNoService = errors.New("WARP's service is not known on this system")

func running() bool                  { return false }
func start(context.Context) error    { return errNoService }
func stop(context.Context) error     { return errNoService }
func restore(context.Context) error  { return errNoService }
func appOpen() bool                  { return false }
func busy(context.Context, int) bool { return true }
func noLogin()                       {}
