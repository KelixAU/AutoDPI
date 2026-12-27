//go:build !darwin

package observer

import "net"

// passReset does nothing where the system does not say whether what came
// before the reset has arrived: a plain close loses none of it.
func passReset(error, ...net.Conn) {}
