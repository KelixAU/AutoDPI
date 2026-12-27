package warp

import "context"

// Listens reports whether what listens on the loopback at port is WARP's own
// proxy: the client's service, root's (SYSTEM's) program from the app Find
// trusts. The engine has no way to tell WARP from anything else that speaks
// SOCKS5 there: while WARP is disconnected, reconnecting or uninstalled, any
// program of any user could take the port and be handed the listed sites.
// Anything that cannot be told (WARP not found, nothing listening, a question
// to the system that failed) is a no.
func Listens(ctx context.Context, port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	cli := Find()
	if cli == "" {
		return false
	}
	return listenerIsWARP(ctx, cli, port)
}
