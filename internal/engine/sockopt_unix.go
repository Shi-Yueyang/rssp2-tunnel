//go:build !windows

package engine

import "syscall"

// reuseLocalAddr sets SO_REUSEADDR on a pinned outbound socket before bind.
// It allows one local IP:port for several connections with different remote
// endpoints (their 4-tuples differ) and rebinding a port left in TIME_WAIT.
func reuseLocalAddr(network, address string, c syscall.RawConn) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	}); err != nil {
		return err
	}
	return serr
}
