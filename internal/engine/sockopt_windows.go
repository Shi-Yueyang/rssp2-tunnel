//go:build windows

package engine

import "syscall"

// reuseLocalAddr sets SO_REUSEADDR on a pinned outbound socket before bind.
// Windows uses it to allow one local IP:port for several connections with
// different remote endpoints, and to rebind a port left in TIME_WAIT. The
// option also lets another socket bind the same port, so a connect_from port
// must be dedicated to tunnel use.
func reuseLocalAddr(network, address string, c syscall.RawConn) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	}); err != nil {
		return err
	}
	return serr
}
