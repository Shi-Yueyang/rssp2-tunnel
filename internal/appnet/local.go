package appnet

import "net"

// Local is the application side of a tunnel: it moves bytes between the
// local application and the send queue. *Server implements it over TCP
// (local.type tcp-server) and *UDPServer over UDP (local.type udp).
//
// The TCP methods that speak of "the current app connection" (HasApp,
// WaitForApp, DropCurrent) have no datagram meaning: the UDP server reports
// its configured app address as permanently present and drops nothing, so
// only the TCP lifecycle can ever observe them change.
type Local interface {
	// Addr is the bound local address.
	Addr() net.Addr
	// Serve runs the application-side loop until Close. Own goroutine.
	Serve()
	// Close stops Serve and releases the socket or listener.
	Close() error
	// Write delivers received payload to the application. It reports
	// ErrNoApp when delivery must wait for an app connection.
	Write(payload []byte) (int, error)
	// HasApp reports whether an application is present.
	HasApp() bool
	// WaitForApp blocks until an application is present; false when done
	// closes first.
	WaitForApp(done <-chan struct{}) bool
	// DropCurrent discards the current application channel, never the
	// tunnel. No-op for UDP.
	DropCurrent()
}
