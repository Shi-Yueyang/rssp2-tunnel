package appnet

import (
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// Policy decides what happens to a new app connection while one is active.
type Policy int

const (
	// Replace closes the stale connection and makes the new one current.
	Replace Policy = iota
	// Reject closes the new connection and keeps the current one.
	Reject
)

// ParsePolicy parses the --policy value.
func ParsePolicy(s string) (Policy, error) {
	switch s {
	case "replace":
		return Replace, nil
	case "reject":
		return Reject, nil
	}
	return 0, fmt.Errorf("policy must be replace or reject, got %q", s)
}

// Options configures a Server.
type Options struct {
	Policy Policy
	Queue  *Queue
	Logf   func(format string, args ...any)
	// OnCurrentGone is called when the active app connection fails (not when
	// it is replaced). The tunnel uses it to release the secure connection.
	OnCurrentGone func(net.Conn)
	// EOFEndsApp makes a clean end-of-stream from the app count as the app
	// terminating, so OnCurrentGone fires for it too. It is set for the
	// app-driven lifecycle, where the app's FIN must release the secure
	// connection. The default treats EOF as a half-close: the app stops
	// writing but can still receive.
	EOFEndsApp bool
}

// Server is the single-app TCP listener for one tunnel. One app stream is
// active at a time; its bytes are sliced at the queue's maximum chunk and
// pushed into the queue by a reader goroutine.
type Server struct {
	ln         net.Listener
	policy     Policy
	queue      *Queue
	logf       func(format string, args ...any)
	onGone     func(net.Conn)
	eofEndsApp bool

	mu    sync.Mutex
	cur   net.Conn
	curOK chan struct{} // closed when cur is replaced or the server stops

	closeOnce sync.Once
	closed    chan struct{}
}

// Listen binds addr (host:port; port 0 picks one).
func Listen(addr string, opts Options) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}
	s := &Server{
		ln:         ln,
		policy:     opts.Policy,
		queue:      opts.Queue,
		logf:       opts.Logf,
		onGone:     opts.OnCurrentGone,
		eofEndsApp: opts.EOFEndsApp,
		closed:     make(chan struct{}),
	}
	if s.logf == nil {
		s.logf = func(string, ...any) {}
	}
	return s, nil
}

// Addr is the bound address (useful with port 0).
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Serve accepts app connections until Close. It is meant to run in its own
// goroutine.
func (s *Server) Serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
			}
			s.logf("accept: %v", err)
			return
		}
		if !s.adopt(conn) {
			continue
		}
	}
}

// adopt makes conn the current app connection according to the policy and
// starts its reader. It returns false when the connection was rejected.
func (s *Server) adopt(conn net.Conn) bool {
	done := make(chan struct{})
	s.mu.Lock()
	switch {
	case s.cur != nil && s.policy == Reject:
		s.mu.Unlock()
		conn.Close()
		s.logf("rejecting app connection from %s: one is already active", conn.RemoteAddr())
		return false
	case s.cur != nil:
		old, oldDone := s.cur, s.curOK
		s.cur, s.curOK = conn, done
		close(oldDone)
		old.Close()
		s.logf("replaced app connection %s with %s", old.RemoteAddr(), conn.RemoteAddr())
	default:
		s.cur, s.curOK = conn, done
		s.logf("app connected from %s", conn.RemoteAddr())
	}
	s.mu.Unlock()

	go s.reader(conn, done)
	return true
}

// reader reads app bytes, slices them at the queue's maximum chunk, and
// enqueues them. A read of zero bytes with a nil error cannot happen on a
// stream socket and is treated as a closed connection.
func (s *Server) reader(conn net.Conn, done chan struct{}) {
	buf := make([]byte, s.queue.MaxChunk())
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if !s.queue.Push(buf[:n], done) {
				return // replaced or stopping
			}
		}
		if err != nil {
			// A half-close (EOF) only ends the app's write side; the
			// connection stays open so received data can still be delivered.
			// EOFEndsApp instead treats it as the app terminating.
			if err != io.EOF || s.eofEndsApp {
				s.gone(conn)
			}
			return
		}
		if n == 0 {
			return
		}
	}
}

// gone reports that conn failed. A replaced connection is ignored: adopt has
// already moved cur to the new one.
func (s *Server) gone(conn net.Conn) {
	s.mu.Lock()
	if s.cur != conn {
		s.mu.Unlock()
		return
	}
	close(s.curOK)
	s.cur = nil
	s.curOK = nil
	s.mu.Unlock()
	s.logf("app connection from %s closed", conn.RemoteAddr())
	if s.onGone != nil {
		s.onGone(conn)
	}
}

// HasApp reports whether an app connection is current.
func (s *Server) HasApp() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur != nil
}

// DropCurrent closes the current app connection and reports it as gone, so
// OnCurrentGone runs and the next connection can be adopted. The delivery
// path uses it when a write to the app fails: that socket is unusable, but
// the secure connection need not be. A replaced connection is left alone.
func (s *Server) DropCurrent() {
	s.mu.Lock()
	conn := s.cur
	s.mu.Unlock()
	if conn == nil {
		return
	}
	conn.Close()
	s.gone(conn)
}

// Write delivers payload synchronously to the current app connection. A slow
// app blocks the caller, which is how backpressure reaches the secure
// connection. It returns ErrNoApp when no app is connected.
func (s *Server) Write(payload []byte) (int, error) {
	s.mu.Lock()
	conn := s.cur
	s.mu.Unlock()
	if conn == nil {
		return 0, ErrNoApp
	}
	return conn.Write(payload)
}

// WaitForApp blocks until an application connection is current. It returns
// false when done is closed first. The receive path uses it instead of
// discarding data when the peer is ready before the app is.
func (s *Server) WaitForApp(done <-chan struct{}) bool {
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		s.mu.Lock()
		ok := s.cur != nil
		s.mu.Unlock()
		if ok {
			return true
		}
		select {
		case <-done:
			return false
		case <-ticker.C:
		}
	}
}

// Close closes the listener and the current app connection and waits for
// nothing; readers exit on their own.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.closed)
		err = s.ln.Close()
		s.mu.Lock()
		if s.cur != nil {
			close(s.curOK)
			s.cur.Close()
			s.cur = nil
			s.curOK = nil
		}
		s.mu.Unlock()
	})
	return err
}
