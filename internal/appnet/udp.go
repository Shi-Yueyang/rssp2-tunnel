package appnet

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// maxUDPDatagram is the wire limit of a UDP payload; the read buffer is
// sized so a datagram is never silently truncated.
const maxUDPDatagram = 64 * 1024

// dropLogInterval throttles the loss lines of a sustained overflow to one
// per interval; the cumulative number in Dropped() stays exact.
const dropLogInterval = time.Second

// UDPOptions configures a UDPServer.
type UDPOptions struct {
	// Remote is the single application address (local.remote): datagrams
	// from any other source are ignored, and every received payload is
	// sent there.
	Remote *net.UDPAddr
	// Queue is the bounded send queue fed by incoming datagrams.
	Queue *Queue
	Logf  func(format string, args ...any)
}

// UDPServer is the UDP local connection (local.type udp). One bound socket
// exchanges datagrams with the single configured remote address. Datagram
// boundaries do not survive the tunnel: app bytes join the queue as a
// stream, sliced at the queue's chunk size, exactly like the TCP server's
// reads.
//
// UDP cannot backpressure and has no connection lifecycle:
//   - when the queue is full, PushDropOldest evicts the oldest queued bytes
//     and the loss is counted and logged (throttled);
//   - a failed write to the app (an unreachable address, a restarted
//     socket) is counted and reported as delivered, because there is no
//     channel to block or resync on;
//   - the app is always "present" as far as the receive path is concerned.
type UDPServer struct {
	pc     *net.UDPConn
	remote *net.UDPAddr
	queue  *Queue
	logf   func(format string, args ...any)

	dropped   atomic.Int64 // bytes ignored, evicted or undeliverable
	closeOnce sync.Once
	closed    chan struct{}

	lastLossLogMu sync.Mutex
	lastLossLog   time.Time
}

// ListenUDP binds addr (host:port) as the tunnel's UDP endpoint.
func ListenUDP(addr string, opts UDPOptions) (*UDPServer, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen udp %s: %w", addr, err)
	}
	pc, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, fmt.Errorf("listen udp %s: %w", addr, err)
	}
	s := &UDPServer{
		pc:     pc,
		remote: opts.Remote,
		queue:  opts.Queue,
		logf:   opts.Logf,
		closed: make(chan struct{}),
	}
	if s.logf == nil {
		s.logf = func(string, ...any) {}
	}
	return s, nil
}

// Addr is the bound local address.
func (s *UDPServer) Addr() net.Addr { return s.pc.LocalAddr() }

// Dropped reports the cumulative bytes ignored, evicted or undeliverable.
func (s *UDPServer) Dropped() int64 { return s.dropped.Load() }

// Serve reads datagrams until Close.
func (s *UDPServer) Serve() {
	buf := make([]byte, maxUDPDatagram)
	maxChunk := s.queue.MaxChunk()
	for {
		n, from, err := s.pc.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
			}
			s.logf("udp read: %v", err)
			return
		}
		if n == 0 {
			continue
		}
		if from.String() != s.remote.String() {
			s.countLoss(int64(n), "ignored datagram from "+from.String()+" (not local.remote)")
			continue
		}
		for off := 0; off < n; off += maxChunk {
			end := off + maxChunk
			if end > n {
				end = n
			}
			if dropped := s.queue.PushDropOldest(buf[off:end]); dropped > 0 {
				s.countLoss(dropped, "udp send queue full, oldest bytes evicted")
			}
		}
	}
}

// Write sends payload to the app address. A sendto failure (an ICMP
// port-unreachable surfacing on the next send, for example) is counted and
// logged, then reported as delivered: the runner has no datagram channel
// to wait on and the secure connection must keep draining.
func (s *UDPServer) Write(payload []byte) (int, error) {
	_, err := s.pc.WriteTo(payload, s.remote)
	if err != nil {
		select {
		case <-s.closed:
			return 0, err
		default:
		}
		s.countLoss(int64(len(payload)), "local app udp write failed")
	}
	return len(payload), nil
}

// HasApp is always true: the app address is configured, never negotiated.
func (s *UDPServer) HasApp() bool { return true }

// WaitForApp returns immediately; see HasApp.
func (s *UDPServer) WaitForApp(<-chan struct{}) bool { return true }

// DropCurrent is a no-op for UDP: there is no app connection to drop.
func (s *UDPServer) DropCurrent() {}

// Close stops Serve.
func (s *UDPServer) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.closed)
		err = s.pc.Close()
	})
	return err
}

// countLoss adds to the byte counter and logs at most one line per
// dropLogInterval with the cumulative total, so a sustained overflow is
// visible without spamming the daemon log. The exact count is always in
// Dropped().
func (s *UDPServer) countLoss(bytes int64, reason string) {
	total := s.dropped.Add(bytes)
	s.lastLossLogMu.Lock()
	defer s.lastLossLogMu.Unlock()
	now := time.Now()
	if now.Sub(s.lastLossLog) < dropLogInterval {
		return
	}
	s.lastLossLog = now
	s.logf("%s: %d bytes lost, %d total", reason, bytes, total)
}
