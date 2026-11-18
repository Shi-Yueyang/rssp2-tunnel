package engine

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"rssp2d/internal/codec"
)

// freeLoopbackAddr returns a loopback address with a currently unused port.
func freeLoopbackAddr(t *testing.T) *net.TCPAddr {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().(*net.TCPAddr)
	l.Close()
	return addr
}

// TestDialerSharesPinnedSource checks that two concurrent dials from one
// pinned local IP:port to different peers both succeed and actually use that
// port. TCP tells the connections apart by their 4-tuples; SO_REUSEADDR is
// what lets bind() accept the shared local port.
func TestDialerSharesPinnedSource(t *testing.T) {
	l1, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l1.Close()
	l2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()

	accepted := make(chan net.Conn, 2)
	for _, l := range []net.Listener{l1, l2} {
		l := l
		go func() {
			c, err := l.Accept()
			if err == nil {
				accepted <- c
			}
		}()
	}

	src := freeLoopbackAddr(t)
	dial := func(remote string) net.Conn {
		cfg := Config{RemoteAddr: remote, LocalAddr: src, Timeout: 2 * time.Second}
		c, err := newDialer(cfg).Dial("tcp", cfg.RemoteAddr)
		if err != nil {
			t.Fatalf("dial %s from %s: %v", remote, src, err)
		}
		return c
	}
	c1 := dial(l1.Addr().String())
	defer c1.Close()
	c2 := dial(l2.Addr().String())
	defer c2.Close()

	for _, c := range []net.Conn{c1, c2} {
		la := c.LocalAddr().(*net.TCPAddr)
		if la.Port != src.Port || !la.IP.Equal(src.IP) {
			t.Fatalf("local address = %s, want %s", la, src)
		}
	}

	for i := 0; i < 2; i++ {
		select {
		case c := <-accepted:
			ra := c.RemoteAddr().(*net.TCPAddr)
			if ra.Port != src.Port || !ra.IP.Equal(src.IP) {
				t.Errorf("accepted peer = %s, want %s", ra, src)
			}
			c.Close()
		case <-time.After(2 * time.Second):
			t.Fatal("a listener did not accept a connection")
		}
	}
}

// TestPinnedSessionRestartSkipsTimeWait checks the failure the user hit: a
// process that actively closes a pinned-source connection leaves the 4-tuple
// in TIME_WAIT, and Windows refuses the next connect from that source to the
// same peer ("Only one usage of each socket address"), even with SO_REUSEADDR.
// A handshake that times out closes the socket while the peer keeps it open,
// so the client is the active closer. The pinned session must close abortively
// (RST) and the immediate retry must reach the peer.
func TestPinnedSessionRestartSkipsTimeWait(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	held := make(chan net.Conn, 8)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			held <- c // keep the connection open: the client closes first
		}
	}()

	src := freeLoopbackAddr(t)
	cfg := Config{
		RemoteAddr: l.Addr().String(),
		LocalAddr:  src,
		LocalID:    0x010203,
		RemoteID:   0x040506,
		SAF:        2,
		Key:        make([]byte, 16),
		Header:     codec.HeaderFields{NR: 1},
		Timeout:    200 * time.Millisecond,
	}
	handshake := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := HandshakeContext(ctx, cfg)
		return err
	}

	// The first attempt writes AU1 and times out waiting for AU2; its deferred
	// close is the active close.
	if err := handshake(); err == nil || !strings.Contains(err.Error(), "waiting for AU2") {
		t.Fatalf("first handshake = %v, want an AU2 timeout", err)
	}
	// The retry must get past connect and time out waiting for AU2 again. A
	// connection error here means the old 4-tuple is still blocking.
	err = handshake()
	if err == nil {
		t.Fatal("second handshake unexpectedly succeeded")
	}
	for _, blocked := range []string{"Only one usage", "address already in use", "connectex", "cannot assign requested address"} {
		if strings.Contains(err.Error(), blocked) {
			t.Fatalf("immediate reconnect was blocked: %v", err)
		}
	}
	if !strings.Contains(err.Error(), "waiting for AU2") {
		t.Fatalf("second handshake = %v, want an AU2 timeout after a successful connect", err)
	}
	for {
		select {
		case c := <-held:
			c.Close()
		default:
			return
		}
	}
}
