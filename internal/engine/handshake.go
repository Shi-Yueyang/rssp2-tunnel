// Package engine drives the client side of the RSSP-2 MASL handshake.
//
// Wire sequence (client is always the initiator):
//
//	AU1 ->   ALE type 1, SAPDU type 1, carries the client RB
//	AU2 <-   ALE type 2, SAPDU type 2, carries the server RA and its MAC
//	AU3 ->   ALE type 3 (DT), SAPDU type 3, MAC only
//	AR  <-   ALE type 3 (DT), SAPDU type 9, MAC only
//
// Every handshake MAC is computed over the input encodings in internal/mac.
// A MAC failure on AU2 is answered with a DI carrying reason 4 (invalid MAC)
// and sub-reason 2 (error in AU2), mirroring the reference stack.
package engine

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"sync"
	"time"

	"rssp2d/internal/codec"
	"rssp2d/internal/mac"
	"rssp2d/internal/transport"
)

// Config is one tunnel's handshake configuration.
type Config struct {
	RemoteAddr   string
	LocalAddr    *net.TCPAddr // optional outbound source; nil = OS chooses
	LocalID      uint32
	RemoteID     uint32
	LocalIDType  uint8
	RemoteIDType uint8
	SAF          int
	Key          []byte
	// Header carries the configured ALE version, application type, N/R flag
	// and AU1 service class. Values received from the peer are not checked
	// against it.
	Header  codec.HeaderFields
	Timeout time.Duration
	Logf    func(format string, args ...any)
}

// Session is an established MASL connection.
type Session struct {
	Conn     net.Conn
	SAF      int
	LocalID  uint32
	RemoteID uint32
	Header   codec.HeaderFields
	RB, RA   []byte
	KS       []byte

	splitter *transport.Splitter
	txSN     uint16
	rxSN     uint16
	sendMu   sync.Mutex // serialises writes on an established session
	// abortive is set for a pinned source: Close sends RST instead of FIN, so
	// the 4-tuple never enters TIME_WAIT and the same source port can be used
	// again immediately (Windows refuses to connect a new socket to the same
	// peer while an old 4-tuple is in TIME_WAIT, even with SO_REUSEADDR).
	abortive bool
}

// diFlushDelay is how long a pinned-source session lets the DI sit in the
// kernel after writing it. The following abortive close sends RST, which
// discards data that has not been transmitted yet; a successful Write alone
// does not guarantee the frame left the host (observed on loopback).
const diFlushDelay = 50 * time.Millisecond

// writePacket marshals pkt with the current transmit sequence number, writes
// it under the session's write lock and advances the counter when advance is
// set. Handshake writes happen before the session is shared; DT and DI writes
// may come from different goroutines and go through here.
func (s *Session) writePacket(pkt *codec.ALEPKT, advance bool) error {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	pkt.SN = s.txSN
	pkt.Raw = pkt.Marshal()
	if _, err := s.Conn.Write(pkt.Raw); err != nil {
		return err
	}
	if advance {
		s.txSN++
	}
	return nil
}

// ErrMAC reports a MAC that did not verify; with the right key this means the
// peer's key differs.
type ErrMAC struct {
	Message string
}

func (e *ErrMAC) Error() string { return "MAC verification failed: " + e.Message }

// PeerDisconnect reports a DI received from the peer.
type PeerDisconnect struct {
	Reason    uint8
	SubReason uint8
}

func (e *PeerDisconnect) Error() string {
	return fmt.Sprintf("peer disconnected: reason=%d sub_reason=%d", e.Reason, e.SubReason)
}

func logf(cfg Config, format string, args ...any) {
	if cfg.Logf != nil {
		cfg.Logf(format, args...)
	}
}

func hexdump(b []byte) string { return hex.EncodeToString(b) }

// Handshake dials the peer and completes AU1→AU2→AU3→AR. On any failure the
// connection is closed. The returned session keeps the socket open.
func Handshake(cfg Config) (*Session, error) {
	return HandshakeContext(context.Background(), cfg)
}

// newDialer builds the dialer for one attempt. A pinned source gets
// SO_REUSEADDR: TCP identifies a connection by its 4-tuple, so one local
// IP:port may carry connections to several peers, and a port still held by a
// TIME_WAIT socket from the previous attempt can be bound again. Without the
// option bind() makes the local port exclusive and the second tunnel (or the
// reconnect) fails with "address already in use".
func newDialer(cfg Config) *net.Dialer {
	d := &net.Dialer{Timeout: cfg.Timeout, LocalAddr: cfg.LocalAddr}
	if cfg.LocalAddr != nil {
		d.Control = reuseLocalAddr
	}
	return d
}

// HandshakeContext is Handshake with cancellation: the socket is closed when
// ctx is cancelled, which unblocks a dial, read or write in progress.
func HandshakeContext(ctx context.Context, cfg Config) (*Session, error) {
	if mac.MacSize(cfg.SAF) == 0 {
		return nil, fmt.Errorf("SaF must be 1 (3DES) or 2 (SM4)")
	}
	if len(cfg.Key) != mac.KeySize(cfg.SAF) {
		return nil, fmt.Errorf("key for SaF=%d must be %d bytes", cfg.SAF, mac.KeySize(cfg.SAF))
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}

	dialer := newDialer(cfg)
	conn, err := dialer.DialContext(ctx, "tcp", cfg.RemoteAddr)
	if err != nil {
		if cfg.LocalAddr != nil {
			return nil, fmt.Errorf("dial %s from %s: %w", cfg.RemoteAddr, cfg.LocalAddr, err)
		}
		return nil, fmt.Errorf("dial %s: %w", cfg.RemoteAddr, err)
	}
	stopClose := context.AfterFunc(ctx, func() { conn.Close() })
	defer stopClose()
	sess := &Session{Conn: conn, SAF: cfg.SAF, LocalID: cfg.LocalID, RemoteID: cfg.RemoteID, Header: cfg.Header}
	if cfg.LocalAddr != nil {
		if tc, ok := conn.(*net.TCPConn); ok {
			if err := tc.SetLinger(0); err != nil {
				conn.Close()
				return nil, fmt.Errorf("set abortive close on pinned source: %w", err)
			}
			sess.abortive = true
		}
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	deadline := time.Now().Add(cfg.Timeout)
	conn.SetDeadline(deadline)

	// AU1
	au1, err := codec.BuildAU1(cfg.LocalID, cfg.RemoteID, cfg.LocalIDType, cfg.RemoteIDType, cfg.SAF, nil, cfg.Header)
	if err != nil {
		return nil, err
	}
	sess.RB = append([]byte(nil), au1.SAPDU[5:13]...)
	sess.txSN = 1 // AU1 was SN 0 and advanced the counter
	logf(cfg, "AU1 -> %d bytes: %s", len(au1.Raw), hexdump(au1.Raw))
	if _, err := conn.Write(au1.Raw); err != nil {
		return nil, fmt.Errorf("send AU1: %w", err)
	}

	// AU2
	pkt, err := readPacket(sess, deadline)
	if err != nil {
		return nil, fmt.Errorf("waiting for AU2: %w", err)
	}
	logf(cfg, "AU2 <- %d bytes: %s", len(pkt.Raw), hexdump(pkt.Raw))
	if err := handleDI(pkt); err != nil {
		return nil, err
	}
	if pkt.Type != codec.ALETypeAU2 {
		return nil, fmt.Errorf("expected AU2, got ALE type %s", pkt.TypeName())
	}
	if pkt.LocalID&0xFFFFFF != cfg.RemoteID {
		return nil, fmt.Errorf("AU2 local ID %06x does not match remote ID %06x", pkt.LocalID&0xFFFFFF, cfg.RemoteID)
	}
	// The 4-byte ALE field carries the server's type as a full byte; the
	// SAPDU ETY bits carry only its low three bits (the reference stack
	// builds both with `type << 5` into a byte). Check each encoding against
	// its own width, so a configured type above 7 matches both.
	if got := uint8(pkt.LocalID >> 24); got != cfg.RemoteIDType {
		sendDI(conn, cfg, sess.txSN, 4, 2)
		return nil, &ErrMAC{Message: fmt.Sprintf("AU2 CTCS-ID type %d does not match configured %d", got, cfg.RemoteIDType)}
	}
	sp, err := codec.ParseSAPDU(pkt.SAPDU, mac.MacSize(cfg.SAF))
	if err != nil {
		return nil, fmt.Errorf("AU2 SAPDU: %w", err)
	}
	if sp.Type != codec.SAPDUTypeAU2 {
		return nil, fmt.Errorf("expected AU2 SAPDU, got %s", sp.Name())
	}
	if want := cfg.RemoteIDType & codec.SAPDUIDTypeMask; sp.IDType != want {
		sendDI(conn, cfg, sess.txSN, 4, 2)
		return nil, &ErrMAC{Message: fmt.Sprintf("AU2 SAPDU CTCS-ID type %d does not match configured %d (low three bits %d)", sp.IDType, cfg.RemoteIDType, want)}
	}
	if sp.SAF != cfg.SAF {
		return nil, fmt.Errorf("AU2 SaF %d does not match configured %d", sp.SAF, cfg.SAF)
	}
	if sp.SA != cfg.RemoteID {
		return nil, fmt.Errorf("AU2 SA %06x does not match remote ID %06x", sp.SA, cfg.RemoteID)
	}
	if len(sp.Random) != 8 || len(sp.MAC) != mac.MacSize(cfg.SAF) {
		return nil, fmt.Errorf("AU2 SAPDU has unexpected nonce/MAC length")
	}
	sess.RA = append([]byte(nil), sp.Random...)
	ks, err := mac.DeriveKS(cfg.SAF, cfg.Key, sess.RB, sess.RA)
	if err != nil {
		return nil, err
	}
	sess.KS = ks
	if !mac.Verify(ks, cfg.SAF, mac.InputAU2(cfg.LocalID, cfg.RemoteID, cfg.RemoteIDType, cfg.SAF, sess.RA, sess.RB), sp.MAC) {
		sendDI(conn, cfg, sess.txSN, 4, 2)
		return nil, &ErrMAC{Message: "AU2 (wrong key?)"}
	}
	sess.rxSN = pkt.SN

	// AU3
	au3MAC, err := mac.MAC(ks, cfg.SAF, mac.InputAU3(cfg.RemoteID, sess.RB, sess.RA))
	if err != nil {
		return nil, err
	}
	au3 := &codec.ALEPKT{
		Version: cfg.Header.Version,
		AppType: cfg.Header.AppType,
		SN:      sess.txSN,
		NR:      cfg.Header.NR,
		Type:    codec.ALETypeDT,
		SAPDU:   append([]byte{codec.SAPDUTypeAU3 << 1}, au3MAC...),
	}
	au3.Raw = au3.Marshal()
	logf(cfg, "AU3 -> %d bytes: %s", len(au3.Raw), hexdump(au3.Raw))
	if _, err := conn.Write(au3.Raw); err != nil {
		return nil, fmt.Errorf("send AU3: %w", err)
	}
	sess.txSN++

	// AR
	pkt, err = readPacket(sess, deadline)
	if err != nil {
		return nil, fmt.Errorf("waiting for AR: %w", err)
	}
	logf(cfg, "AR <- %d bytes: %s", len(pkt.Raw), hexdump(pkt.Raw))
	if err := handleDI(pkt); err != nil {
		return nil, err
	}
	if pkt.Type != codec.ALETypeDT {
		return nil, fmt.Errorf("expected AR in a DT packet, got ALE type %s", pkt.TypeName())
	}
	sp, err = codec.ParseSAPDU(pkt.SAPDU, mac.MacSize(cfg.SAF))
	if err != nil {
		return nil, fmt.Errorf("AR SAPDU: %w", err)
	}
	if sp.Type != codec.SAPDUTypeAR {
		return nil, fmt.Errorf("expected AR SAPDU, got %s", sp.Name())
	}
	if pkt.SN != sess.rxSN+1 {
		return nil, fmt.Errorf("AR SN %d does not follow AU2 SN %d", pkt.SN, sess.rxSN)
	}
	if !mac.Verify(ks, cfg.SAF, mac.InputAR(cfg.LocalID), sp.MAC) {
		sendDI(conn, cfg, sess.txSN, 4, 4)
		return nil, &ErrMAC{Message: "AR"}
	}
	sess.rxSN = pkt.SN
	// Do not reset the splitter here: the peer may already have sent the
	// first DT in the same TCP segment as the AR, and those bytes are waiting
	// in the splitter for the data path to read.

	// The handshake deadline covered the whole exchange; leaving it in place
	// would abort every write five seconds into the established session. The
	// receive path installs its own per-read deadline.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("clear handshake deadline: %w", err)
	}
	ok = true
	return sess, nil
}

func readPacket(s *Session, deadline time.Time) (*codec.ALEPKT, error) {
	if err := s.Conn.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	if s.splitter == nil {
		s.splitter = &transport.Splitter{}
	}
	return transport.ReadPacket(s.Conn, s.splitter)
}

// ReadPacket reads the next complete ALE packet, waiting until deadline.
// It is safe to call on an established session.
func (s *Session) ReadPacket(deadline time.Time) (*codec.ALEPKT, error) {
	return readPacket(s, deadline)
}

// Close closes the underlying TCP connection. A pinned-source session closes
// abortively, skipping TIME_WAIT; callers that send a DI first should use
// DisconnectAndClose so the DI is not discarded by the reset.
func (s *Session) Close() error { return s.Conn.Close() }

// DisconnectAndClose sends a DI, lets it reach the wire and closes the socket.
// On a pinned source the close is abortive: the local 4-tuple does not enter
// TIME_WAIT, so a restart or reconnect from the same connect_from port works
// immediately.
func (s *Session) DisconnectAndClose(reason, subReason uint8) {
	if err := s.Disconnect(reason, subReason); err == nil && s.abortive {
		time.Sleep(diFlushDelay)
	}
	s.Close()
}

func handleDI(pkt *codec.ALEPKT) error {
	if pkt.Type != codec.ALETypeDI {
		return nil
	}
	sp, err := codec.ParseSAPDU(pkt.SAPDU, 0)
	if err != nil {
		return fmt.Errorf("unparsable DI: %w", err)
	}
	if sp.Type != codec.SAPDUTypeDI {
		return fmt.Errorf("DI packet with SAPDU type %s", sp.Name())
	}
	return &PeerDisconnect{Reason: sp.Reason, SubReason: sp.SubReason}
}

func sendDI(conn net.Conn, cfg Config, sn uint16, reason, sub uint8) {
	closeMode := uint8(0xAA) // the reference stack's default close-socket command
	di := codec.BuildDI(sn, reason, sub, &closeMode, cfg.Header)
	logf(cfg, "DI  -> %d bytes: %s", len(di.Raw), hexdump(di.Raw))
	if _, err := conn.Write(di.Raw); err != nil {
		return
	}
	// The caller's deferred close is abortive on a pinned source; keep the DI
	// from being discarded by the RST before the kernel sends it.
	if cfg.LocalAddr != nil {
		time.Sleep(diFlushDelay)
	}
}
