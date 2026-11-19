package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"rssp2d/internal/appnet"
	"rssp2d/internal/codec"
	"rssp2d/internal/config"
	"rssp2d/internal/engine"
	"rssp2d/internal/status"
)

// runDaemon binds every tunnel, then serves all of them until ctx ends.
func runDaemon(ctx context.Context, cfg *config.Config, statusPath string) int {
	tunnels := make([]*tunnel, 0, len(cfg.Tunnels))
	initial := make(map[string]status.State, len(cfg.Tunnels))
	for _, tc := range cfg.Tunnels {
		t, err := newTunnel(tc)
		if err != nil {
			for _, prev := range tunnels {
				prev.app.Close()
			}
			fmt.Fprintf(os.Stderr, "rssp2d: tunnel %s: %v\n", tc.Name, err)
			return 1
		}
		tunnels = append(tunnels, t)
		initial[tc.Name] = t.st
	}

	store := status.NewStore(statusPath, initial)
	for _, t := range tunnels {
		t.store = store
	}
	if err := store.Flush(); err != nil {
		fmt.Fprintf(os.Stderr, "rssp2d: status file: %v\n", err)
	}
	for _, t := range tunnels {
		if t.udp != nil {
			t.logf("local app listener on %s (udp, remote %s)", t.app.Addr(), t.cfg.LocalRemote)
		} else {
			t.logf("local app listener on %s", t.app.Addr())
		}
		t.logf("starting: peer %s local %08x remote %08x SaF %d", t.cfg.Peer, t.cfg.LocalID, t.cfg.RemoteID, t.cfg.SAF)
	}

	var wg sync.WaitGroup
	for _, t := range tunnels {
		wg.Add(1)
		go func(t *tunnel) {
			defer wg.Done()
			t.run(ctx)
		}(t)
	}

	<-ctx.Done()
	// Closing the listeners unblocks Accept and a receiver writing to a slow
	// local app, so every tunnel can reach its stopped state.
	for _, t := range tunnels {
		t.app.Close()
	}
	wg.Wait()
	if err := store.Flush(); err != nil {
		fmt.Fprintf(os.Stderr, "rssp2d: status file: %v\n", err)
	}
	return 0
}

// tunnel is one local app connection plus one peer connection.
type tunnel struct {
	cfg   config.Tunnel
	eng   engine.Config
	queue *appnet.Queue
	app   appnet.Local
	// udp is the same object as app when local.type udp, kept for the
	// loss counter the status page publishes.
	udp   *appnet.UDPServer
	store *status.Store
	logf  func(string, ...any)
	st    status.State

	mu            sync.Mutex
	curSession    *engine.Session
	attemptCancel context.CancelFunc // cancels the app-driven attempt in flight
	reconnects    int
}

func newTunnel(tc config.Tunnel) (*tunnel, error) {
	t := &tunnel{
		cfg:   tc,
		queue: appnet.NewQueue(tc.QueueBytes, engine.MaxDTDataLen),
		st: status.State{
			State:     "starting",
			LocalType: tc.LocalType,
			Peer:      tc.Peer,
			LocalID:   fmt.Sprintf("%08x", tc.LocalID),
			RemoteID:  fmt.Sprintf("%08x", tc.RemoteID),
			SAF:       tc.SAF,
		},
	}
	if tc.LocalRemote != nil {
		t.st.Remote = tc.LocalRemote.String()
	}
	if tc.ConnectFrom != nil {
		t.st.ConnectFrom = tc.ConnectFrom.String()
	}
	t.logf = func(format string, a ...any) {
		fmt.Fprintf(os.Stderr, "[%s] %s\n", tc.Name, fmt.Sprintf(format, a...))
	}
	t.eng = engine.Config{
		RemoteAddr:   tc.Peer,
		LocalAddr:    tc.ConnectFrom,
		LocalID:      tc.LocalID & 0xFFFFFF,
		RemoteID:     tc.RemoteID & 0xFFFFFF,
		LocalIDType:  uint8(tc.LocalID >> 24),
		RemoteIDType: uint8(tc.RemoteID >> 24),
		SAF:          tc.SAF,
		Key:          tc.Key,
		Header: codec.HeaderFields{
			Version:      tc.ALEPKTVersion,
			AppType:      tc.ApplicationType,
			NR:           tc.NRFlag,
			ServiceClass: tc.ServiceClass,
		},
		Timeout: tc.HandshakeTimeout,
		// AU2 mismatches are warnings, not failures; keep Logf nil so packet
		// hex logging stays off unless a debugger sets it.
		Warnf: t.logf,
	}
	if tc.LocalType == config.LocalTypeUDP {
		udp, err := appnet.ListenUDP(tc.Listen, appnet.UDPOptions{
			Remote: tc.LocalRemote,
			Queue:  t.queue,
			Logf:   t.logf,
		})
		if err != nil {
			return nil, err
		}
		t.app, t.udp = udp, udp
		t.st.Listen = udp.Addr().String()
		return t, nil
	}
	app, err := appnet.Listen(tc.Listen, appnet.Options{
		Policy:        tc.Policy,
		Queue:         t.queue,
		Logf:          t.logf,
		OnCurrentGone: t.onAppGone,
		// With the app-driven lifecycle a clean app close (FIN) must release
		// the secure connection too, not just a failed socket.
		EOFEndsApp: tc.ConnectMode == config.ConnectOnTCPConnect,
	})
	if err != nil {
		return nil, err
	}
	t.app = app
	t.st.Listen = app.Addr().String()
	return t, nil
}

// onAppGone applies the tunnel's lifecycle to the local app closing. In
// on-tcp-connect mode it cancels the attempt in flight; runSession's context
// watcher then sends DI 0,0 and closes the session, and the run loop waits
// for the next app. In on-start mode the secure connection stays up.
func (t *tunnel) onAppGone(net.Conn) {
	if t.cfg.ConnectMode != config.ConnectOnTCPConnect {
		t.logf("local app closed; keeping the secure connection")
		return
	}
	t.mu.Lock()
	cancel := t.attemptCancel
	t.mu.Unlock()
	if cancel == nil {
		return
	}
	// runSession's context watcher sends the DI and logs the release when
	// it is on the wire.
	t.logf("local app closed")
	cancel()
}

func (t *tunnel) publish() {
	t.st.QueueBytes = t.queue.Depth()
	if t.udp != nil {
		t.st.DroppedBytes = t.udp.Dropped()
	}
	if err := t.store.Set(t.cfg.Name, t.st); err != nil {
		t.logf("status: %v", err)
	}
}

// run serves the tunnel until ctx is cancelled, using the lifecycle selected
// by connect_mode.
func (t *tunnel) run(ctx context.Context) {
	go t.app.Serve()
	defer t.app.Close()

	if t.cfg.ConnectMode == config.ConnectOnTCPConnect {
		t.runOnTCPConnect(ctx)
	} else {
		t.runOnStart(ctx)
	}

	t.st.State = "stopped"
	t.publish()
	t.logf("stopped")
}

// connectAndServe performs one handshake and, if it succeeds, serves the
// session until it ends. It reports whether the handshake completed; the
// error is why the attempt ended.
func (t *tunnel) connectAndServe(ctx context.Context) (bool, error) {
	t.st.State = "connecting"
	t.st.LastError = ""
	t.st.LocalAddr = ""
	t.publish()

	started := time.Now()
	sess, err := engine.HandshakeContext(ctx, t.eng)
	if err != nil {
		return false, err
	}
	t.st.State = "connected"
	t.st.HandshakeMS = time.Since(started).Milliseconds()
	t.st.LocalAddr = sess.Conn.LocalAddr().String()
	t.st.LastError = ""
	t.publish()
	t.logf("handshake complete in %d ms from %s", t.st.HandshakeMS, t.st.LocalAddr)

	t.mu.Lock()
	t.curSession = sess
	t.mu.Unlock()

	diText := "DI sent"
	if t.cfg.ConnectMode == config.ConnectOnTCPConnect {
		// The app-driven release also ends this app's cycle.
		diText = "DI sent and connection released"
	}
	err = runSession(ctx, sess, t.queue, t.app, t.cfg.Period, t.cfg.MaxDTsPerTick, t.logf, diText)

	t.mu.Lock()
	t.curSession = nil
	t.mu.Unlock()
	sess.Close()
	if err == nil {
		err = errors.New("session ended")
	}
	return true, err
}

// runOnStart keeps the secure connection up for the daemon's lifetime,
// reconnecting with backoff after any failure. Local app connects and
// disconnects do not affect it.
func (t *tunnel) runOnStart(ctx context.Context) {
	backoff := t.cfg.Retry
	for ctx.Err() == nil {
		connected, err := t.connectAndServe(ctx)
		if ctx.Err() != nil {
			break
		}
		if connected {
			backoff = t.cfg.Retry
		}
		t.reconnects++
		t.st.State = "retrying"
		t.st.LocalAddr = ""
		t.st.LastError = err.Error()
		t.st.Reconnects = t.reconnects
		t.publish()
		t.logf("disconnected: %v; retrying in %s", err, backoff)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
		backoff *= 2
		if backoff > t.cfg.MaxRetry {
			backoff = t.cfg.MaxRetry
		}
	}
}

// runOnTCPConnect ties the secure connection to the local app: it waits for
// an app, handshakes and serves while that app stays connected, releases the
// connection (DI 0,0) when the app terminates, then waits for the next app.
// Peer failures while the app is still connected are retried with backoff.
func (t *tunnel) runOnTCPConnect(ctx context.Context) {
	for ctx.Err() == nil {
		t.st.State = "waiting"
		t.st.LastError = ""
		t.st.LocalAddr = ""
		t.publish()
		t.logf("waiting for a local app connection")
		if !t.app.WaitForApp(ctx.Done()) {
			break
		}

		attemptCtx, cancel := context.WithCancel(ctx)
		t.mu.Lock()
		t.attemptCancel = cancel
		t.mu.Unlock()
		if !t.app.HasApp() {
			// The app came and went before the attempt started.
			cancel()
		}

		backoff := t.cfg.Retry
		for attemptCtx.Err() == nil {
			connected, err := t.connectAndServe(attemptCtx)
			if attemptCtx.Err() != nil {
				break
			}
			if connected {
				backoff = t.cfg.Retry
			}
			t.reconnects++
			t.st.State = "retrying"
			t.st.LocalAddr = ""
			t.st.LastError = err.Error()
			t.st.Reconnects = t.reconnects
			t.publish()
			t.logf("disconnected: %v; retrying in %s", err, backoff)

			timer := time.NewTimer(backoff)
			select {
			case <-attemptCtx.Done():
			case <-timer.C:
			}
			timer.Stop()
			backoff *= 2
			if backoff > t.cfg.MaxRetry {
				backoff = t.cfg.MaxRetry
			}
		}

		t.mu.Lock()
		t.attemptCancel = nil
		t.mu.Unlock()
		cancel()
		// The bytes the terminated app queued belong to its own session. If a
		// new app has already connected, keep the queue: some of it is its.
		if !t.app.HasApp() {
			if dropped := t.queue.Discard(); dropped > 0 {
				t.logf("discarded %d queued bytes from the terminated app", dropped)
			}
		}
	}
}

// runSession drives one established secure connection until it fails or ctx
// ends. One goroutine schedules outgoing DTs; one receives, validates and
// delivers incoming DTs.
func runSession(ctx context.Context, sess *engine.Session, queue *appnet.Queue, app appnet.Local, period time.Duration, maxPerTick int, logf func(string, ...any), diText string) error {
	r := &runner{
		sess:       sess,
		queue:      queue,
		app:        app,
		period:     period,
		maxPerTick: maxPerTick,
		logf:       logf,
		done:       make(chan struct{}),
	}
	stop := context.AfterFunc(ctx, func() {
		r.fail(ctx.Err())
		// A short write deadline keeps the DI from blocking shutdown. The close
		// is abortive for a pinned source; DisconnectAndClose gives the DI a
		// moment to leave the socket first, and still unblocks a receiver
		// waiting in ReadPacket.
		sess.Conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		if err := sess.DisconnectAndClose(0, 0); err != nil {
			logf("DI send failed: %v", err)
		} else {
			logf("%s", diText)
		}
	})
	defer stop()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); r.sender() }()
	go func() { defer wg.Done(); r.receiver() }()
	wg.Wait()
	return r.result()
}

type runner struct {
	sess       *engine.Session
	queue      *appnet.Queue
	app        appnet.Local
	period     time.Duration
	maxPerTick int
	logf       func(string, ...any)

	done chan struct{}
	once sync.Once
	mu   sync.Mutex
	err  error
}

// fail records the first terminal error and stops both goroutines.
func (r *runner) fail(err error) {
	if err == nil {
		return
	}
	r.mu.Lock()
	if r.err == nil {
		r.err = err
	}
	r.mu.Unlock()
	r.once.Do(func() { close(r.done) })
}

func (r *runner) result() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

// sender drains the queue once per scheduling period, up to maxPerTick DTs.
func (r *runner) sender() {
	ticker := time.NewTicker(r.period)
	defer ticker.Stop()
	for {
		select {
		case <-r.done:
			return
		case <-ticker.C:
		}
		for n := 0; n < r.maxPerTick; n++ {
			chunk, ok := r.queue.TryPop()
			if !ok {
				break
			}
			if err := r.sess.SendDT(chunk); err != nil {
				r.fail(err)
				return
			}
		}
	}
}

// receiver reads ALE packets, validates DTs and delivers them in order.
func (r *runner) receiver() {
	const poll = 200 * time.Millisecond
	noAppLogged := false
	for {
		select {
		case <-r.done:
			return
		default:
		}
		pkt, err := r.sess.ReadPacket(time.Now().Add(poll))
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			r.fail(fmt.Errorf("session read: %w", err))
			return
		}
		switch pkt.Type {
		case codec.ALETypeDI:
			r.fail(diError(pkt))
			return
		case codec.ALETypeDT:
			payload, err := r.sess.AcceptDT(pkt)
			if err != nil {
				r.fail(err)
				return
			}
			if err := r.deliver(payload, &noAppLogged); err != nil {
				r.fail(err)
				return
			}
		default:
			r.fail(&engine.ProtocolError{Message: "unexpected ALE type " + pkt.TypeName()})
			return
		}
	}
}

// deliver writes one received DT payload to the current local app. When no app
// is connected it waits rather than dropping bytes; the pause backpressures
// the secure connection. A failed write means that app socket is unusable, so
// it is dropped and the payload is offered to the next app: a dead local app
// alone never tears down the secure connection. It returns only when the
// runner stops.
func (r *runner) deliver(payload []byte, noAppLogged *bool) error {
	for {
		_, err := r.app.Write(payload)
		if err == nil {
			return nil
		}
		if !errors.Is(err, appnet.ErrNoApp) {
			r.logf("local app write failed: %v; dropping the app connection", err)
			r.app.DropCurrent()
		}
		if !*noAppLogged {
			r.logf("waiting for a local app connection to deliver incoming data")
			*noAppLogged = true
		}
		if !r.app.WaitForApp(r.done) {
			return errors.New("local app connection ended")
		}
	}
}

// diError turns a DI packet into the engine's typed disconnect error.
func diError(pkt *codec.ALEPKT) error {
	sp, err := codec.ParseSAPDU(pkt.SAPDU, 0)
	if err == nil && sp.Type == codec.SAPDUTypeDI {
		return &engine.PeerDisconnect{Reason: sp.Reason, SubReason: sp.SubReason}
	}
	return errors.New("peer DI")
}
