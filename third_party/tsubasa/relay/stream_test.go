// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/sizing"
	"github.com/AFK-in-RL/tsubasa/streamconn"
)

// chanApp is an in-memory PacketIO for tests: push a datagram on `in`, read what
// the transport delivers back on `out`.
type chanApp struct {
	in  chan []byte
	out chan []byte

	once sync.Once
	wake chan struct{}
}

func (a *chanApp) woken() chan struct{} {
	a.once.Do(func() { a.wake = make(chan struct{}, 1) })
	return a.wake
}

func (a *chanApp) ReadPacket() ([]byte, error) {
	select {
	case p := <-a.in:
		return p, nil
	case <-a.woken():
		return nil, errUpTimeout
	case <-time.After(500 * time.Millisecond):
		return nil, errUpTimeout // lets the loop re-check ctx
	}
}

func (a *chanApp) WakeRead() {
	select {
	case a.woken() <- struct{}{}:
	default:
	}
}
func (a *chanApp) WritePacket(p []byte) error {
	a.out <- append([]byte(nil), p...)
	return nil
}
func (a *chanApp) Close() error { return nil }

type trackingListener struct {
	net.Listener
	accepted chan net.Conn
}

func (l *trackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepted <- c
	}
	return c, err
}

// TestStreamTransportEcho runs the TCP/stream fallback end-to-end: a client and
// server over a loopback TCP connection, datagrams echoed through the upstream,
// including a payload large enough to be fragmented.
func TestStreamTransportEcho(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := Config{
		PSK:     crypto.DerivePSK("stream transport test pre-shared key, long enough"),
		Win:     sizing.Window{Lo: 312, Hi: 532},
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
	}
	echo := startEcho(ctx, t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go NewStreamServer(ln, echo, cfg).Run(ctx)

	app := &chanApp{in: make(chan []byte, 4), out: make(chan []byte, 4)}
	cli := NewStreamClient(app, StreamDialer(ln.Addr().String(), nil), cfg)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("stream client start: %v", err)
	}

	for _, n := range []int{1, 50, 500, 533, 1500, 8000} { // 533/8000 force pad/split
		msg := make([]byte, n)
		for i := range msg {
			msg[i] = byte(i*7 + n)
		}
		app.in <- msg
		select {
		case got := <-app.out:
			if !bytes.Equal(got, msg) {
				t.Errorf("n=%d echo mismatch: got %d bytes", n, len(got))
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("n=%d: no echo within 3s", n)
		}
	}
}

func TestStreamClientSwitchCurrentExitIsNoop(t *testing.T) {
	c := &StreamClient{}
	if err := c.SwitchTo(0); err != nil {
		t.Fatalf("SwitchTo(0): %v", err)
	}
	if err := c.SwitchTo(1); err == nil {
		t.Fatal("SwitchTo(1) unexpectedly succeeded on a single-exit stream client")
	}
}

func TestStreamClientRejectsMissingDependencies(t *testing.T) {
	if err := (&StreamClient{}).Start(context.Background()); err == nil {
		t.Fatal("Start accepted a nil application and dialer")
	}
	c := &StreamClient{app: &chanApp{in: make(chan []byte), out: make(chan []byte)}}
	if err := c.Start(context.Background()); err == nil {
		t.Fatal("Start accepted a nil dialer")
	}
	if c.started.Load() {
		t.Fatal("validation failure consumed the stream client's one-shot Start")
	}
	if err := (&StreamServer{}).Run(context.Background()); err == nil {
		t.Fatal("Run accepted a nil listener")
	}
}

func TestStreamClientReconnectsAfterConnectionLoss(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		PSK: crypto.DerivePSK("stream reconnect test pre-shared key, long enough"),
		Win: sizing.Window{Lo: 312, Hi: 532}, MaxWire: 1452, Policy: sizing.Auto,
		Idle: 30 * time.Second,
	}
	echo := startEcho(ctx, t)
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	ln := &trackingListener{Listener: base, accepted: make(chan net.Conn, 4)}
	go NewStreamServer(ln, echo, cfg).Run(ctx)

	app := &chanApp{in: make(chan []byte, 8), out: make(chan []byte, 8)}
	client := NewStreamClient(app, StreamDialer(base.Addr().String(), nil), cfg)
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	var first net.Conn
	select {
	case first = <-ln.accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not accept initial stream")
	}
	app.in <- []byte("before")
	select {
	case got := <-app.out:
		if !bytes.Equal(got, []byte("before")) {
			t.Fatalf("initial echo = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("initial stream did not echo")
	}
	_ = first.Close()
	select {
	case <-ln.accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("client did not reconnect")
	}
	app.in <- []byte("after")
	select {
	case got := <-app.out:
		if !bytes.Equal(got, []byte("after")) {
			t.Fatalf("post-reconnect echo = %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reconnected stream did not echo")
	}
}

func TestStreamHubSlowPeerDoesNotBlockOtherClients(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	dev := &fakeDevice{reads: make(chan []byte, 4), wrote: make(chan []byte, 4), done: make(chan struct{})}
	hub := newTunHub(dev)
	serverConn, clientConn := net.Pipe()
	cfg := probeCfg()
	srv := newStreamServerHub(nil, hub, cfg)
	serveDone, hubDone := make(chan struct{}), make(chan struct{})
	go func() { srv.serve(ctx, serverConn); close(serveDone) }()
	go func() { _ = hub.run(ctx); close(hubDone) }()
	defer func() {
		cancel()
		clientConn.Close()
		serverConn.Close()
		close(dev.done)
		<-serveDone
		<-hubDone
	}()
	cli := NewStreamClient(nil, func(context.Context) (net.Conn, error) { return clientConn, nil }, cfg)
	session, err := cli.connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wires, err := session.link.Encode(ipPacket("10.9.0.2", "1.1.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range wires {
		if err := session.sc.WriteMsg(w); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-dev.wrote:
	case <-time.After(time.Second):
		t.Fatal("client did not register")
	}
	fast := make(chan []byte, 1)
	hub.register(netip.MustParseAddr("10.9.0.3"), "fast", func(p []byte) { fast <- p })
	// This stream peer stops reading completely. Its first reply blocks a
	// synchronous net.Pipe write, but another client's reply must still pass.
	dev.reads <- ipPacket("1.1.1.1", "10.9.0.2")
	dev.reads <- ipPacket("1.1.1.1", "10.9.0.3")
	select {
	case <-fast:
	case <-time.After(time.Second):
		t.Fatal("slow stream peer blocked the shared TUN reader")
	}
}

func TestStreamClientHandshakeWriteHasDefaultTimeout(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close() // peer never reads the client hello
	cli := NewStreamClient(nil, func(context.Context) (net.Conn, error) { return a, nil }, probeCfg())
	done := make(chan error, 1)
	go func() { _, err := cli.connect(context.Background()); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("silent peer completed handshake")
		}
	case <-time.After(streamHandshakeTimeout + 2*time.Second):
		t.Fatal("handshake write exceeded default timeout")
	}
}

func TestStreamServerHandshakeWriteHasDefaultTimeout(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	cfg := probeCfg()
	done := make(chan struct{})
	go func() { NewStreamServer(nil, nil, cfg).serve(context.Background(), a); close(done) }()
	init, err := crypto.NewInitiator(cfg.PSK)
	if err != nil {
		t.Fatal(err)
	}
	hello, err := init.Hello()
	if err != nil {
		t.Fatal(err)
	}
	if err := streamconn.New(b, maxDatagram).WriteMsg(hello); err != nil {
		t.Fatal(err)
	}
	// A valid peer that never reads the response cannot occupy a handler forever.
	select {
	case <-done:
	case <-time.After(streamHandshakeTimeout + 2*time.Second):
		t.Fatal("server handshake write exceeded default timeout")
	}
}

func makeTestServerWithSession(t *testing.T, idle time.Duration) (context.Context, context.CancelFunc, *Server, *serverSession, *link.Link, *net.UDPConn) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	srvConn := udpListen(t)
	t.Cleanup(func() { _ = srvConn.Close() })
	cliConn := udpListen(t)
	t.Cleanup(func() { _ = cliConn.Close() })

	psk := crypto.DerivePSK("stream farewell reaper test pre-shared key")
	cfg := Config{
		PSK:     psk,
		MaxWire: 1400,
		Policy:  sizing.Auto,
		Idle:    idle,
		Streams: true,
		FEC:     FECConfig{Enabled: true, HARQ: true},
	}
	srv := NewServer(srvConn, nil, cfg)
	srv.streamDial = func(_ context.Context, _ string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			buf := make([]byte, 4096)
			for {
				if _, err := b.Write(buf); err != nil {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
		return a, nil
	}

	init, err := crypto.NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	init.Announce(crypto.CapStream)
	hello, err := init.Hello()
	if err != nil {
		t.Fatal(err)
	}
	r := crypto.NewResponder(psk)
	r.Announce(crypto.CapStream)
	resp, sSess, err := r.Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	cSess, err := init.Finish(resp)
	if err != nil {
		t.Fatal(err)
	}
	sLink, err := link.New(sSess, sizing.Window{}, 1400, sizing.Auto)
	if err != nil {
		t.Fatal(err)
	}
	cLink, err := link.New(cSess, sizing.Window{}, 1400, sizing.Auto)
	if err != nil {
		t.Fatal(err)
	}
	ss := &serverSession{
		link: sLink,
		up:   &hubUpstream{h: newTunHub(nil)},
		peer: cliConn.LocalAddr().(*net.UDPAddr),
		last: time.Now(),
		done: make(chan struct{}),
		key:  srv.keys.list()[0],
	}
	srv.mu.Lock()
	srv.sessions[sLink.ID()] = ss
	srv.mu.Unlock()
	return ctx, cancel, srv, ss, cLink, cliConn
}

func readStreamEvent(t *testing.T, cliConn *net.UDPConn, cLink *link.Link, timeout time.Duration) (link.Event, bool) {
	t.Helper()
	_ = cliConn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 2048)
	n, _, err := cliConn.ReadFromUDP(buf)
	if err != nil {
		return link.Event{}, false
	}
	evs, err := cLink.Decode(buf[:n])
	if err != nil || len(evs) == 0 {
		return link.Event{}, false
	}
	for _, ev := range evs {
		if ev.Type == link.EventStream {
			return ev, true
		}
	}
	return link.Event{}, false
}

func TestServerRepliesFarewellToUnknownStreamToken(t *testing.T) {
	ctx, _, srv, ss, cLink, cliConn := makeTestServerWithSession(t, 5*time.Second)
	const staleToken uint32 = 0x8000_0042
	// Non-Begins packet (just a PING frame: pn=1, below=0, fPing=0x06)
	stalePkt := []byte{0x01, 0x00, 0x06}
	srv.onStream(ctx, ss, link.Event{Type: link.EventStream, Token: staleToken, Data: stalePkt})

	srv.streamMu.Lock()
	nConns := len(srv.streamConns)
	srv.streamMu.Unlock()
	if nConns != 0 {
		t.Fatalf("expected 0 streamConns for stale non-Begins packet, got %d", nConns)
	}
	ev, ok := readStreamEvent(t, cliConn, cLink, time.Second)
	if !ok || ev.Token != staleToken || !rstream.IsFarewell(ev.Data) {
		t.Fatalf("expected Farewell reply for stale token %#x, got ok=%v tok=%#x", staleToken, ok, ev.Token)
	}
	// A stray Farewell for an unknown token must neither create a conn nor loop.
	srv.onStream(ctx, ss, link.Event{Type: link.EventStream, Token: staleToken, Data: rstream.Farewell()})
	srv.streamMu.Lock()
	nConns = len(srv.streamConns)
	srv.streamMu.Unlock()
	if nConns != 0 {
		t.Fatalf("expected 0 streamConns after stray Farewell, got %d", nConns)
	}
}

func TestServerStopsRepairsOnClientFarewell(t *testing.T) {
	ctx, _, srv, ss, _, cliConn := makeTestServerWithSession(t, 5*time.Second)
	const token uint32 = 0x8000_0077
	// Valid open packet: pn=1, below=0, fOpen=0x05, id=1, alen=5, "a:443"
	openPkt := append([]byte{0x01, 0x00, 0x05, 0x01, 0x05}, []byte("a:443")...)
	srv.onStream(ctx, ss, link.Event{Type: link.EventStream, Token: token, Data: openPkt})

	// Wait briefly for server stream conn to start.
	deadline := time.Now().Add(time.Second)
	var st *serverStreams
	for time.Now().Before(deadline) {
		srv.streamMu.Lock()
		st = srv.streamConns[streamKey{ss.key, token}]
		srv.streamMu.Unlock()
		if st != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st == nil {
		t.Fatal("server stream conn was not created")
	}
	// Send Farewell from client.
	srv.onStream(ctx, ss, link.Event{Type: link.EventStream, Token: token, Data: rstream.Farewell()})
	select {
	case <-st.conn.Done():
	case <-time.After(time.Second):
		t.Fatal("server stream conn did not close on client Farewell")
	}
	// Drain anything sent right before Farewell processed, then confirm silence.
	time.Sleep(50 * time.Millisecond)
	buf := make([]byte, 2048)
	for {
		_ = cliConn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		if _, _, err := cliConn.ReadFromUDP(buf); err != nil {
			break
		}
	}
	_ = cliConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, _, err := cliConn.ReadFromUDP(buf); err == nil {
		t.Fatalf("expected silence after client Farewell, received %d bytes", n)
	}
}

func TestServerStopsRepairsAndReapsOnAbruptClientExit(t *testing.T) {
	ctx, _, srv, ss, _, _ := makeTestServerWithSession(t, 200*time.Millisecond)
	const token uint32 = 0x8000_0099
	openPkt := append([]byte{0x01, 0x00, 0x05, 0x01, 0x05}, []byte("b:443")...)
	srv.onStream(ctx, ss, link.Event{Type: link.EventStream, Token: token, Data: openPkt})

	var st *serverStreams
	for i := 0; i < 50; i++ {
		srv.streamMu.Lock()
		st = srv.streamConns[streamKey{ss.key, token}]
		srv.streamMu.Unlock()
		if st != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st == nil {
		t.Fatal("server stream conn was not created")
	}
	// Simulate continuous outbound PTO/repair sends while the client never speaks again:
	// reaper must NOT treat ss.sent as client liveness!
	var stopSpam atomic.Bool
	go func() {
		for !stopSpam.Load() {
			ss.sent.Add(1)
			time.Sleep(10 * time.Millisecond)
		}
	}()
	defer stopSpam.Store(true)

	go srv.reaper(ctx)

	select {
	case <-ss.done:
	case <-time.After(2 * time.Second):
		t.Fatal("session was not reaped despite client silence while ss.sent kept incrementing")
	}
	select {
	case <-st.conn.Done():
	case <-time.After(time.Second):
		t.Fatal("server stream conn was not closed when its session was reaped")
	}
}
