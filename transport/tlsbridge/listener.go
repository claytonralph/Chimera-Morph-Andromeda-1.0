// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const DefaultReadIdle = 2 * time.Minute

var ErrEndpointBusy = errors.New("tlsbridge: endpoint already owned")

// Endpoint is one operator-assigned loopback UDP association. It must not be
// shared with another independently configured listener or external process.
type Endpoint struct{ Local, Peer net.UDPAddr }

func (e Endpoint) valid() bool {
	return e.Local.IP.IsLoopback() && e.Peer.IP.IsLoopback() && e.Local.Port > 0 && e.Local.Port <= 65535 && e.Peer.Port > 0 && e.Peer.Port <= 65535 && e.Local.Zone == "" && e.Peer.Zone == "" && (e.Local.IP.To4() != nil) == (e.Peer.IP.To4() != nil) && e.Local.String() != e.Peer.String()
}

func (e Endpoint) dialContext(ctx context.Context) (*net.UDPConn, error) {
	if ctx == nil {
		return nil, errors.New("tlsbridge: UDP endpoint context required")
	}
	if !e.valid() {
		return nil, errors.New("tlsbridge: distinct fixed loopback UDP endpoints required")
	}
	network := "udp6"
	if e.Local.IP.To4() != nil {
		network = "udp4"
	}
	d := net.Dialer{LocalAddr: &e.Local, Control: exclusiveUDPControl}
	conn, err := d.DialContext(ctx, network, e.Peer.String())
	if err != nil {
		return nil, err
	}
	return conn.(*net.UDPConn), nil
}

// MaxPins bounds the client certificate pins a listener admits. The listener
// still relays one session at a time to its fixed local endpoint.
const MaxPins = 64

// ListenerConfig describes a SINGLE logical peer. Pins may represent rotation
// certificates for that peer only. Credentials must remain immutable.
type ListenerConfig struct {
	Certificate    tls.Certificate
	Roots          *x509.CertPool
	Pins           [][sha256.Size]byte
	Endpoint       Endpoint
	MaxConnections int           // includes handshakes and admitted session; 1..64
	ReadIdle       time.Duration // bidirectional inactivity bound for managed relay sessions
	// Padded selects the padded frame format; both ends must agree. There is
	// no automatic fallback to the legacy format.
	Padded bool
	// Door, when set, disguises the listener as a website (see door.go):
	// Certificate is then the website certificate shown to every visitor,
	// and Roots and Pins admit device proofs instead of client certificates.
	Door *DoorConfig
}

type ListenerStats struct {
	CapacityRejected, AdmissionRejected, AuthOrHandshakeFailed, Admitted, Ended uint64
	Active                                                                      int64
	RelayFailed                                                                 uint64
	Relay                                                                       RelayStats
	Visitors                                                                    uint64 // connections served the website
}
type Listener struct {
	cfg                                                              ListenerConfig
	slots                                                            chan struct{}
	owned                                                            atomic.Bool
	running                                                          atomic.Bool
	capacityRejected, admissionRejected, authFailed, admitted, ended atomic.Uint64
	active                                                           atomic.Int64
	relayFailed                                                      atomic.Uint64
	relayMetrics                                                     RelayMetrics
	door                                                             *doorServer
	visitors                                                         atomic.Uint64
	// sources counts, per remote address, the door connections that have
	// not proven themselves to be a device (handshakes and website visits).
	sourcesMu sync.Mutex
	sources   map[netip.Addr]int
}

// doorMaxPerSource bounds how many of the shared visitor slots one remote
// address may hold, so a single host cannot fill them all and keep devices
// from reaching the door. Browsers open about six connections per site.
const doorMaxPerSource = 32

// claimSource admits one more unproven connection from addr. Connections
// whose address is unknown are not counted.
func (l *Listener) claimSource(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	limit := min(doorMaxPerSource, cap(l.slots))
	l.sourcesMu.Lock()
	defer l.sourcesMu.Unlock()
	if l.sources == nil {
		l.sources = map[netip.Addr]int{}
	}
	if l.sources[addr] >= limit {
		return false
	}
	l.sources[addr]++
	return true
}

func (l *Listener) releaseSource(addr netip.Addr) {
	if !addr.IsValid() {
		return
	}
	l.sourcesMu.Lock()
	defer l.sourcesMu.Unlock()
	if l.sources[addr]--; l.sources[addr] <= 0 {
		delete(l.sources, addr)
	}
}

func remoteAddr(c net.Conn) netip.Addr {
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip.Unmap()
		}
	}
	return netip.Addr{}
}

func NewListener(cfg ListenerConfig) (*Listener, error) {
	ownedCertificate, err := cloneTLSCertificate(cfg.Certificate)
	if err != nil {
		return nil, err
	}
	cfg.Certificate = ownedCertificate
	if _, err := config(cfg.Certificate, cfg.Roots); err != nil {
		return nil, err
	}
	if !cfg.Endpoint.valid() || cfg.MaxConnections < 1 || cfg.MaxConnections > 64 || cfg.ReadIdle <= 0 || cfg.ReadIdle > 24*time.Hour {
		return nil, errors.New("tlsbridge: invalid listener limits or endpoint")
	}
	if len(cfg.Pins) < 1 || len(cfg.Pins) > MaxPins {
		return nil, errors.New("tlsbridge: invalid client pins")
	}
	for i, p := range cfg.Pins {
		for _, q := range cfg.Pins[:i] {
			if p == q {
				return nil, errors.New("tlsbridge: duplicate client pin")
			}
		}
	}
	cfg.Pins = append([][32]byte(nil), cfg.Pins...)
	cfg.Roots = cfg.Roots.Clone()
	cfg.Endpoint.Local.IP = append(net.IP(nil), cfg.Endpoint.Local.IP...)
	cfg.Endpoint.Peer.IP = append(net.IP(nil), cfg.Endpoint.Peer.IP...)
	l := &Listener{cfg: cfg}
	slots := cfg.MaxConnections
	if cfg.Door != nil {
		d, err := newDoorServer(cfg)
		if err != nil {
			return nil, err
		}
		l.door = d
		// Handshakes and website visitors share these slots; the tunnel
		// itself is still exclusive (see handleSession).
		slots = d.maxVisitors
	}
	l.slots = make(chan struct{}, slots)
	return l, nil
}
func (l *Listener) Stats() ListenerStats {
	return ListenerStats{CapacityRejected: l.capacityRejected.Load(), AdmissionRejected: l.admissionRejected.Load(), AuthOrHandshakeFailed: l.authFailed.Load(), Admitted: l.admitted.Load(), Ended: l.ended.Load(), Active: l.activeSessions(), RelayFailed: l.relayFailed.Load(), Relay: l.relayMetrics.Snapshot(), Visitors: l.visitors.Load()}
}

func (l *Listener) activeSessions() int64 {
	if l.door != nil {
		return int64(l.door.sessions.count())
	}
	return l.active.Load()
}

// Serve takes ownership of ln. It closes the listener and joins every worker
// on cancellation or accept failure. Only one Serve invocation is permitted.
func (l *Listener) Serve(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("tlsbridge: listener required")
	}
	if l == nil {
		_ = ln.Close()
		return errors.New("tlsbridge: listener owner required")
	}
	if ctx == nil {
		_ = ln.Close()
		return errors.New("tlsbridge: listener context required")
	}
	if !l.running.CompareAndSwap(false, true) {
		_ = ln.Close()
		return errors.New("tlsbridge: listener already used")
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	if l.door != nil {
		stopSite := l.door.start(ln.Addr())
		defer stopSite()
	}
	defer func() {
		cancel()
		ln.Close()
		stop()
		wg.Wait()
	}()
	for {
		raw, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		if ctx.Err() != nil {
			raw.Close()
			return ctx.Err()
		}
		// In door mode the slots cover only unproven connections: a device
		// gives its slot back once its knock checks out (device sessions are
		// bounded by MaxSessions instead), and one address may not hold more
		// than doorMaxPerSource of them.
		var src netip.Addr
		if l.door != nil {
			src = remoteAddr(raw)
			if !l.claimSource(src) {
				l.capacityRejected.Add(1)
				raw.Close()
				continue
			}
		}
		select {
		case l.slots <- struct{}{}:
			wg.Add(1)
			var once sync.Once
			release := func() {
				once.Do(func() {
					<-l.slots
					if l.door != nil {
						l.releaseSource(src)
					}
				})
			}
			go func() { defer wg.Done(); defer release(); l.handle(ctx, raw, release) }()
		default:
			if l.door != nil {
				l.releaseSource(src)
			}
			l.capacityRejected.Add(1)
			raw.Close()
		}
	}
}

// sessionAccept authenticates a connection and runs admission (the callback)
// before the session is ready.
type sessionAccept func(ctx context.Context, admit func(context.Context) error) (*Session, error)

func (l *Listener) handle(ctx context.Context, raw net.Conn, releaseSlot func()) {
	defer raw.Close()
	if l.door != nil {
		tc, device, ok := l.door.open(ctx, raw, l)
		if !ok {
			return
		}
		releaseSlot()
		l.handleSession(ctx, func(ctx context.Context, admit func(context.Context) error) (*Session, error) {
			return acceptDoor(ctx, raw, tc, admit, l.cfg.ReadIdle, l.cfg.Padded)
		}, &device)
		return
	}
	l.handleSession(ctx, func(ctx context.Context, admit func(context.Context) error) (*Session, error) {
		return acceptMode(ctx, raw, l.cfg.Certificate, l.cfg.Roots, l.cfg.Pins, admit, l.cfg.ReadIdle, l.cfg.Padded)
	}, nil)
}

// handleSession admits one authenticated session and relays it. The caller
// owns the raw connection. Without door mode the session takes the
// listener's exclusive endpoint; in door mode device (the proven device's
// pin) shares the listener with other devices (see doorSessions).
func (l *Listener) handleSession(ctx context.Context, accept sessionAccept, device *[32]byte) {
	var udp *net.UDPConn
	var releaseShared func()
	acquired := false
	// Ownership persists until both relay workers have joined and the UDP socket
	// has closed, including failures after admission but before the ready byte.
	defer func() {
		if udp != nil {
			udp.Close()
		}
		if acquired {
			l.active.Store(0)
			l.owned.Store(false)
		}
		if releaseShared != nil {
			releaseShared()
		}
	}()
	// cancelSession also lets the door end this session when the same device
	// connects again (the newest session wins).
	ctx, cancelSession := context.WithCancel(ctx)
	defer cancelSession()
	admissionAttempted := false
	s, err := accept(ctx, func(admissionCtx context.Context) error {
		admissionAttempted = true
		if admissionCtx.Err() != nil {
			return admissionCtx.Err()
		}
		if device != nil && l.door != nil {
			release, err := l.door.sessions.claim(*device, cancelSession)
			if err != nil {
				return err
			}
			releaseShared = release
			udp, err = dialSessionUDP(admissionCtx, l.cfg.Endpoint.Peer)
			if err != nil {
				return err
			}
			return admissionCtx.Err()
		}
		if !l.owned.CompareAndSwap(false, true) {
			return ErrEndpointBusy
		}
		acquired = true
		var err error
		udp, err = l.cfg.Endpoint.dialContext(admissionCtx)
		if err != nil {
			return err
		}
		if err := admissionCtx.Err(); err != nil {
			return err
		}
		l.active.Store(1)
		return nil
	})
	if err != nil {
		if admissionAttempted {
			l.admissionRejected.Add(1)
		} else {
			l.authFailed.Add(1)
		}
		return
	}
	defer s.Close()
	l.admitted.Add(1)
	defer l.ended.Add(1)
	err = RelayWithMetrics(ctx, s, udp, &l.relayMetrics)
	cancelSession()
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		l.relayFailed.Add(1)
	}
}
