// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"chimera.dev/awgadapter/configcompat/profile"
	"chimera.dev/contracts"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	qb "chimera.dev/quicbridge"
	tb "chimera.dev/tlsbridge"
)

func carrierAddr(raw string) (netip.AddrPort, error) { return profile.CarrierAddr(raw) }

func validateCarrierMode(cfg Config, allowTLSClient bool) error {
	return profile.ValidateCarrierMode(cfg, allowTLSClient)
}

// Running means the managed worker is alive, not that VPN traffic is verified.
// AuthenticatedEvidence means recent carrier-side activity (including probes), not VPN delivery.
type CarrierStatus = contracts.CarrierStatus

type managedCarrier struct {
	mode, role   string
	cancel       context.CancelFunc
	stop         func() error
	closeOnce    sync.Once
	closed       chan struct{}
	closeErr     error
	done         chan struct{}
	lastErr      string
	traffic      func() bool
	paths        func() int
	drops        func() uint64
	http3Receive func() qb.MASQUERXStats
	sup          *carrierSupervision
}

// carrierInstance is one established carrier worker. The supervisor replaces
// it with a freshly dialled or re-listened instance built from the same
// validated, authenticated configuration; nothing else is ever substituted.
type carrierInstance struct {
	stop         func() error
	run          func()
	traffic      func() bool
	paths        func() int
	drops        func() uint64
	http3Receive func() qb.MASQUERXStats
	lastError    func() string
}

type carrierSupervision struct {
	mu         sync.Mutex
	current    *carrierInstance
	stopping   bool
	connecting atomic.Bool
	restarts   atomic.Uint64
	dropBase   atomic.Uint64
	lastErr    atomic.Pointer[string]
	logf       func(level, format string, args ...any)
}

// Variables only so tests can shorten them; production never changes them.
var (
	carrierRetryMin = time.Second
	carrierRetryMax = 30 * time.Second
	// An instance that ran this long resets the backoff to carrierRetryMin.
	carrierStableAfter = 60 * time.Second
	carrierDialTimeout = 15 * time.Second
)

const carrierMaxErrorLen = 240

func (s *carrierSupervision) get() *carrierInstance {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current
}

// install publishes an instance unless shutdown has begun.
func (s *carrierSupervision) install(i *carrierInstance) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping {
		return false
	}
	s.current = i
	return true
}

func (s *carrierSupervision) retire(i *carrierInstance) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == i {
		s.current = nil
	}
	if i.drops != nil {
		s.dropBase.Add(i.drops())
	}
}

// stopCurrent marks shutdown and stops the live instance, if any. Instances
// created after this point are stopped by the supervisor instead of installed.
func (s *carrierSupervision) stopCurrent() error {
	s.mu.Lock()
	s.stopping = true
	i := s.current
	s.mu.Unlock()
	if i != nil {
		return i.stop()
	}
	return nil
}

func (s *carrierSupervision) setErr(err error) {
	if err == nil {
		return
	}
	msg := err.Error()
	if len(msg) > carrierMaxErrorLen {
		msg = msg[:carrierMaxErrorLen]
	}
	s.lastErr.Store(&msg)
}

func (s *carrierSupervision) lastError() string {
	if p := s.lastErr.Load(); p != nil {
		return *p
	}
	return ""
}

func (s *carrierSupervision) log(level, format string, args ...any) {
	if s.logf != nil {
		s.logf(level, format, args...)
	}
}

func onceStop(f func() error) func() error {
	var once sync.Once
	var err error
	return func() error { once.Do(func() { err = f() }); return err }
}

func sleepCarrierBackoff(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func nextCarrierBackoff(d time.Duration) time.Duration {
	d *= 2
	if d > carrierRetryMax {
		d = carrierRetryMax
	}
	return d
}

// supervise keeps one carrier instance established for the lifetime of the
// managed carrier. It never changes mode, endpoints or credentials, never
// falls back to direct UDP, and exits only when the carrier is closed.
func (m *managedCarrier) supervise(ctx context.Context, connect func(context.Context) (*carrierInstance, error), first *carrierInstance) {
	defer close(m.done)
	s := m.sup
	backoff := carrierRetryMin
	inst := first
	failures := 0
	for {
		if inst == nil {
			s.connecting.Store(true)
			i, err := connect(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				s.setErr(err)
				failures++
				if failures == 1 || failures%10 == 0 {
					s.log("WARN", "Managed %s carrier not established (attempt %d): %s; retrying", m.mode, failures, s.lastError())
				}
				if !sleepCarrierBackoff(ctx, backoff) {
					return
				}
				backoff = nextCarrierBackoff(backoff)
				continue
			}
			inst = i
		}
		if ctx.Err() != nil || !s.install(inst) {
			_ = inst.stop()
			return
		}
		s.connecting.Store(false)
		if failures > 0 || s.restarts.Load() > 0 {
			s.log("INFO", "Managed %s carrier established after %d failed attempt(s); restarts=%d", m.mode, failures, s.restarts.Load())
		}
		failures = 0
		started := time.Now()
		inst.run()
		reason := ""
		if inst.lastError != nil {
			reason = inst.lastError()
		}
		_ = inst.stop()
		s.retire(inst)
		inst = nil
		if ctx.Err() != nil {
			return
		}
		s.connecting.Store(true)
		s.restarts.Add(1)
		if reason == "" {
			reason = "carrier worker exited"
		}
		s.setErr(errors.New(reason))
		s.log("WARN", "Managed %s carrier worker exited (%s); re-establishing with the same authenticated configuration", m.mode, s.lastError())
		if time.Since(started) >= carrierStableAfter {
			backoff = carrierRetryMin
		}
		if !sleepCarrierBackoff(ctx, backoff) {
			return
		}
		backoff = nextCarrierBackoff(backoff)
	}
}

const managedCarrierCloseTimeout = 10 * time.Second

func (m *managedCarrier) close() error { return m.closeWithin(managedCarrierCloseTimeout) }

// A timed-out shutdown is not permission to start another carrier. The
// manager latches the failure and requires operator verification. A single
// cleanup goroutine may continue while the manager reports the timeout.
func (m *managedCarrier) closeWithin(limit time.Duration) error {
	m.closeOnce.Do(func() {
		m.closed = make(chan struct{})
		m.cancel()
		go func() {
			defer close(m.closed)
			err := m.stop()
			<-m.done
			// Several carriers also close their sockets on context cancellation.
			// An already-closed socket is benign only after the worker exits.
			if err != nil && !errors.Is(err, net.ErrClosed) {
				m.closeErr = err
			}
		}()
	})
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-m.closed:
		return m.closeErr
	case <-timer.C:
		return fmt.Errorf("managed %s carrier shutdown timed out after %s; termination unverified", m.mode, limit)
	}
}

func (m *managedCarrier) status() CarrierStatus {
	s := CarrierStatus{Mode: m.mode, Role: m.role, Running: true}
	if m.http3Receive != nil {
		v := contracts.HTTP3ReceiveStats(m.http3Receive())
		s.HTTP3Receive = &v
	}
	select {
	case <-m.done:
		s.Running = false
		s.StoppedUnexpectedly = true
		s.LastError = m.lastErr
		return s
	default:
	}
	if m.traffic != nil {
		s.AuthenticatedEvidence = m.traffic()
	}
	if m.paths != nil {
		s.HealthyPaths = m.paths()
	}
	if m.drops != nil {
		s.OversizeDrops = m.drops()
	}
	if m.sup != nil {
		s.Connecting = m.sup.connecting.Load()
		s.Restarts = m.sup.restarts.Load()
		s.LastError = m.sup.lastError()
	}
	return s
}

func carrierTLS(c CarrierConfig) (*tls.Config, error) {
	data, err := os.ReadFile(c.CA)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return nil, errors.New("invalid carrier CA")
	}
	pair, err := qb.LoadTLSKeyPair(c.Cert, c.Key)
	if err != nil {
		return nil, err
	}
	alpn := qb.ALPNLarge
	if c.Mode == "http3" {
		alpn = qb.MASQUEALPN
	}
	t := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{alpn}, Certificates: []tls.Certificate{pair}}
	if c.Role == "server" {
		t.ClientAuth = tls.RequireAndVerifyClientCert
		t.ClientCAs = roots
	} else {
		t.RootCAs = roots
		t.ServerName = c.ServerName
	}
	return t, nil
}

// startManagedCarrierWithLog validates the configuration and credentials
// synchronously; those failures stop startup as before. A server's first
// listen also stays synchronous (port or address conflicts are configuration
// errors). A client's first dial and every later re-establishment run under
// the supervisor, so an unreachable server or an exhausted bridge reconnect
// budget never leaves the session permanently without its carrier.
func startManagedCarrierWithLog(cfg Config, logf func(level, format string, args ...any)) (*managedCarrier, error) {
	return startManagedCarrierWithPolicy(cfg, logf, false, nil)
}

func startManagedCarrierWithPolicy(cfg Config, logf func(level, format string, args ...any), allowTLSClient bool, updateEndpoint func(string) error) (*managedCarrier, error) {
	if err := validateCarrierMode(cfg, allowTLSClient); err != nil {
		return nil, err
	}
	connect, err := carrierConnectorWithUpdate(cfg, updateEndpoint)
	if err != nil {
		return nil, err
	}
	c := cfg.Interface.Carrier
	ctx, cancel := context.WithCancel(context.Background())
	sup := &carrierSupervision{logf: logf}
	m := &managedCarrier{mode: c.Mode, role: c.Role, cancel: cancel, done: make(chan struct{}), sup: sup}
	m.stop = sup.stopCurrent
	m.traffic = func() bool { i := sup.get(); return i != nil && i.traffic != nil && i.traffic() }
	m.paths = func() int {
		if i := sup.get(); i != nil && i.paths != nil {
			return i.paths()
		}
		return 0
	}
	m.drops = func() uint64 {
		n := sup.dropBase.Load()
		if i := sup.get(); i != nil && i.drops != nil {
			n += i.drops()
		}
		return n
	}
	if c.Mode == "http3" {
		m.http3Receive = func() qb.MASQUERXStats {
			if i := sup.get(); i != nil && i.http3Receive != nil {
				return i.http3Receive()
			}
			return qb.MASQUERXStats{}
		}
	}
	var first *carrierInstance
	if c.Role == "server" {
		first, err = connect(ctx)
		if err != nil {
			cancel()
			return nil, err
		}
	} else {
		sup.connecting.Store(true)
	}
	go m.supervise(ctx, connect, first)
	return m, nil
}

// servedInstance runs serve as the instance worker and reports the error it
// returned (for example an exhausted bridge reconnect budget) as the reason.
func servedInstance(i *carrierInstance, serve func() error, live func() string) *carrierInstance {
	var exit atomic.Pointer[string]
	i.run = func() {
		if err := serve(); err != nil {
			msg := err.Error()
			exit.Store(&msg)
		}
	}
	i.lastError = func() string {
		if p := exit.Load(); p != nil {
			return *p
		}
		if live != nil {
			return live()
		}
		return ""
	}
	return i
}

func carrierConnectorWithUpdate(cfg Config, updateEndpoint func(string) error) (func(context.Context) (*carrierInstance, error), error) {
	c := cfg.Interface.Carrier
	backend := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(cfg.Interface.ListenPort)))
	if c.Door && c.Mode != "quic" && c.Mode != "http3" && c.Mode != "tls" {
		return nil, errors.New("the website disguise covers the QUIC, HTTP/3 and TLS carriers")
	}
	switch c.Mode {
	case "quic", "http3":
		if c.Door {
			return doorQUICConnector(cfg)
		}
		t, err := carrierTLS(c)
		if err != nil {
			return nil, err
		}
		if c.Role == "server" {
			return func(ctx context.Context) (*carrierInstance, error) {
				if c.Mode == "quic" {
					s, err := qb.ListenServerPinned(c.Listen, backend, t.Clone(), c.PeerPin)
					if err != nil {
						return nil, err
					}
					return servedInstance(&carrierInstance{stop: onceStop(s.Close), drops: s.OversizeDrops}, func() error { return s.Serve(ctx) }, nil), nil
				}
				s, err := qb.ListenMASQUEServerPinnedMode(c.Listen, backend, t.Clone(), c.PeerPin, true)
				if err != nil {
					return nil, err
				}
				return servedInstance(&carrierInstance{stop: onceStop(s.Close), drops: s.OversizeDrops, http3Receive: s.ReceiveStats}, func() error { return s.Serve(ctx) }, nil), nil
			}, nil
		}
		return func(ctx context.Context) (*carrierInstance, error) {
			dialCtx, stopDial := context.WithTimeout(ctx, carrierDialTimeout)
			defer stopDial()
			if c.Mode == "quic" {
				cl, err := qb.DialClient(dialCtx, c.Listen, c.Remote, t.Clone())
				if err != nil {
					return nil, err
				}
				if err := cl.PinLocalSender(backend); err != nil {
					_ = cl.Close()
					return nil, err
				}
				return servedInstance(&carrierInstance{stop: onceStop(cl.Close), drops: cl.OversizeDrops, traffic: cl.Connected}, func() error { return cl.Serve(ctx) }, cl.LastError), nil
			}
			cl, err := qb.DialMASQUEClientMode(dialCtx, c.Listen, c.Remote, c.Target, t.Clone(), true)
			if err != nil {
				return nil, err
			}
			if err := cl.PinLocalSender(backend); err != nil {
				_ = cl.Close()
				return nil, err
			}
			return servedInstance(&carrierInstance{stop: onceStop(cl.Close), drops: cl.OversizeDrops, traffic: cl.Connected, http3Receive: cl.ReceiveStats}, func() error { return cl.Serve(ctx) }, cl.LastError), nil
		}, nil
	case "tls":
		load := tb.LoadCredentials
		if c.Door && c.Role == "client" {
			load = tb.LoadDoorClientCredentials
		}
		cert, roots, err := load(c.Cert, c.Key, c.CA)
		if err != nil {
			return nil, err
		}
		if c.Role == "server" {
			listen, err := carrierAddr(c.Listen)
			if err != nil {
				return nil, err
			}
			pins, err := profile.ParsePinList(c.PeerPin)
			if err != nil {
				return nil, err
			}
			localPort := int(listen.Port())
			if len(c.RelayPorts) == 1 {
				relay, err := carrierAddr(c.RelayPorts[0])
				if err != nil {
					return nil, err
				}
				localPort = int(relay.Port())
			}
			endpoint := tb.Endpoint{
				Local: net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: localPort},
				Peer:  net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(cfg.Interface.ListenPort)},
			}
			return func(ctx context.Context) (*carrierInstance, error) {
				ln, err := net.Listen("tcp", c.Listen)
				if err != nil {
					return nil, err
				}
				lc := tb.ListenerConfig{
					Certificate: cert, Roots: roots, Pins: pins,
					Endpoint: endpoint, MaxConnections: 1, ReadIdle: tb.DefaultReadIdle,
					Padded: c.PaddedFrames(),
				}
				if c.Door {
					if lc, err = doorTLSListenerConfig(c, lc); err != nil {
						_ = ln.Close()
						return nil, err
					}
				}
				l, err := tb.NewListener(lc)
				if err != nil {
					_ = ln.Close()
					return nil, err
				}
				return servedInstance(&carrierInstance{
					stop:  onceStop(ln.Close),
					paths: func() int { return int(l.Stats().Active) },
				}, func() error { return l.Serve(ctx, ln) }, nil), nil
			}, nil
		}
		ports, err := validateTLSCarrier(cfg, true)
		if err != nil {
			return nil, err
		}
		if len(ports) < 2 || updateEndpoint == nil {
			return nil, errors.New("TLS client carrier requires a managed endpoint owner and relay port pool")
		}
		owner := &tlsCandidateOwner{}
		return func(ctx context.Context) (*carrierInstance, error) {
			inner, err := owner.startWithCredentials(ctx, cfg, cert, roots, updateEndpoint)
			if err != nil {
				return nil, err
			}
			return &carrierInstance{
				stop: onceStop(func() error { return owner.stop(managedCarrierCloseTimeout) }),
				run:  func() { <-inner.done },
				paths: func() int {
					select {
					case <-inner.done:
						return 0
					default:
						return 1
					}
				},
				lastError: func() string { return inner.lastErr },
			}, nil
		}, nil
	}
	return nil, fmt.Errorf("invalid managed carrier mode")
}
