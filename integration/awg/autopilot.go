// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	c "chimera.dev/contracts"
	"chimera.dev/controller/autopilot"
	"chimera.dev/controller/intelligence"
	"chimera.dev/coreruntime"
	"chimera.dev/door"
	morph "chimera.dev/morphengine/morph"
	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
)

// Chimera Autopilot, adapter side: it carries out the brain's decisions on
// the live device. Switching a transport only changes where the encrypted
// packets go (straight to the server, or into a local carrier relay); the
// device, keys, routes, full tunnel and kill switch stay up throughout.

const autopilotTick = 2 * time.Second

// autopilotFiles are the inline credentials written to a private directory
// for the carrier loaders, which read files.
type autopilotFiles struct {
	dir, ca, cert, key string
	site, siteKey      string // website disguise: the website certificate (and the server's key)
}

func writeAutopilotFiles(a AutopilotProfile) (*autopilotFiles, error) {
	dir, err := makePrivateTempDir("chimera-autopilot-")
	if err != nil {
		return nil, err
	}
	f := &autopilotFiles{dir: dir, ca: filepath.Join(dir, "ca.pem"), cert: filepath.Join(dir, "cert.pem"), key: filepath.Join(dir, "key.pem")}
	items := []struct {
		path, b64, kind string
	}{{f.ca, a.CA, "CERTIFICATE"}, {f.cert, a.Cert, "CERTIFICATE"}, {f.key, a.Key, "PRIVATE KEY"}}
	if a.Site != "" {
		f.site = filepath.Join(dir, "site.pem")
		items = append(items, struct{ path, b64, kind string }{f.site, a.Site, "CERTIFICATE"})
		if a.SiteKey != "" {
			f.siteKey = filepath.Join(dir, "site-key.pem")
			items = append(items, struct{ path, b64, kind string }{f.siteKey, a.SiteKey, "PRIVATE KEY"})
		}
	}
	for _, item := range items {
		der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(item.b64))
		if err != nil {
			f.remove()
			return nil, errors.New("invalid inline Autopilot credential")
		}
		data := pem.EncodeToMemory(&pem.Block{Type: item.kind, Bytes: der})
		clear(der)
		err = writePrivateFile(item.path, data)
		clear(data)
		if err != nil {
			f.remove()
			return nil, err
		}
	}
	return f, nil
}

func (f *autopilotFiles) remove() {
	if f != nil && f.dir != "" {
		_ = os.RemoveAll(f.dir)
	}
}

// freeLoopbackUDPPorts reserves n distinct loopback UDP ports.
func freeLoopbackUDPPorts(n int) ([]uint16, error) {
	var conns []*net.UDPConn
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	var ports []uint16
	for len(ports) < n {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil, err
		}
		conns = append(conns, c)
		ports = append(ports, uint16(c.LocalAddr().(*net.UDPAddr).Port))
	}
	return ports, nil
}

func loopback(p uint16) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(int(p))) }

// autopilotClientRungConfig builds the managed-carrier client configuration
// for one rung on top of the running profile, to one of the server's
// addresses (none: the profile's own).
func autopilotClientRungConfig(base Config, rung string, f *autopilotFiles, backendPort uint16, server netip.Addr) (Config, error) {
	a := base.Interface.Autopilot
	cfg := base
	cfg.Peers = append([]PeerConfig(nil), base.Peers...)
	cfg.Interface.ListenPort = backendPort
	cc := CarrierConfig{Mode: rung, Role: "client", Cert: f.cert, Key: f.key, CA: f.ca, ServerName: a.ServerName}
	if f.site != "" {
		// The website disguise: trust exactly the website certificate; the
		// device credential signs the proof.
		cc.CA, cc.Door = f.site, true
	}
	switch rung {
	case autopilot.RungQUIC, autopilot.RungHTTP3:
		ports, err := freeLoopbackUDPPorts(1)
		if err != nil {
			return Config{}, err
		}
		cc.Listen = loopback(ports[0])
		cc.Remote = atAddr(a.QUIC, server)
		if rung == autopilot.RungHTTP3 {
			cc.Remote = atAddr(a.HTTP3, server)
			ep, err := netip.ParseAddrPort(base.Peers[0].Endpoint)
			if err != nil {
				return Config{}, err
			}
			cc.Target = loopback(ep.Port()) // the server's VPN port, on the server
		}
	case autopilot.RungTLS:
		ports, err := freeLoopbackUDPPorts(3)
		if err != nil {
			return Config{}, err
		}
		for _, p := range ports {
			cc.RelayPorts = append(cc.RelayPorts, loopback(p))
		}
		cc.Listen = cc.RelayPorts[0]
		cc.Remote = atAddr(a.TLS, server)
		cc.Padding = "on"
	default:
		return Config{}, fmt.Errorf("unknown Autopilot rung %q", rung)
	}
	cfg.Interface.Carrier = cc
	cfg.Peers[0].Endpoint = cc.Listen
	if err := validateCarrierMode(cfg, true); err != nil {
		return Config{}, fmt.Errorf("%s rung: %w", rung, err)
	}
	return cfg, nil
}

// autopilotServerConfigs builds one managed-carrier server configuration per
// configured listener.
func autopilotServerConfigs(base Config, f *autopilotFiles) ([]Config, error) {
	a := base.Interface.Autopilot
	pins := strings.Join(a.ClientPins, ",")
	if len(base.Peers) == 0 {
		return nil, errors.New("an Autopilot server needs at least one device peer")
	}
	var out []Config
	for _, l := range []struct{ mode, listen string }{{"quic", a.QUIC}, {"http3", a.HTTP3}, {"tls", a.TLS}} {
		if l.listen == "" {
			continue
		}
		cfg := base
		// A carrier listener relays every device to the server's own
		// WireGuard port, and WireGuard tells the devices apart by their
		// keys. The carrier needs no peer list, only the one placeholder its
		// configuration checks expect, so a server with any number of
		// devices starts its carriers.
		placeholder := base.Peers[0]
		placeholder.Endpoint = ""
		cfg.Peers = []PeerConfig{placeholder}
		cfg.Interface.Carrier = CarrierConfig{Mode: l.mode, Role: "server", Listen: l.listen, Cert: f.cert, Key: f.key, CA: f.ca, PeerPin: pins}
		if f.siteKey != "" {
			// The website disguise: show the website certificate, serve the
			// website, admit device proofs signed under the device CA.
			cc := &cfg.Interface.Carrier
			cc.Cert, cc.Key, cc.Door, cc.SiteDir = f.site, f.siteKey, true, a.SiteDir
			if l.mode == "tls" {
				cc.AltSvc = autopilotAltSvc(a.HTTP3)
			}
		}
		if l.mode == "tls" {
			cfg.Interface.Carrier.Padding = "on"
			// HTTP/3 usually holds UDP 443 too: relay from a free loopback port.
			ports, err := freeLoopbackUDPPorts(1)
			if err != nil {
				return nil, err
			}
			cfg.Interface.Carrier.RelayPorts = []string{loopback(ports[0])}
		}
		out = append(out, cfg)
	}
	return out, nil
}

// autopilotAltSvc is the HTTP/3 advertisement the TCP website sends, as a
// real HTTP/3 site does, when the HTTP/3 carrier listens.
func autopilotAltSvc(http3 string) string {
	ap, err := netip.ParseAddrPort(http3)
	if err != nil {
		return ""
	}
	return fmt.Sprintf(`h3=":%d"; ma=86400`, ap.Port())
}

// autopilotBind confines the device to the active transport: in direct mode
// it refuses the loopback relays (so a late relay packet cannot pull the
// endpoint back), in carrier mode it refuses everything but the relay ports
// (so a late direct packet cannot pull it out of the carrier).
type autopilotBind struct {
	awgconn.Bind
	mu      sync.RWMutex
	carrier bool
	allowed map[uint16]bool
	// reach keeps packets for an IPv6 server address out of the tunnel itself
	// when the device loses that network (nil: not asked).
	reach *pathReach
}

func newAutopilotBind(base awgconn.Bind) *autopilotBind { return &autopilotBind{Bind: base} }

func (b *autopilotBind) setDirect() {
	b.mu.Lock()
	b.carrier, b.allowed = false, nil
	b.mu.Unlock()
}

func (b *autopilotBind) setCarrier(endpoints []string) {
	allowed := map[uint16]bool{}
	for _, e := range endpoints {
		if ap, err := netip.ParseAddrPort(e); err == nil {
			allowed[ap.Port()] = true
		}
	}
	b.mu.Lock()
	b.carrier, b.allowed = true, allowed
	b.mu.Unlock()
}

func (b *autopilotBind) allows(ep awgconn.Endpoint) bool {
	if ep == nil {
		return false
	}
	addr, err := netip.ParseAddrPort(ep.DstToString())
	if err != nil {
		return false
	}
	isLoop := addr.Addr().Unmap() == netip.AddrFrom4([4]byte{127, 0, 0, 1})
	b.mu.RLock()
	defer b.mu.RUnlock()
	if !b.carrier {
		return !isLoop
	}
	return isLoop && b.allowed[addr.Port()]
}

func (b *autopilotBind) ParseEndpoint(raw string) (awgconn.Endpoint, error) {
	ep, err := b.Bind.ParseEndpoint(raw)
	if err != nil {
		return nil, err
	}
	if !b.allows(ep) {
		return nil, errors.New("Autopilot refuses an endpoint outside the active transport")
	}
	return ep, nil
}

func (b *autopilotBind) Send(bufs [][]byte, ep awgconn.Endpoint) error {
	if !b.allows(ep) {
		return errors.New("Autopilot refuses a send outside the active transport")
	}
	if b.reach != nil {
		if to, err := netip.ParseAddrPort(ep.DstToString()); err == nil && to.Addr().Is6() && !to.Addr().Is4In6() && !b.reach.usable(to) {
			return errors.New("no IPv6 network leads to the server at the moment")
		}
	}
	return b.Bind.Send(bufs, ep)
}

func (b *autopilotBind) Open(port uint16) ([]awgconn.ReceiveFunc, uint16, error) {
	receivers, actual, err := b.Bind.Open(port)
	if err != nil {
		return nil, actual, err
	}
	wrapped := make([]awgconn.ReceiveFunc, len(receivers))
	for i, receive := range receivers {
		fn := receive
		wrapped[i] = func(packets [][]byte, sizes []int, eps []awgconn.Endpoint) (int, error) {
			n, e := fn(packets, sizes, eps)
			if e != nil {
				return n, e
			}
			if n < 0 || n > len(sizes) || n > len(eps) || n > len(packets) {
				return 0, errors.New("backend returned an invalid batch")
			}
			for j := 0; j < n; j++ {
				if sizes[j] != 0 && !b.allows(eps[j]) {
					sizes[j], eps[j] = 0, nil
				}
			}
			return n, nil
		}
	}
	return wrapped, actual, nil
}

// autopilotDevice is the part of the encrypted device the run loop uses.
type autopilotDevice interface {
	IpcGet() (string, error)
	IpcSet(string) error
	Wait() chan struct{}
}

// autopilotRun is the client loop: observe, decide, switch.
type autopilotRun struct {
	log            func(level, format string, args ...any)
	dev            autopilotDevice
	mobDev         mobilityDevice
	bind           *autopilotBind
	base           Config
	files          *autopilotFiles
	peerKey        string
	backend        uint16
	brain          *autopilot.Brain
	mobPlan        []coreruntime.MobilityPolicy
	mobKeys        map[c.PeerID]string
	inbound        func() uint64 // authenticated data packets delivered to the TUN device
	probe          *autopilotProbe
	posture        func(string, *intelligence.Shape) // applies a Morph shaping posture (nil: no Morph)
	applied        string                            // posture (and shape) currently applied
	pool           []string                          // direct endpoints for rotation: main first, then the spares
	poolAt         int
	rotatingDirect bool // direct endpoint is being rotated (not a mobility failover)
	net            networkWatch
	memory         *autopilotMemory

	// ready tunnels (autopilot_paths.go); used by the loop only, except addr
	// and kicked, which mu guards
	tunnels   int          // connections wanted, the one in use included
	addrs     []netip.Addr // the server's addresses, the profile's own first
	addr      netip.Addr   // the one in use
	current   *spareTunnel // the carrier in use, when there is one
	kicked    bool         // a handshake was sent when the carrier connected
	spares    []*spareTunnel
	searching bool // no backup worked: open every path
	cooling   map[autopilotPath]pathCooling
	watching  pathWatch
	knocked   knocking
	reach     *pathReach // which server addresses this network leads to
	activated time.Time
	handshake func() // sends a handshake at once (nil: not available)

	// background work: standby checks and diagnoses
	bgCtx     context.Context
	bgCancel  context.CancelFunc
	bg        sync.WaitGroup
	bgMu      sync.Mutex
	standbyIn []autopilot.CarrierCheck
	networkN  int // counts networks: a check begun on an earlier one says nothing
	diagIn    *intelligence.Diagnosis
	diagBusy  bool

	mu       sync.Mutex
	rung     string
	carrier  *managedCarrier
	gen      uint64 // bumps on every switch; stale carrier callbacks are refused
	mobility *mobilityRunner
	status   c.AutopilotStatus

	cancel context.CancelFunc
	done   chan struct{}
}

func (r *autopilotRun) logf(level, format string, args ...any) {
	if r.log != nil {
		r.log(level, format, args...)
	}
}

// start picks the first rung and starts the loop.
func (r *autopilotRun) start() {
	r.bgCtx, r.bgCancel = context.WithCancel(context.Background())
	now := time.Now()
	r.recallAddr()
	r.apply(now, r.brain.Start(now))
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel, r.done = cancel, make(chan struct{})
	go r.loop(ctx)
}

func (r *autopilotRun) loop(ctx context.Context) {
	defer close(r.done)
	defer r.closeSpares()
	t := time.NewTicker(autopilotTick)
	defer t.Stop()
	quick := time.NewTicker(watchTick)
	defer quick.Stop()
	stopped := r.dev.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case <-stopped:
			return
		case <-quick.C:
			if r.watch(time.Now()) {
				r.publish(time.Now())
			}
		case now := <-t.C:
			o := r.observe(now)
			if keys := r.net.look(currentNetworkIdentity()); keys != nil {
				r.networkChanged(now, keys)
				continue
			}
			r.apply(now, r.brain.Observe(o))
			r.rememberAddr(now)
		}
	}
}

type rebinder interface {
	BindUpdate() error
	IpcGet() (string, error)
	IpcSet(string) error
}

// reopenSockets closes the VPN's sockets and opens them again. The old port
// can still be taken for a moment. A failed attempt leaves the sockets closed
// and gives the port up, so it is asked for again; carriers send to it. Only
// when it stays taken does the last attempt settle for any port.
func reopenSockets(dev rebinder, tries int, pause time.Duration) error {
	port := uint16(0)
	if raw, err := dev.IpcGet(); err == nil {
		port = deviceListenPort(raw)
	}
	err := dev.BindUpdate()
	for ; err != nil && tries > 1; tries-- {
		time.Sleep(pause)
		if port == 0 || tries == 2 {
			err = dev.BindUpdate()
		} else {
			err = dev.IpcSet(fmt.Sprintf("listen_port=%d\n", port))
		}
	}
	return err
}

// deviceListenPort is the port in a device's status, or 0.
func deviceListenPort(raw string) uint16 {
	for _, line := range strings.Split(raw, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			n, _ := strconv.ParseUint(strings.TrimSpace(v), 10, 16)
			return uint16(n)
		}
	}
	return 0
}

// backendPort is where a carrier delivers packets: the VPN's own socket, as it
// is now. The port can change when the sockets are reopened.
func (r *autopilotRun) backendPort() uint16 {
	if raw, err := r.dev.IpcGet(); err == nil {
		if port := deviceListenPort(raw); port != 0 {
			return port
		}
	}
	return r.backend
}

// networkChanged starts afresh on another network, with that network's memory.
func (r *autopilotRun) networkChanged(now time.Time, keys []string) {
	r.logf("INFO", "Autopilot: this device joined another network")
	r.mu.Lock()
	r.mobility.stop()
	r.mobility = nil
	r.mu.Unlock()
	if dev, ok := r.dev.(rebinder); ok {
		// Sockets of the old network keep its source address.
		if err := reopenSockets(dev, 5, 200*time.Millisecond); err != nil {
			r.logf("WARN", "Autopilot: socket rebind after the network change: %v", err)
		}
	}
	r.bgMu.Lock()
	r.standbyIn = nil
	r.networkN++
	r.bgMu.Unlock()
	r.closeSpares()
	r.cooling, r.watching = map[autopilotPath]pathCooling{}, pathWatch{}
	r.reach.forget()
	r.recallAddr()
	memory, network := boundMemory(r.memory, keys)
	r.apply(now, r.brain.NetworkChanged(now, memory, network))
}

func (r *autopilotRun) observe(now time.Time) autopilot.Observation {
	o := autopilot.Observation{Now: now, TransportUp: true}
	if raw, err := r.dev.IpcGet(); err == nil {
		o.LastHandshake = peerHandshakeByKey(raw, r.peerKey, now)
		o.RxBytes, o.TxBytes = peerTransferByKey(raw, r.peerKey)
	}
	for _, p := range r.probe.results() {
		o.Probes = append(o.Probes, autopilot.Probe{RTT: p.rtt, Lost: p.lost})
	}
	if r.inbound != nil {
		o.Received = r.inbound()
	}
	gw, mac := currentNetworkIdentity()
	if gw == "" && currentNetworkIdentitySupported {
		o.NetworkDown = true
	}
	r.bgMu.Lock()
	o.Standby, r.standbyIn = r.standbyIn, nil
	if r.net.elsewhere(gw, mac) {
		// These connected over the next network. This one must not be
		// remembered for them.
		o.Standby = nil
	}
	o.Diagnosis, r.diagIn = r.diagIn, nil
	r.bgMu.Unlock()
	// One small round-trip probe per tick measures loss and latency and,
	// when the tunnel is idle, keeps the received count moving. It leaves
	// at a random moment within the tick, so probes form no fixed rhythm.
	delay := time.Duration(rand.Float64() * float64(1200*time.Millisecond))
	r.bg.Add(1)
	go func() {
		defer r.bg.Done()
		select {
		case <-time.After(delay):
			r.probe.send()
		case <-r.bgCtx.Done():
		}
	}()
	r.mu.Lock()
	if r.carrier != nil {
		s := r.carrier.status()
		o.TransportUp = s.Running
		o.CarrierError = s.LastError
	}
	r.mu.Unlock()
	return o
}

// apply carries out a decision. A rung that fails to start synchronously is
// reported back to the brain at once; a race is run to completion here.
func (r *autopilotRun) apply(now time.Time, d autopilot.Decision) {
	for {
		if d.Diagnose {
			r.diagnose()
		}
		if d.Standby != "" {
			if strings.HasPrefix(d.Reason, "checking early") {
				r.logf("INFO", "Autopilot: %s", d.Reason)
			}
			if r.readySpare(d.Standby) != nil {
				r.report(autopilot.CarrierCheck{Rung: d.Standby, Connected: true})
			} else {
				r.standby(d.Standby)
			}
		}
		if !d.Switch {
			if d.Reason != "" && d.Standby == "" {
				r.logf("INFO", "Autopilot: %s", d.Reason)
			}
			break
		}
		if len(d.Race) > 0 {
			r.logf("INFO", "Autopilot: racing %s (%s)", strings.Join(d.Race, ", "), d.Reason)
			winner, checks := r.race(d.Race, d.WithDirect)
			t := time.Now()
			r.activated = t
			next := r.brain.RaceResult(t, winner, checks)
			if winner != "" {
				r.logf("INFO", "Autopilot: %s won the race", winner)
				r.brain.Activated(t)
			}
			d = next
			continue
		}
		if d.Rotate {
			r.logf("INFO", "Autopilot: %s", d.Reason)
		} else {
			r.logf("INFO", "Autopilot: switching to %s (%s)", d.To, d.Reason)
		}
		if err := r.activate(d.To, d.Rotate); err != nil {
			r.logf("WARN", "Autopilot: %s could not start: %v", d.To, err)
			d = r.brain.ActivationFailed(now)
			continue
		}
		r.activated = time.Now()
		r.watching = pathWatch{tended: r.watching.tended}
		r.brain.Activated(now)
		break
	}
	r.publish(now)
}

// raceTimeout bounds a race; a carrier that has not connected by then is
// counted as failed. raceGrace lets a more preferred carrier that is a
// moment slower still win.
const (
	raceTimeout = 9 * time.Second
	raceGrace   = 1200 * time.Millisecond
	// Direct UDP in a race repeats its handshake every five seconds or so; it
	// gets a little longer than a carrier.
	raceGraceDirect = 1800 * time.Millisecond
)

type raceEntrant struct {
	autopilotPath
	*spareTunnel
	err       error
	connected time.Time
}

func (e *raceEntrant) close() {
	if e.spareTunnel != nil {
		_ = e.carrier.close()
	}
}

// race opens every candidate carrier at once and puts the tunnel on the
// most preferred one that connects first (within a short grace period).
// The others are closed. Device, routes and kill switch stay as they are.
//
// withDirect: the tunnel meanwhile stays on direct UDP, moved to the server's
// next direct port, and that wins if it carries anything first.
func (r *autopilotRun) race(cands []string, withDirect bool) (string, []autopilot.CarrierCheck) {
	for _, rung := range cands {
		if s := r.readySpare(rung); s != nil {
			r.retire()
			r.take(s)
			r.current = s
			if err := r.steer(s); err != nil {
				r.logf("WARN", "Autopilot: could not point the tunnel at %s: %v", rung, err)
			}
			return rung, []autopilot.CarrierCheck{{Rung: rung, Connected: true}}
		}
	}
	r.mu.Lock()
	r.gen++
	if r.carrier != nil {
		_ = r.carrier.close()
		r.carrier = nil
	}
	r.mobility.stop()
	r.mobility = nil
	r.rotatingDirect = false
	if next := r.nextDirect(r.poolAt); withDirect && next != r.poolAt {
		r.poolAt = next
		r.rotatingDirect = true
		if err := r.dev.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=%s\n", r.peerKey, r.pool[r.poolAt])); err != nil {
			r.logf("WARN", "Autopilot: could not try the next direct port: %v", err)
		}
	}
	r.mu.Unlock()
	direct := r.directProof(withDirect)

	r.current = nil
	var entrants []*raceEntrant
	addrs := r.liveAddrs()
	if len(addrs) == 0 {
		addrs = []netip.Addr{{}}
	}
	for _, rung := range cands {
		for _, addr := range addrs[:min(len(addrs), 3)] {
			e := &raceEntrant{autopilotPath: autopilotPath{rung, addr}}
			e.spareTunnel, e.err = r.open(e.autopilotPath, quietCarrierLog(r.log))
			entrants = append(entrants, e)
		}
	}
	start := time.Now()
	var winner *raceEntrant
	var firstOK time.Time
	for winner == nil && time.Since(start) < raceTimeout {
		select {
		case <-r.bgCtx.Done():
			for _, e := range entrants {
				e.close()
			}
			return "", nil
		case <-time.After(100 * time.Millisecond):
		}
		if direct() {
			checks := raceChecks(entrants)
			for _, e := range entrants {
				e.close()
			}
			return autopilot.RungDirect, checks
		}
		for _, e := range entrants {
			if e.spareTunnel != nil && e.connected.IsZero() {
				if e.spareTunnel.connected() {
					e.connected = time.Now()
					if firstOK.IsZero() {
						firstOK = e.connected
					}
				}
			}
		}
		for i, e := range entrants {
			if e.connected.IsZero() {
				continue
			}
			// The most preferred connected entrant wins at once if nothing
			// before it is still trying; otherwise after the grace period.
			ahead, grace := withDirect, raceGrace
			if withDirect {
				grace = raceGraceDirect
			}
			for _, p := range entrants[:i] {
				if p.spareTunnel != nil && p.connected.IsZero() && p.autopilotPath.rung != e.autopilotPath.rung {
					ahead = true
				}
			}
			if !ahead || time.Since(firstOK) >= grace {
				winner = e
			}
			break
		}
	}
	checks := raceChecks(entrants)
	for _, e := range entrants {
		if e != winner {
			e.close()
		}
	}
	if winner == nil {
		return "", checks
	}
	r.take(winner.spareTunnel)
	r.current = winner.spareTunnel
	if err := r.steer(winner.spareTunnel); err != nil {
		r.logf("WARN", "Autopilot: could not point the tunnel at %s: %v", winner.autopilotPath.rung, err)
	}
	return winner.autopilotPath.rung, checks
}

// raceChecks sums up a race per transport: one address that connects is enough.
func raceChecks(entrants []*raceEntrant) []autopilot.CarrierCheck {
	var checks []autopilot.CarrierCheck
	at := map[string]int{}
	for _, e := range entrants {
		c := autopilot.CarrierCheck{Rung: e.autopilotPath.rung, Connected: !e.connected.IsZero()}
		if !c.Connected {
			switch {
			case e.err != nil:
				c.Err = e.err.Error()
			case e.spareTunnel != nil:
				c.Err = e.carrier.status().LastError
			}
			if c.Err == "" {
				c.Err = "no connection within " + raceTimeout.String()
			}
		}
		if i, ok := at[c.Rung]; !ok {
			at[c.Rung] = len(checks)
			checks = append(checks, c)
		} else if c.Connected {
			checks[i] = c
		}
	}
	return checks
}

// directProof returns a check for whether direct UDP has carried anything since
// now: an authenticated packet through the tunnel, or a new handshake.
func (r *autopilotRun) directProof(enabled bool) func() bool {
	if !enabled {
		return func() bool { return false }
	}
	since := time.Now()
	var had uint64
	if r.inbound != nil {
		had = r.inbound()
	}
	var looked, probed time.Time
	return func() bool {
		now := time.Now()
		if now.Sub(probed) >= 700*time.Millisecond {
			probed = now
			r.probe.send()
		}
		if r.inbound != nil && r.inbound() > had {
			return true
		}
		if now.Sub(looked) < 300*time.Millisecond {
			return false
		}
		looked = now
		raw, err := r.dev.IpcGet()
		return err == nil && peerHandshakeByKey(raw, r.peerKey, now).After(since)
	}
}

// standby opens one carrier connection in the background, without the
// tunnel, and reports whether it connected.
func (r *autopilotRun) standby(rung string) {
	r.bgMu.Lock()
	network := r.networkN
	r.bgMu.Unlock()
	r.bg.Add(1)
	go func() {
		defer r.bg.Done()
		check := autopilot.CarrierCheck{Rung: rung}
		cfg, err := autopilotClientRungConfig(r.base, rung, r.files, r.backendPort(), r.serverAddr())
		if err == nil {
			var c *managedCarrier
			c, err = startManagedCarrierWithPolicy(cfg, quietCarrierLog(nil), true, func(string) error { return nil })
			if err == nil {
				deadline := time.Now().Add(raceTimeout)
				for time.Now().Before(deadline) && !check.Connected {
					select {
					case <-r.bgCtx.Done():
						_ = c.close()
						return
					case <-time.After(200 * time.Millisecond):
					}
					if st := c.status(); st.Running && !st.Connecting {
						check.Connected = true
					}
				}
				if !check.Connected {
					check.Err = c.status().LastError
				}
				_ = c.close()
			}
		}
		if err != nil {
			check.Err = err.Error()
		}
		if !check.Connected && check.Err == "" {
			check.Err = "no connection within " + raceTimeout.String()
		}
		outcome := "connects"
		if !check.Connected {
			outcome = "failed (" + check.Err + ")"
		}
		r.logf("INFO", "Autopilot: warm standby check of %s: %s", rung, outcome)
		r.bgMu.Lock()
		if network == r.networkN {
			r.standbyIn = append(r.standbyIn, check)
		}
		r.bgMu.Unlock()
	}()
}

// diagnose runs the active checks after a failure: is this device's own
// network up, and does a plain TCP connection to the server's TLS port open?
// Only destinations the kill switch already allows are contacted.
func (r *autopilotRun) diagnose() {
	r.bgMu.Lock()
	if r.diagBusy {
		r.bgMu.Unlock()
		return
	}
	r.diagBusy = true
	r.bgMu.Unlock()
	r.bg.Add(1)
	go func() {
		defer r.bg.Done()
		gw, _ := currentNetworkIdentity()
		d := intelligence.Diagnosis{LocalNetwork: gw != "" || !currentNetworkIdentitySupported}
		if addr := r.base.Interface.Autopilot.TLS; d.LocalNetwork && addr != "" {
			d.ServerTCP = r.probeServer(addr)
		}
		own, tcp := "up", d.ServerTCP
		if !d.LocalNetwork {
			own = "down"
		}
		if tcp == "" {
			tcp = "not tested"
		}
		r.logf("INFO", "Autopilot diagnosis: own network %s; TCP to the server's port 443: %s", own, tcp)
		r.bgMu.Lock()
		r.diagIn, r.diagBusy = &d, false
		r.bgMu.Unlock()
	}()
}

// probeServer checks every address of the server; one that answers is enough.
func (r *autopilotRun) probeServer(remote string) string {
	addrs := r.liveAddrs()
	if len(addrs) == 0 {
		return probeServerTCP(r.bgCtx, remote)
	}
	results := make(chan string, len(addrs))
	for _, a := range addrs {
		go func() { results <- probeServerTCP(r.bgCtx, atAddr(remote, a)) }()
	}
	first := ""
	for range addrs {
		got := <-results
		if got == "open" {
			return got
		}
		if first == "" {
			first = got
		}
	}
	return first
}

// probeServerTCP opens and closes one TCP connection and classifies the
// outcome: open, refused, timeout or unreachable.
func probeServerTCP(ctx context.Context, addr string) string {
	dctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	dialer := net.Dialer{Control: door.OutsideControl}
	conn, err := dialer.DialContext(dctx, "tcp", addr)
	if err == nil {
		_ = conn.Close()
		return "open"
	}
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(strings.ToLower(err.Error()), "refused"):
		return "refused"
	case errors.As(err, &ne) && ne.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		return "unreachable"
	}
}

// quietCarrierLog keeps race entrants and standby checks from flooding the
// log with retry warnings; their outcome reaches the brain through status.
func quietCarrierLog(log func(level, format string, args ...any)) func(level, format string, args ...any) {
	return func(level, format string, args ...any) {
		if log != nil && level == "ERROR" {
			log(level, format, args...)
		}
	}
}

// retire closes the carrier in use and stops endpoint mobility.
func (r *autopilotRun) retire() {
	r.mu.Lock()
	r.gen++
	old := r.carrier
	r.carrier, r.current = nil, nil
	// Mobility moves direct endpoints only.
	r.mobility.stop()
	r.mobility = nil
	r.mu.Unlock()
	if old != nil {
		if err := old.close(); err != nil {
			r.logf("WARN", "Autopilot: previous carrier stop: %v", err)
		}
	}
}

func (r *autopilotRun) activate(rung string, rotate bool) error {
	if rung == autopilot.RungDirect {
		return r.activateDirect(rotate)
	}
	// A ready connection is taken over; otherwise a new one is opened. A
	// carrier rotation needs a new connection from a new local port, and a
	// spare is exactly that.
	s := r.readySpare(rung)
	r.retire()
	if s == nil {
		var err error
		if s, err = r.open(autopilotPath{rung, r.serverAddr()}, r.log); err != nil {
			return err
		}
	}
	r.take(s)
	r.current = s
	return r.steer(s)
}

func (r *autopilotRun) activateDirect(rotate bool) error {
	r.mu.Lock()
	mobility := r.mobility
	r.mobility = nil // kept running if direct UDP stays where it is
	r.mu.Unlock()
	r.retire()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.mobility = mobility
	r.bind.setDirect()
	home := 0
	for i, e := range r.pool {
		if endpointAddr(e) == r.addr {
			home = i
			break
		}
	}
	if next := r.nextDirect(r.poolAt); rotate && next != r.poolAt {
		// A fresh flow on direct UDP: the next endpoint in the pool.
		r.poolAt = next
		r.rotatingDirect = true
	} else {
		r.poolAt, r.rotatingDirect = home, home != 0
	}
	if r.rotatingDirect {
		// Mobility stays off meanwhile so the two never fight.
		r.mobility.stop()
		r.mobility = nil
	}
	if err := r.setEndpoint(r.pool[r.poolAt]); err != nil {
		return err
	}
	if !r.rotatingDirect && r.mobility == nil && len(r.mobPlan) != 0 {
		m, err := startMobility(r.mobDev, r.dev.Wait(), r.mobPlan, r.mobKeys, r.log)
		if err != nil {
			r.logf("WARN", "Autopilot: mobility restart failed: %v", err)
		}
		r.mobility = m
	}
	r.rung = autopilot.RungDirect
	if a := endpointAddr(r.pool[r.poolAt]); a.IsValid() {
		r.addr = a
	}
	return nil
}

func (r *autopilotRun) serverAddr() netip.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.addr
}

func (r *autopilotRun) publish(now time.Time) {
	s := r.brain.Status(now)
	want := s.Posture
	if s.Shape != nil {
		want += ": " + s.Shape.String()
	}
	if r.posture != nil && want != r.applied {
		r.posture(s.Posture, s.Shape)
		if r.applied != "" || s.Posture != "normal" {
			r.logf("INFO", "Chimera Intelligence: Morph shaping posture %s", want)
		}
		r.applied = want
	}
	out := c.AutopilotStatus{Active: s.Active, Healthy: s.Healthy, Threat: s.Threat, Assessment: s.Assessment, LastReason: s.LastReason, Switches: s.Switches, Remembered: s.Remembered,
		Actions: append([]string{}, s.Actions...), Posture: s.Posture, RotateEverySeconds: s.RotateEvery.Seconds(),
		Probes: s.Probes, ProbeLoss: s.ProbeLoss, ProbeRTTms: float64(s.ProbeRTT) / float64(time.Millisecond), RateKbps: math.Round(s.RateKbps), Ready: r.readyNames()}
	if s.Shape != nil {
		out.Shape = s.Shape.String()
	}
	for _, h := range s.Hypotheses {
		t := c.AutopilotThreat{Kind: h.Kind, Confidence: h.Confidence, Evidence: append([]string{}, h.Evidence...)}
		if h.Timer > 0 {
			t.TimerSeconds = h.Timer.Seconds()
		}
		out.Threats = append(out.Threats, t)
	}
	if out.Threats == nil {
		out.Threats = []c.AutopilotThreat{}
	}
	for _, g := range s.Rungs {
		st := c.AutopilotRungState{Name: g.Name, Active: g.Active, Failures: g.Failures, Score: g.Score}
		if g.BackoffUntil != nil {
			st.BackoffUntil = g.BackoffUntil.UTC().Format(time.RFC3339)
		}
		out.Rungs = append(out.Rungs, st)
	}
	r.mu.Lock()
	r.status = out
	r.mu.Unlock()
}

// snapshot returns the published status and the live mobility statuses.
func (r *autopilotRun) snapshot() (*c.AutopilotStatus, []c.MobilityPeerStatus, *managedCarrier) {
	if r == nil {
		return nil, nil, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.status
	s.Rungs = append([]c.AutopilotRungState(nil), r.status.Rungs...)
	s.Threats = append([]c.AutopilotThreat(nil), r.status.Threats...)
	s.Actions = append([]string(nil), r.status.Actions...)
	s.Ready = append([]string{}, r.status.Ready...)
	return &s, r.mobility.statuses(), r.carrier
}

// stop ends the loop and the active carrier and removes the credentials.
func (r *autopilotRun) stop() error {
	if r == nil {
		return nil
	}
	// Cancel background work first: a race in progress holds the loop.
	if r.bgCancel != nil {
		r.bgCancel()
	}
	if r.cancel != nil {
		r.cancel()
		<-r.done
		r.brain.Close() // the loop has ended: save what this session learned
	}
	r.bg.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gen++
	r.mobility.stop()
	r.mobility = nil
	var err error
	if r.carrier != nil {
		err = r.carrier.close()
		r.carrier = nil
	}
	r.files.remove()
	r.probe.close()
	if r.posture != nil && r.applied != "" {
		r.posture("normal", nil)
	}
	return err
}

func profileAutopilotServer(cfg Config) bool {
	return len(cfg.Interface.Autopilot.ClientPins) != 0
}

// startAutopilotClient starts the client loop on a running device.
func (m *Manager) startAutopilotClient(dev *awgdevice.Device, bind *autopilotBind, cfg Config, plan []coreruntime.MobilityPolicy, keys map[c.PeerID]string, network networkWatch) (*autopilotRun, error) {
	raw, err := dev.IpcGet()
	if err != nil {
		return nil, err
	}
	port := deviceListenPort(raw)
	if port == 0 {
		return nil, errors.New("device listen port unknown")
	}
	files, err := writeAutopilotFiles(cfg.Interface.Autopilot)
	if err != nil {
		return nil, err
	}
	peerKey := cfg.Peers[0].PublicKey
	store := newAutopilotMemory()
	memory, networkName := boundMemory(store, network.keys())
	tuning := autopilot.Defaults()
	pool := spreadPool(autopilotDirectPool(cfg))
	tuning.DirectEndpoints = min(len(pool), max(3, len(pathAddrs(pool)))) // tried one after another in the brain's own search
	tunnels := cfg.Interface.Autopilot.Tunnels
	if tunnels == 0 {
		tunnels = defaultTunnels
	}
	if tunnels > 1 {
		tuning.DirectTrial = 2 * time.Second // asked several times a second
	}
	brain, err := autopilot.New(cfg.Interface.Autopilot.Rungs(), tuning, memory, networkName)
	if err != nil {
		files.remove()
		return nil, err
	}
	run := &autopilotRun{log: m.log, dev: dev, mobDev: dev, bind: bind, base: cfg, files: files, peerKey: peerKey, backend: port, brain: brain, mobPlan: plan, mobKeys: keys, net: network, memory: store,
		probe: &autopilotProbe{target: autopilotProbeTarget(cfg), via: m.second.network()}, pool: pool, tunnels: tunnels, reach: newPathReach(cfg), addrs: pathAddrs(pool), cooling: map[autopilotPath]pathCooling{},
		handshake: deviceHandshake(dev, peerKey)}
	if core := m.core; core != nil {
		run.inbound = core.inboundPackets.Load
		run.posture = morphPosture(core.config)
	}
	run.start()
	m.log("INFO", "Chimera Autopilot active: transports %s", strings.Join(brain.Rungs(), " > "))
	return run, nil
}

// startAutopilotServer starts one carrier listener per configured transport
// beside the direct UDP port.
// A port can be taken for a moment at startup, for example by a web server that
// is shutting down. Without another try the server would run without that
// transport until its next restart.
var (
	busyPortTries = 15
	busyPortWait  = time.Second
)

// listenEverywhere: [::] takes IPv4 connections too, but a system without IPv6
// refuses it.
func listenEverywhere(listen string, ipv6 bool) string {
	ap, err := netip.ParseAddrPort(listen)
	if err != nil || ipv6 || ap.Addr() != netip.IPv6Unspecified() {
		return listen
	}
	return netip.AddrPortFrom(netip.IPv4Unspecified(), ap.Port()).String()
}

func startServerCarrier(cfg Config, logf func(string, string, ...any)) (*managedCarrier, error) {
	cfg.Interface.Carrier.Listen = listenEverywhere(cfg.Interface.Carrier.Listen, hostHasIPv6(""))
	for try := 1; ; try++ {
		carrier, err := startManagedCarrierWithLog(cfg, logf)
		if err == nil || try >= busyPortTries || !errors.Is(err, syscall.EADDRINUSE) {
			return carrier, err
		}
		if try == 1 {
			logf("WARN", "%s port %s is in use by another program; trying again for a few seconds", cfg.Interface.Carrier.Mode, cfg.Interface.Carrier.Listen)
		}
		time.Sleep(busyPortWait)
	}
}

func (m *Manager) startAutopilotServer(cfg Config) error {
	files, err := writeAutopilotFiles(cfg.Interface.Autopilot)
	if err != nil {
		return err
	}
	configs, err := autopilotServerConfigs(cfg, files)
	if err != nil {
		files.remove()
		return err
	}
	var started []*managedCarrier
	var names []string
	var failed []error
	for _, sc := range configs {
		carrier, err := startServerCarrier(sc, m.log)
		if err != nil {
			// One port that another program has must not cost the server its
			// other transports.
			err = fmt.Errorf("%s listener %s: %w", sc.Interface.Carrier.Mode, sc.Interface.Carrier.Listen, err)
			m.log("ERROR", "Chimera Autopilot works without one transport: %v", err)
			failed = append(failed, err)
			continue
		}
		started = append(started, carrier)
		names = append(names, sc.Interface.Carrier.Mode+" "+sc.Interface.Carrier.Listen)
	}
	if len(started) == 0 {
		files.remove()
		return errors.Join(failed...)
	}
	m.autopilotServers, m.autopilotServerFiles = started, files
	m.log("INFO", "Chimera Autopilot carriers listening: %s", strings.Join(names, ", "))
	return nil
}

// autopilotDirectPool lists the direct endpoints a rotation cycles through:
// the main endpoint, then the spares.
func autopilotDirectPool(cfg Config) []string {
	out := []string{cfg.Peers[0].Endpoint}
	for _, e := range cfg.Peers[0].EndpointPool {
		if ap, err := netip.ParseAddrPort(e); err == nil && ap.IsValid() && e != out[0] {
			out = append(out, e)
		}
	}
	return out
}

// morphPosture returns the actuator for Intelligence's shaping posture. It
// only changes sender-side Morph policy (shaping profile and timing jitter),
// which needs no cooperation from the server, and restores the profile's
// own values for the normal posture.
func morphPosture(cfg *morph.DeviceConfig) func(string, *intelligence.Shape) {
	if cfg == nil {
		return nil
	}
	profile, jitter := cfg.V64ShapingProfile.Load(), cfg.TimingJitterUS.Load()
	gap, timing := cfg.TimingGapUS.Load(), cfg.TimingEnabled.Load()
	return func(p string, shape *intelligence.Shape) {
		if p == intelligence.PostureEvolve && shape != nil && morph.ValidShapingProfile(shape.Profile) {
			// An evolving shape: padding profile and timing variation chosen
			// by Intelligence, all on the sending side.
			cfg.V64ShapingProfile.Store(shape.Profile)
			cfg.TimingJitterUS.Store(min(shape.JitterUS, morph.MaxTimingJitterUS))
			cfg.TimingGapUS.Store(min(shape.GapUS, morph.MaxTimingGapUS))
			cfg.TimingEnabled.Store(true)
			return
		}
		cfg.TimingGapUS.Store(gap)
		cfg.TimingEnabled.Store(timing)
		switch p {
		case intelligence.PostureDiversity:
			cfg.V64ShapingProfile.Store(uint32(morph.ShapingDiversity))
			j := jitter * 2
			if j < 800 {
				j = 800
			}
			if j > morph.MaxTimingJitterUS {
				j = morph.MaxTimingJitterUS
			}
			cfg.TimingJitterUS.Store(j)
		default:
			cfg.V64ShapingProfile.Store(profile)
			cfg.TimingJitterUS.Store(jitter)
		}
	}
}
