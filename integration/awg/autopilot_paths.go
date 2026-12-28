// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"sort"
	"sync"
	"time"

	"chimera.dev/controller/autopilot"
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
)

// Ready tunnels. Besides the path in use, Autopilot keeps other paths to the
// server connected. Each differs from the others in as much as possible
// (transport, server address, port), so one block does not take them all. When
// the path in use goes silent the VPN session moves to a ready one: the keys
// stay the same, so the first packet that gets through completes the move.
//
// This works beside the brain, not instead of it: when no ready path carries
// anything, the path in use is put back and the brain decides as before.

const (
	defaultTunnels = 3 // the one in use and two ready

	watchTick     = 100 * time.Millisecond
	watchQuiet    = 1000 * time.Millisecond // silence before asking; up to twice this
	watchAskEvery = 250 * time.Millisecond
	watchPatience = 1200 * time.Millisecond // unanswered for this long: the path is dead
	startPatience = 1500 * time.Millisecond // a first connection without any answer
	hopWait       = 1000 * time.Millisecond // per path tried, at most
	hopWaitMin    = 500 * time.Millisecond
	// The first handshake can be over before Autopilot starts looking.
	startHandshake = 5 * time.Second
	searchPaths    = 6                       // connections opened at once when no backup works
	hopWaitNew     = 1500 * time.Millisecond // the same, when a handshake is needed first
	spareConnect   = 9 * time.Second         // time a spare gets to connect
)

// autopilotPath is one way to the server.
type autopilotPath struct {
	rung string
	addr netip.Addr
}

// spareTunnel is a carrier connection that does not carry the tunnel yet.
type spareTunnel struct {
	autopilotPath
	cfg     Config
	carrier *managedCarrier
	since   time.Time // when it was opened, or last lost its connection
	ready   bool

	mu     sync.Mutex
	gen    uint64 // the switch that chose it; 0 while spare
	lastEP string
}

// open starts a carrier for a path. It steers the tunnel only once chosen.
func (r *autopilotRun) open(p autopilotPath, log func(level, format string, args ...any)) (*spareTunnel, error) {
	cfg, err := autopilotClientRungConfig(r.base, p.rung, r.files, r.backendPort(), p.addr)
	if err != nil {
		return nil, err
	}
	s := &spareTunnel{autopilotPath: p, cfg: cfg, since: time.Now()}
	s.carrier, err = startManagedCarrierWithPolicy(cfg, log, true, func(endpoint string) error {
		s.mu.Lock()
		s.lastEP = endpoint
		gen := s.gen
		s.mu.Unlock()
		if gen == 0 {
			return nil
		}
		r.mu.Lock()
		current := r.gen == gen
		r.mu.Unlock()
		if !current {
			return errors.New("Autopilot carrier generation retired")
		}
		return r.setEndpoint(endpoint)
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (s *spareTunnel) connected() bool {
	st := s.carrier.status()
	return st.Running && !st.Connecting
}

func (r *autopilotRun) setEndpoint(endpoint string) error {
	return r.dev.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=%s\n", r.peerKey, endpoint))
}

// steer points the tunnel at a carrier. r.mu must not be held.
func (r *autopilotRun) steer(s *spareTunnel) error {
	cc := s.cfg.Interface.Carrier
	r.mu.Lock()
	r.gen++
	gen := r.gen
	r.bind.setCarrier(append([]string{cc.Listen}, cc.RelayPorts...))
	r.mu.Unlock()
	s.mu.Lock()
	s.gen = gen
	ep := s.lastEP
	s.mu.Unlock()
	if s.rung != autopilot.RungTLS || ep == "" {
		ep = cc.Listen
	}
	return r.setEndpoint(ep)
}

// take makes a spare the tunnel's carrier. The caller has retired the old one.
func (r *autopilotRun) take(s *spareTunnel) {
	r.dropSpare(s, false)
	r.mu.Lock()
	r.carrier, r.rung, r.addr = s.carrier, s.rung, s.addr
	r.rotatingDirect = false
	r.kicked = false
	r.mu.Unlock()
}

func (r *autopilotRun) dropSpare(s *spareTunnel, closeIt bool) {
	for i, x := range r.spares {
		if x == s {
			r.spares = append(r.spares[:i:i], r.spares[i+1:]...)
			break
		}
	}
	if closeIt {
		_ = s.carrier.close()
	}
}

func (r *autopilotRun) closeSpares() {
	for _, s := range r.spares {
		_ = s.carrier.close()
	}
	r.spares = nil
}

// readySpare returns a connected spare for a transport.
func (r *autopilotRun) readySpare(rung string) *spareTunnel {
	for _, s := range r.spares {
		if s.rung == rung && s.connected() {
			return s
		}
	}
	return nil
}

// nextSpare picks the path that differs most from those already open.
func nextSpare(rungs []string, addrs []netip.Addr, active autopilotPath, open []autopilotPath, cooling func(autopilotPath) bool) (autopilotPath, bool) {
	var best autopilotPath
	score := -1
	for _, rung := range rungs {
		if rung == autopilot.RungDirect {
			continue
		}
		for _, addr := range addrs {
			p := autopilotPath{rung, addr}
			if p == active || cooling(p) {
				continue
			}
			n, taken, hasTLS := 0, false, active.rung == autopilot.RungTLS
			sameRung, sameAddr := false, false
			for _, o := range open {
				taken = taken || o == p
				sameRung = sameRung || o.rung == rung
				sameAddr = sameAddr || o.addr == addr
				hasTLS = hasTLS || o.rung == autopilot.RungTLS
			}
			if taken {
				continue
			}
			if rung != active.rung {
				n += 4
			}
			if !sameRung {
				n += 4
			}
			if addr != active.addr {
				n += 2
			}
			if !sameAddr {
				n++
			}
			if rung == autopilot.RungTLS && !hasTLS {
				n += 3 // the only one that is not UDP
			}
			if n > score {
				best, score = p, n
			}
		}
	}
	if score >= 0 {
		return best, true
	}
	// Nothing else works here. A second connection of the kind in use still
	// helps when the network cuts single connections.
	if active.rung != autopilot.RungDirect && active.rung != "" && len(open) == 0 && !cooling(active) {
		return active, true
	}
	return best, false
}

type pathCooling struct {
	until time.Time
	fails int
}

func (r *autopilotRun) coolPath(p autopilotPath, now time.Time) {
	c := r.cooling[p]
	d := time.Minute << min(c.fails, 5)
	r.cooling[p] = pathCooling{until: now.Add(time.Duration(float64(d) * (0.8 + 0.4*rand.Float64()))), fails: c.fails + 1}
}

// tendSpares keeps the wanted number of other paths connected.
func (r *autopilotRun) tendSpares(now time.Time) {
	if r.tunnels < 2 {
		return
	}
	active := autopilotPath{r.rung, r.addr}
	for _, s := range append([]*spareTunnel(nil), r.spares...) {
		up := s.connected()
		switch {
		case up && !s.ready:
			s.ready = true
			delete(r.cooling, s.autopilotPath)
			r.logf("INFO", "Autopilot: %s is ready as a backup", r.describe(s.autopilotPath))
			r.report(autopilot.CarrierCheck{Rung: s.rung, Connected: true})
		case !up && s.ready:
			s.ready, s.since = false, now
		case !up && now.Sub(s.since) > spareConnect:
			why := s.carrier.status().LastError
			r.dropSpare(s, true)
			r.coolPath(s.autopilotPath, now)
			if len(r.addrs) == 1 && r.brain.Settled() {
				if why == "" {
					why = "no connection within " + spareConnect.String()
				}
				r.report(autopilot.CarrierCheck{Rung: s.rung, Err: why})
			}
		}
	}
	want := r.tunnels - 1
	if r.searching {
		want = searchPaths
	} else {
		// Search leftovers: keep the ones that connected.
		sort.SliceStable(r.spares, func(i, j int) bool { return r.spares[i].ready && !r.spares[j].ready })
		for len(r.spares) > want {
			r.dropSpare(r.spares[len(r.spares)-1], true)
		}
	}
	for len(r.spares) < want {
		var open []autopilotPath
		for _, s := range r.spares {
			open = append(open, s.autopilotPath)
		}
		p, ok := nextSpare(r.brain.Rungs(), r.liveAddrs(), active, open, func(p autopilotPath) bool { return now.Before(r.cooling[p].until) })
		if !ok {
			return
		}
		s, err := r.open(p, quietCarrierLog(nil))
		if err != nil {
			r.coolPath(p, now)
			continue
		}
		r.spares = append(r.spares, s)
	}
}

func (r *autopilotRun) report(c autopilot.CarrierCheck) {
	r.bgMu.Lock()
	r.standbyIn = append(r.standbyIn, c)
	r.bgMu.Unlock()
}

func (r *autopilotRun) anyReady() bool {
	for _, s := range r.spares {
		if s.connected() {
			return true
		}
	}
	return false
}

// describe names a path without its address; only which one matters.
func (r *autopilotRun) describe(p autopilotPath) string {
	if len(r.addrs) < 2 {
		return p.rung
	}
	for i, a := range r.addrs {
		if a == p.addr {
			if a.Is6() {
				return p.rung + " over IPv6"
			}
			return fmt.Sprintf("%s on server address %d", p.rung, i+1)
		}
	}
	return p.rung
}

// pathWatch notices a dead path within a few seconds.
const (
	knockAfter  = 6 * time.Second
	knockEvery  = 2 * time.Second
	knockLong   = 10 * time.Minute
	knockSeldom = 10 * time.Second
)

type knocking struct {
	count      uint64
	last, next time.Time
}

type pathWatch struct {
	count   uint64
	last    time.Time // when something last arrived
	quiet   time.Duration
	asked   time.Time // first unanswered question
	sentAt  time.Time
	sent    int
	hold    time.Time // no move before this
	tended  time.Time
	settled time.Time // address remembered for this path
	after   bool      // a hop failed: the next one waits for a ready path
}

// watch runs between the brain's looks. It reports whether it moved the tunnel.
func (r *autopilotRun) watch(now time.Time) bool {
	w := &r.watching
	if now.Sub(w.tended) >= time.Second {
		w.tended = now
		r.tendSpares(now)
	}
	r.mu.Lock()
	carrier, kicked := r.carrier, r.kicked
	r.mu.Unlock()
	if carrier != nil && !kicked {
		if st := carrier.status(); st.Running && !st.Connecting {
			r.mu.Lock()
			r.kicked = true
			r.mu.Unlock()
			if !r.brain.Settled() {
				r.kick() // the connection is up: no need to wait for the next retry
			}
		}
	}
	if r.inbound == nil {
		return false
	}
	r.knock(now)
	if w.last.IsZero() {
		w.count, w.last, w.quiet = r.inbound(), now, watchQuiet
		if !r.activated.Before(now) || r.brain.Starting() {
			w.last = r.activated // a first look proves nothing
		}
	}
	if n := r.inbound(); n != w.count {
		w.count, w.last, w.asked, w.sent, w.after = n, now, time.Time{}, 0, false
		r.searching = false
		w.quiet = watchQuiet + time.Duration(rand.Int64N(int64(watchQuiet)))
		return false
	}
	if r.tunnels < 2 {
		return false
	}
	starting, waiting := r.brain.Starting(), r.brain.Waiting()
	if !starting && !waiting && !r.brain.Settled() {
		if r.brain.Trying() && now.Sub(w.sentAt) >= watchAskEvery {
			w.sentAt = now
			r.probe.send()
		}
		return false
	}
	if now.Before(w.hold) {
		return false
	}
	if w.after {
		if !r.anyReady() {
			return false
		}
		return r.hop(now, starting || waiting)
	}
	if starting {
		if now.Sub(w.sentAt) >= watchAskEvery {
			// Ask: a session that is still alive sends nothing by itself.
			if w.sentAt.IsZero() && carrier == nil {
				r.kick()
			}
			w.sentAt = now
			r.probe.send()
		}
		// When something arrives, the brain sees it at its next look, and the
		// path is no longer starting. If it dies before that look, the silence
		// counts from the last thing that came.
		since := r.activated
		if w.last.After(since) {
			since = w.last
		}
		if now.Sub(since) < startWait(carrier != nil, r.handshakeSince(r.activated.Add(-startHandshake))) {
			return false
		}
		return r.hop(now, true)
	}
	if now.Sub(w.last) < w.quiet {
		return false
	}
	if w.asked.IsZero() {
		w.asked, w.sentAt, w.sent = now, now, 1
		r.probe.send()
		return false
	}
	if now.Sub(w.sentAt) >= watchAskEvery {
		w.sentAt = now
		w.sent++
		r.probe.send()
	}
	if w.sent < 4 || now.Sub(w.asked) < max(watchPatience, 3*r.brain.RTT()) {
		return false
	}
	return r.hop(now, waiting)
}

// startWait is how long a path just chosen may stay silent. A handshake only
// earns it more time: it can stem from the path before, and by then a working
// path has answered many questions.
func startWait(carrier, handshake bool) time.Duration {
	d := startPatience
	if carrier {
		d += startPatience
	}
	if handshake {
		d += 2 * startPatience
	}
	return d
}

func (r *autopilotRun) handshakeSince(t time.Time) bool {
	raw, err := r.dev.IpcGet()
	return err == nil && peerHandshakeByKey(raw, r.peerKey, time.Now()).After(t)
}

// proven waits for anything to arrive on the path just chosen.
func (r *autopilotRun) proven(wait time.Duration, handshake bool) bool {
	start := time.Now()
	had := r.inbound()
	var asked, kicked time.Time
	for time.Since(start) < wait {
		if handshake && time.Since(kicked) >= wait/2 {
			kicked = time.Now()
			r.kick()
		}
		if time.Since(asked) >= watchAskEvery {
			asked = time.Now()
			r.probe.send()
		}
		select {
		case <-r.bgCtx.Done():
			return false
		case <-time.After(20 * time.Millisecond):
		}
		if r.inbound() != had || handshake && r.handshakeSince(start) {
			return true
		}
	}
	return false
}

// hop moves the tunnel to the first other path that carries something:
// direct UDP on another port and address when direct UDP is in use, then the
// ready spares. When none does, the path in use is put back.
func (r *autopilotRun) hop(now time.Time, fresh bool) bool {
	w := &r.watching
	r.reach.forget() // the network may just have changed
	gw, mac := currentNetworkIdentity()
	if gw == "" && currentNetworkIdentitySupported {
		w.hold = now.Add(500 * time.Millisecond) // no network at all: nothing to hop to
		return false
	}
	if keys := r.net.moved(gw, mac); keys != nil {
		// The device left; the network it was on did nothing wrong.
		r.networkChanged(now, keys)
		return true
	}
	began := time.Now()
	r.mu.Lock()
	from := autopilotPath{r.rung, r.addr}
	old, at, rotated := r.carrier, r.poolAt, r.rotatingDirect
	r.mobility.stop()
	r.mobility = nil
	r.mu.Unlock()
	wait := min(hopWait, max(hopWaitMin, 3*r.brain.RTT()+300*time.Millisecond))
	if fresh {
		wait = hopWaitNew
	}
	moved := func(to autopilotPath, port bool) bool {
		if old != nil {
			_ = old.close()
		}
		t := time.Now()
		where := r.describe(to)
		if port {
			where += ", next port"
		}
		r.logf("INFO", "Autopilot: %s went silent; moved to %s in %.1f s", r.describe(from), where, t.Sub(began).Seconds())
		r.brain.Moved(t, to.rung, port)
		r.probe.results()                                              // questions asked on the old path say nothing about this one
		*w = pathWatch{tended: w.tended, hold: t.Add(3 * time.Second)} // give the brain a look first
		r.activated = t
		r.searching = false
		r.tendSpares(t)
		return true
	}
	if next := r.nextDirect(at); from.rung == autopilot.RungDirect && next != at && !w.after {
		r.mu.Lock()
		r.gen++
		r.bind.setDirect()
		r.mu.Unlock()
		if r.setEndpoint(r.pool[next]) == nil && r.proven(wait, fresh) {
			r.mu.Lock()
			r.poolAt, r.rotatingDirect = next, true
			r.carrier, r.current = nil, nil
			r.addr = endpointAddr(r.pool[next])
			r.mu.Unlock()
			return moved(autopilotPath{from.rung, endpointAddr(r.pool[next])}, true)
		}
	}
	order := append([]*spareTunnel(nil), r.spares...)
	sort.SliceStable(order, func(i, j int) bool { // two UDP paths are dead by now, so TCP first
		return from.rung == autopilot.RungDirect && order[i].rung == autopilot.RungTLS && order[j].rung != autopilot.RungTLS
	})
	for _, s := range order {
		if !s.connected() {
			continue
		}
		if r.steer(s) == nil && r.proven(wait, fresh) {
			r.take(s)
			r.current = s
			return moved(s.autopilotPath, false)
		}
		r.dropSpare(s, true)
		r.cooling[s.autopilotPath] = pathCooling{until: time.Now().Add(5 * time.Second)} // it did connect: worth another look soon
	}
	// Nothing got through. Put things back; the brain takes it from here.
	r.mu.Lock()
	r.gen++
	gen := r.gen
	r.poolAt, r.rotatingDirect = at, rotated
	r.mu.Unlock()
	switch {
	case old == nil:
		r.bind.setDirect()
		_ = r.setEndpoint(r.pool[at])
	case r.current != nil && r.current.carrier == old:
		_ = r.steer(r.current)
	default:
		r.logf("DEBUG", "Autopilot: path restored without an endpoint (generation %d)", gen)
	}
	// Meanwhile open every other path at once and try again as soon as one is
	// ready: the backups may all have been behind the same block.
	if !r.searching {
		r.searching = true
		for p := range r.cooling {
			if p != from {
				if c := r.cooling[p]; c.fails > 0 {
					delete(r.cooling, p)
				}
			}
		}
	}
	*w = pathWatch{count: r.inbound(), last: w.last, tended: time.Time{}, quiet: watchQuiet, hold: time.Now().Add(300 * time.Millisecond), after: true}
	return false
}

// kick sends a handshake now instead of at the tunnel's next retry.
// knock keeps asking while nothing comes back at all, so that the tunnel is up
// again moments after the server or the network returns. The tunnel by itself
// tries every five seconds and less and less often.
func (r *autopilotRun) knock(now time.Time) {
	if n := r.inbound(); n != r.knocked.count || r.knocked.last.IsZero() {
		r.knocked = knocking{count: n, last: now}
		return
	}
	silent := now.Sub(r.knocked.last)
	if silent < knockAfter || now.Before(r.knocked.next) {
		return
	}
	every := knockEvery
	if silent > knockLong {
		every = knockSeldom
	}
	r.knocked.next = now.Add(every + time.Duration(rand.Int64N(int64(every/2))))
	r.mu.Lock()
	carrier := r.carrier
	r.mu.Unlock()
	if carrier != nil && carrier.status().Connecting {
		return // its own supervisor is at it
	}
	r.kick()
}

func (r *autopilotRun) kick() {
	if r.handshake != nil {
		r.handshake()
	}
}

func deviceHandshake(dev *awgdevice.Device, peerKey string) func() {
	return func() {
		if p := devicePeer(dev, peerKey); p != nil {
			_ = p.ChimeraHandshakeNow()
		}
	}
}

// devicePeer finds a peer by its public key in hexadecimal.
func devicePeer(dev *awgdevice.Device, peerKey string) *awgdevice.Peer {
	raw, err := hex.DecodeString(peerKey)
	if err != nil || len(raw) != awgdevice.NoisePublicKeySize {
		return nil
	}
	return dev.LookupPeer(awgdevice.NoisePublicKey(raw))
}

func endpointAddr(endpoint string) netip.Addr {
	ap, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr()
}

// pathAddrs lists the server's addresses, the profile's own first.
func pathAddrs(pool []string) []netip.Addr {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, e := range pool {
		if a := endpointAddr(e); a.IsValid() && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

// spreadPool orders direct endpoints so that each differs from the one before
// it in address and port where possible: one hop then gets past a blocked
// port as well as a blocked address.
func spreadPool(pool []string) []string {
	if len(pool) < 3 {
		return pool
	}
	rest := append([]string(nil), pool[1:]...)
	out := []string{pool[0]}
	// Only a few endpoints are tried before direct UDP is given up, so every
	// address has its turn before one comes up again.
	used := map[netip.Addr]int{endpointAddr(pool[0]): 1}
	for len(rest) > 0 {
		last, _ := netip.ParseAddrPort(out[len(out)-1])
		best, score := 0, -1<<30
		for i, e := range rest {
			ap, _ := netip.ParseAddrPort(e)
			n := -8 * used[ap.Addr()]
			if ap.Port() != last.Port() {
				n += 2
			}
			if ap.Addr() != last.Addr() {
				n += 2
			}
			if n > score {
				best, score = i, n
			}
		}
		out = append(out, rest[best])
		used[endpointAddr(rest[best])]++
		rest = append(rest[:best], rest[best+1:]...)
	}
	return out
}

// atAddr is an ip:port with another address.
func atAddr(endpoint string, addr netip.Addr) string {
	ap, err := netip.ParseAddrPort(endpoint)
	if err != nil || !addr.IsValid() {
		return endpoint
	}
	return netip.AddrPortFrom(addr, ap.Port()).String()
}

// readyNames lists the connected backups for the app.
func (r *autopilotRun) readyNames() []string {
	out := []string{}
	for _, s := range r.spares {
		if s.ready && s.connected() {
			out = append(out, s.rung)
		}
	}
	sort.Strings(out)
	return out
}

// The address that worked on a network is remembered with it, as a hash: the
// memory file names no server.
func (r *autopilotRun) addrKey() string {
	keys := r.net.keys()
	if len(keys) == 0 || len(r.addrs) < 2 {
		return ""
	}
	return keys[0] + "-address"
}

func (r *autopilotRun) addrHash(a netip.Addr) string {
	return networkKeys(r.peerKey, "address", a.String())[0]
}

func (r *autopilotRun) recallAddr() {
	if len(r.addrs) == 0 {
		return
	}
	live := r.liveAddrs()
	pick := live[0]
	if key := r.addrKey(); key != "" {
		if raw, ok := r.memory.Recall(key); ok {
			for _, a := range live {
				if string(raw) == `"`+r.addrHash(a)+`"` {
					pick = a
				}
			}
		}
	}
	r.mu.Lock()
	r.addr = pick
	r.mu.Unlock()
}

// rememberAddr saves the address once a path has worked for a while.
func (r *autopilotRun) rememberAddr(now time.Time) {
	w := &r.watching
	key := r.addrKey()
	if key == "" || !w.settled.IsZero() || !r.brain.Settled() || now.Sub(r.activated) < 20*time.Second {
		return
	}
	w.settled = now
	r.memory.Remember(key, []byte(`"`+r.addrHash(r.serverAddr())+`"`))
}
