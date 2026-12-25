// SPDX-License-Identifier: Apache-2.0

package intelligence

// Chimera Intelligence: the threat model behind Chimera Autopilot.
//
// The engine turns what the tunnel experiences into explicit hypotheses
// about the adversary ("all UDP is blocked", "connections are killed after
// about 20 seconds", "this transport is throttled"), each with a confidence
// and the evidence behind it, and turns those hypotheses into a plan:
// which transports to try in which order, whether to rotate to a fresh
// connection before a kill timer fires, and how strongly to vary the
// traffic shape. It learns per network: transport outcomes are kept as
// decayed success and failure counts, so a café that blocked QUIC yesterday
// starts on the transport that worked there.
//
// It is pure and deterministic (no clock, no randomness, no I/O). The caller
// reports events and reads the assessment and plan. Nothing here can send a
// packet or change a setting by itself.

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// Threat kinds.
const (
	ThreatNone          = "none"
	ThreatPortBlock     = "port_block"            // the main VPN port is blocked, spare ports work
	ThreatVPNProtocol   = "vpn_protocol_block"    // plain VPN traffic is recognised and dropped on every port
	ThreatQUICBlock     = "quic_block"            // QUIC and HTTP/3 are blocked
	ThreatUDPBlock      = "udp_block"             // all UDP to the server is blocked
	ThreatTLSInterfere  = "tls_interference"      // TLS connections are reset or refused
	ThreatKillTimer     = "connection_kill_timer" // connections are cut after a consistent lifetime
	ThreatThrottling    = "throttling"            // the transport works but is badly degraded
	ThreatServerBlocked = "server_unreachable"    // nothing reaches the server
	ThreatDeepInspect   = "deep_inspection"       // connections to the server open, but tunnel traffic inside them is dropped
	ThreatLocalDown     = "local_network_down"    // the device itself has no network: nothing to learn from failures
)

// Shaping postures for Morph.
const (
	PostureNormal    = "normal"    // the profile's configured shaping and timing
	PostureDiversity = "diversity" // maximum shape variation and extra timing jitter
)

// transport properties: whether it rides on UDP, and its relative overhead.
type transport struct {
	udp      bool
	overhead int
	prior    float64 // prior chance of working on an unknown network
}

var transports = map[string]transport{
	"direct":    {udp: true, overhead: 0, prior: 0.90},
	"quic":      {udp: true, overhead: 1, prior: 0.80},
	"http3":     {udp: true, overhead: 2, prior: 0.75},
	"tls":       {udp: false, overhead: 3, prior: 0.70},
	"multipath": {udp: true, overhead: 4, prior: 0.60},
}

func info(name string) transport {
	if t, ok := transports[name]; ok {
		return t
	}
	return transport{udp: true, overhead: 9, prior: 0.5}
}

// Model is what Intelligence remembers about one network. It is small,
// contains no addresses, and is safe to persist.
type Model struct {
	Version int                   `json:"v"`
	Rungs   map[string]*RungStats `json:"rungs"`
	Shapes  []ShapeStats          `json:"shapes,omitempty"` // traffic shapes tried here (adapt.go)
}

// RungStats are the decayed outcomes of one transport on one network.
type RungStats struct {
	Success   float64   `json:"s,omitempty"`
	Failure   float64   `json:"f,omitempty"`
	Lifetimes []float64 `json:"life,omitempty"` // seconds an established connection lived before it was cut
	Resets    float64   `json:"rst,omitempty"`
	RTTms     float64   `json:"rtt,omitempty"`   // smoothed healthy round-trip time
	Spare     bool      `json:"spare,omitempty"` // direct worked only on a spare port
	Throttled float64   `json:"thr,omitempty"`   // times it was left because it was throttled
	PeakKbps  float64   `json:"peak,omitempty"`  // best sustained download, kbit/s
}

const (
	modelVersion  = 1
	sessionDecay  = 0.7 // older sessions weigh less
	untriedDecay  = 0.9 // for a transport the session did not try
	maxLifetimes  = 6
	probeWindow   = 15 // probes per quality window
	minQualityObs = 8
)

// Hypothesis is one reading of the adversary.
type Hypothesis struct {
	Kind       string   `json:"kind"`
	Confidence float64  `json:"confidence"`
	Evidence   []string `json:"evidence"`
	// Timer is the estimated kill timer (ThreatKillTimer only).
	Timer time.Duration `json:"timer,omitempty"`
}

// Assessment is the full reading at one moment.
type Assessment struct {
	Threat     int          `json:"threat"` // 0 none .. 4 severe
	Summary    string       `json:"summary"`
	Hypotheses []Hypothesis `json:"hypotheses"`
}

// Plan is what Intelligence recommends.
type Plan struct {
	Order        []string      `json:"order"`           // transports, most promising first
	EarlyStandby bool          `json:"early_standby"`   // check the next transport now: the active one is slowly getting worse
	Shape        *Shape        `json:"shape,omitempty"` // the Morph shape to use (PostureEvolve)
	Scores       []float64     `json:"scores"`          // same order: estimated chance of success, cost-adjusted
	RotateEvery  time.Duration `json:"rotate_every"`    // 0: no proactive rotation
	Posture      string        `json:"posture"`
	LeaveActive  bool          `json:"leave_active"` // the active transport is degraded enough to try another
	Actions      []string      `json:"actions"`      // plain-language countermeasures
}

type liveStats struct {
	rtts []float64 // ms, last probeWindow probes (NaN = lost)
}

func (l *liveStats) add(rtt time.Duration, lost bool) {
	v := math.NaN()
	if !lost {
		v = float64(rtt) / float64(time.Millisecond)
	}
	l.rtts = append(l.rtts, v)
	if len(l.rtts) > probeWindow {
		l.rtts = l.rtts[len(l.rtts)-probeWindow:]
	}
}

func (l *liveStats) quality() (n int, loss, medianRTT float64) {
	var ok []float64
	for _, v := range l.rtts {
		if !math.IsNaN(v) {
			ok = append(ok, v)
		}
	}
	n = len(l.rtts)
	if n == 0 {
		return 0, 0, 0
	}
	loss = 1 - float64(len(ok))/float64(n)
	if len(ok) > 0 {
		sort.Float64s(ok)
		medianRTT = ok[len(ok)/2]
	}
	return n, loss, medianRTT
}

// Engine is the threat model for one session. One goroutine owns it.
type Engine struct {
	ladder []string
	model  *Model
	live   map[string]*liveStats

	// session evidence
	works     map[string]bool // established this session, not cut since
	blocked   map[string]int  // failures this session since the last success
	onSpare   bool
	degraded  map[string]bool // transports left this session because they were throttled
	reach     map[string]int  // carrier connections that opened this session (race, standby)
	reachFail map[string]bool // opened, yet the tunnel through it failed afterwards
	diag      Diagnosis
	diagSet   bool
	active    string
	lastErr   map[string]string
	recalled  map[string]RungStats // as remembered, before this session's decay
	tried     map[string]bool      // transports with an outcome this session

	// round 4 (adapt.go)
	rates        map[string]*rateStats
	capped       map[string]float64   // download ceilings judged to be caps this session
	long         map[string][]float64 // long probe history for trends (ms, NaN = lost)
	shape        *Shape
	shapeSince   time.Time
	lastPressure time.Time
}

// NewEngine starts a session for the given transports. A remembered model
// (may be nil) is decayed so that old evidence counts less than new.
func NewEngine(ladder []string, remembered *Model) *Engine {
	m := &Model{Version: modelVersion, Rungs: map[string]*RungStats{}}
	recalled := map[string]RungStats{}
	if remembered != nil && remembered.Version == modelVersion {
		for name, rs := range remembered.Rungs {
			if rs == nil {
				continue
			}
			if _, known := transports[name]; !known || len(m.Rungs) >= 16 {
				continue
			}
			c := RungStats{Spare: rs.Spare}
			c.Success = clampCount(rs.Success) * sessionDecay
			c.Failure = clampCount(rs.Failure) * sessionDecay
			c.Resets = clampCount(rs.Resets) * sessionDecay
			c.Throttled = clampCount(rs.Throttled) * sessionDecay
			if rs.RTTms > 0 && rs.RTTms < 60000 {
				c.RTTms = rs.RTTms
			}
			if rs.PeakKbps > 0 && rs.PeakKbps <= maxKbps {
				c.PeakKbps = rs.PeakKbps * 0.9 // a network's best drifts; old peaks weigh a little less
			}
			for _, l := range rs.Lifetimes {
				if l > 0 && l < 86400 {
					c.Lifetimes = append(c.Lifetimes, l)
				}
			}
			if len(c.Lifetimes) > maxLifetimes {
				c.Lifetimes = c.Lifetimes[len(c.Lifetimes)-maxLifetimes:]
			}
			m.Rungs[name] = &c
			recalled[name] = *rs
		}
	}
	if remembered != nil && remembered.Version == modelVersion {
		for _, sh := range remembered.Shapes {
			if !sh.valid() || len(m.Shapes) >= maxShapes {
				continue
			}
			dup := false
			for _, x := range m.Shapes {
				dup = dup || x.Shape == sh.Shape
			}
			if !dup {
				m.Shapes = append(m.Shapes, ShapeStats{Shape: sh.Shape, Survived: clampCount(sh.Survived) * sessionDecay, Failed: clampCount(sh.Failed) * sessionDecay})
			}
		}
	}
	for _, r := range ladder {
		if m.Rungs[r] == nil {
			m.Rungs[r] = &RungStats{}
		}
	}
	return &Engine{ladder: append([]string(nil), ladder...), model: m, live: map[string]*liveStats{},
		works: map[string]bool{}, blocked: map[string]int{}, lastErr: map[string]string{}, degraded: map[string]bool{},
		reach: map[string]int{}, reachFail: map[string]bool{}, recalled: recalled, tried: map[string]bool{},
		rates: map[string]*rateStats{}, capped: map[string]float64{}, long: map[string][]float64{}}
}

// clampCount keeps remembered counts sane whatever the file says.
func clampCount(v float64) float64 {
	if !(v > 0) {
		return 0
	}
	return math.Min(v, 1000)
}

func (e *Engine) stats(r string) *RungStats {
	rs := e.model.Rungs[r]
	if rs == nil {
		rs = &RungStats{}
		e.model.Rungs[r] = rs
	}
	return rs
}

// Activated notes which transport is in use; its live window starts fresh.
func (e *Engine) Activated(rung string) {
	e.active = rung
	e.live[rung] = &liveStats{}
}

// Established reports authenticated traffic flowing on a transport.
func (e *Engine) Established(rung string) {
	rs := e.stats(rung)
	rs.Success++
	e.tried[rung] = true
	e.works[rung] = true
	e.blocked[rung] = 0
}

// Diagnosis is the result of an active check made after a failure.
type Diagnosis struct {
	// LocalNetwork is false when the device itself has no default route
	// (Wi-Fi dropped, cable out): failures then say nothing about a censor.
	LocalNetwork bool
	// ServerTCP is the outcome of a plain TCP connection to the server's
	// TLS port: "open", "refused", "timeout", "unreachable", or "" if not
	// tested.
	ServerTCP string
}

// Diagnosed records the latest active check.
func (e *Engine) Diagnosed(d Diagnosis) { e.diag, e.diagSet = d, true }

// CarrierReachable reports that a carrier connection to the server opened
// (TLS or QUIC handshake completed with the server's certificate), for
// example in a race or a standby check. It is evidence the transport passes,
// though not yet that tunnel traffic inside it does.
func (e *Engine) CarrierReachable(rung string) {
	e.reach[rung]++
	if e.blocked[rung] > 0 {
		e.blocked[rung]--
	}
}

// CarrierUnreachable reports that a carrier connection could not be opened.
func (e *Engine) CarrierUnreachable(rung, errText string) {
	e.stats(rung).Failure += 0.5
	e.tried[rung] = true
	e.blocked[rung]++
	e.works[rung] = false
	e.CarrierError(rung, errText)
}

func (e *Engine) anyReachFail() bool {
	for _, v := range e.reachFail {
		if v {
			return true
		}
	}
	return false
}

// TimerDisproved reports that a connection outlived the supposed kill
// timer: the remembered lifetimes were coincidence and are dropped.
func (e *Engine) TimerDisproved() {
	for _, rs := range e.model.Rungs {
		rs.Lifetimes = nil
	}
}

// NeverConnected reports a transport that never carried traffic.
func (e *Engine) NeverConnected(rung string) {
	if e.reach[rung] > 0 {
		e.reachFail[rung] = true
	}
	e.stats(rung).Failure++
	e.tried[rung] = true
	e.works[rung] = false
	e.blocked[rung]++
}

// Died reports an established transport that stopped carrying traffic
// after living for lifetime.
func (e *Engine) Died(rung string, lifetime time.Duration) {
	e.shapeFailed()
	rs := e.stats(rung)
	rs.Failure++
	e.tried[rung] = true
	if e.reach[rung] > 0 && lifetime < 3*time.Second {
		e.reachFail[rung] = true
	}
	if lifetime >= 3*time.Second {
		rs.Lifetimes = append(rs.Lifetimes, lifetime.Seconds())
		if len(rs.Lifetimes) > maxLifetimes {
			rs.Lifetimes = rs.Lifetimes[len(rs.Lifetimes)-maxLifetimes:]
		}
	}
	e.works[rung] = false
	e.blocked[rung]++
}

// Degraded reports that a working transport was left because it was
// throttled or badly degraded.
func (e *Engine) Degraded(rung string) {
	e.shapeFailed()
	e.degraded[rung] = true
	e.stats(rung).Throttled++
}

// losing reports heavy packet loss that is not just a run of bad luck. Fifteen
// probes are enough to see half of them vanish, but on ordinary Wi-Fi that
// loses one packet in ten they show "a quarter lost" every few minutes, so a
// lower loss has to last for a longer window.
func (e *Engine) losing(rung string) bool {
	n, loss, _ := e.Quality(rung)
	if n < minQualityObs || loss < 0.25 {
		return false
	}
	if loss >= 0.5 {
		return true
	}
	h := e.long[rung]
	if len(h) < lossWindow {
		return false
	}
	_, long := split(h[len(h)-lossWindow:])
	return long >= 0.25
}

// lossWindow is about two minutes of probes.
const lossWindow = 60

// lossEverywhere: every other transport was already left for the same reason
// or does not work here.
func (e *Engine) lossEverywhere() bool {
	left := 0
	for _, r := range e.ladder {
		if r == e.active {
			continue
		}
		if !e.degraded[r] && !e.blockedNow(r) {
			return false
		}
		if e.degraded[r] {
			left++
		}
	}
	return left > 0
}

func (e *Engine) degradedUDP() int {
	n := 0
	for _, r := range e.ladder {
		rs := e.model.Rungs[r]
		if info(r).udp && (e.degraded[r] || rs != nil && rs.Throttled >= 0.6) {
			n++
		}
	}
	return n
}

// Rotated reports a deliberate move to a fresh connection on the same
// transport (not a failure).
func (e *Engine) Rotated(rung string) { e.Activated(rung) }

// CarrierError reports a carrier's latest local error text. Resets and
// unexpected closes count as interference evidence once per distinct error.
func (e *Engine) CarrierError(rung, text string) {
	if text == "" || e.lastErr[rung] == text {
		return
	}
	e.lastErr[rung] = text
	t := strings.ToLower(text)
	if strings.Contains(t, "reset") || strings.Contains(t, "eof") || strings.Contains(t, "broken pipe") ||
		strings.Contains(t, "handshake") || strings.Contains(t, "refused") {
		e.stats(rung).Resets++
	}
}

// DirectOnSpare reports whether direct UDP is currently working only through
// a spare port (the mobility engine moved away from the main port).
func (e *Engine) DirectOnSpare(v bool) {
	e.onSpare = v
	if v {
		e.stats("direct").Spare = true
	}
}

// Probe reports one round-trip probe on the active transport.
func (e *Engine) Probe(rung string, rtt time.Duration, lost bool) {
	l := e.live[rung]
	if l == nil {
		l = &liveStats{}
		e.live[rung] = l
	}
	l.add(rtt, lost)
	v := math.NaN()
	if !lost {
		v = float64(rtt) / float64(time.Millisecond)
	}
	h := append(e.long[rung], v)
	if len(h) > trendWindow {
		h = h[len(h)-trendWindow:]
	}
	e.long[rung] = h
	if n, loss, _ := l.quality(); n >= probeWindow && loss == 0 {
		// A full window without loss: whatever throttled this transport
		// before is not doing so now.
		e.degraded[rung] = false
		e.stats(rung).Throttled = 0
	}
	if !lost && rtt > 0 {
		rs := e.stats(rung)
		ms := float64(rtt) / float64(time.Millisecond)
		if rs.RTTms == 0 {
			rs.RTTms = ms
		} else if ms < rs.RTTms*3 { // keep the baseline from absorbing throttled samples
			rs.RTTms = 0.9*rs.RTTms + 0.1*ms
		}
	}
}

// Quality returns the live probe window of a transport: probes counted,
// the share lost and the median round trip of the rest.
func (e *Engine) Quality(rung string) (probes int, loss float64, rtt time.Duration) {
	l := e.live[rung]
	if l == nil {
		return 0, 0, 0
	}
	n, lo, ms := l.quality()
	return n, lo, time.Duration(ms * float64(time.Millisecond))
}

// Model returns a copy of the learned model for persistence.
func (e *Engine) Model() *Model {
	out := &Model{Version: modelVersion, Rungs: map[string]*RungStats{}}
	for k, v := range e.model.Rungs {
		c := *v
		c.Lifetimes = append([]float64(nil), v.Lifetimes...)
		if was, ok := e.recalled[k]; ok && !e.tried[k] {
			// Not tried this time: that is no news about it. Fade it only a
			// little, or a few short visits would forget what is blocked here.
			c.Success, c.Failure = clampCount(was.Success)*untriedDecay, clampCount(was.Failure)*untriedDecay
		}
		out.Rungs[k] = &c
	}
	out.Shapes = append([]ShapeStats(nil), e.model.Shapes...)
	return out
}

// Forgive returns to an earlier model and drops this session's failures: they
// turned out to say nothing about the network (the server was away).
func (e *Engine) Forgive(m *Model) {
	if m == nil {
		return
	}
	e.model = m
	for _, r := range e.ladder {
		if e.model.Rungs[r] == nil {
			e.model.Rungs[r] = &RungStats{}
		}
	}
	e.works, e.blocked, e.reachFail = map[string]bool{}, map[string]int{}, map[string]bool{}
	e.recalled, e.tried = nil, map[string]bool{}
}

// Proven notes that a transport keeps carrying traffic here. What it failed
// at earlier matters less from now on: the network may have stopped blocking.
func (e *Engine) Proven(rung string) {
	rs := e.stats(rung)
	rs.Failure *= 0.3
	e.tried[rung] = true
}

func (e *Engine) has(r string) bool {
	for _, l := range e.ladder {
		if l == r {
			return true
		}
	}
	return false
}

// blockedNow: failed this session with no success since (or, before any
// session evidence, strongly failing in memory).
func (e *Engine) blockedNow(r string) bool {
	if e.blocked[r] > 0 {
		return true
	}
	if e.works[r] {
		return false
	}
	rs := e.model.Rungs[r]
	return rs != nil && rs.Failure >= 0.6 && rs.Success*2 < rs.Failure
}

func (e *Engine) worksNow(r string) bool {
	if e.works[r] {
		return true
	}
	if e.blocked[r] > 0 {
		return false
	}
	rs := e.model.Rungs[r]
	return rs != nil && rs.Success >= 0.6 && rs.Success > rs.Failure
}

// Assess reads the adversary from the evidence so far.
func (e *Engine) Assess() Assessment {
	var hs []Hypothesis
	add := func(kind string, conf float64, ev ...string) {
		hs = append(hs, Hypothesis{Kind: kind, Confidence: math.Round(conf*100) / 100, Evidence: ev})
	}
	if e.diagSet && !e.diag.LocalNetwork {
		add(ThreatLocalDown, 0.95, "this device has no default route: its own network is down")
		return Assessment{Threat: 0, Summary: "your own network is down; waiting for it to come back", Hypotheses: hs}
	}
	// Only transports that were actually tried count as evidence; an
	// untried transport is neither blocked nor working.
	tried := func(r string) bool { return e.blockedNow(r) || e.worksNow(r) }
	udpTried, udpBlocked, udpWorks := 0, 0, false
	for _, r := range e.ladder {
		if !info(r).udp || !tried(r) {
			continue
		}
		udpTried++
		if e.blockedNow(r) {
			udpBlocked++
		} else {
			udpWorks = true
		}
	}
	for _, r := range e.ladder {
		if info(r).udp && e.reach[r] > 0 && e.blocked[r] == 0 {
			udpWorks = true // a UDP carrier connection opened: UDP is not blocked outright
		}
	}
	allUDPBlocked := udpTried >= 2 && udpBlocked == udpTried && !udpWorks && e.blockedNow("direct")
	tlsPresent := e.has("tls")
	triedCount, blockedCount := 0, 0
	for _, r := range e.ladder {
		if tried(r) {
			triedCount++
			if e.blockedNow(r) {
				blockedCount++
			}
		}
	}
	everyBlocked := triedCount >= 3 && blockedCount == triedCount && (!tlsPresent || e.blockedNow("tls"))
	tcp := ""
	if e.diagSet {
		tcp = e.diag.ServerTCP
	}
	switch {
	case everyBlocked && tcp == "open" && e.anyReachFail():
		add(ThreatDeepInspect, 0.75, "every transport failed, including TLS on port 443", "yet a plain TCP connection to the server's port 443 opens and carrier connections opened")
	case everyBlocked && tcp == "open":
		// TCP opens but no TLS session survives: the TLS handshake itself
		// is being cut (SNI or fingerprint filtering), on top of whatever
		// stops the UDP transports.
		add(ThreatTLSInterfere, 0.85, "a plain TCP connection to the server's port 443 opens", "but every TLS session to it fails")
		if allUDPBlocked {
			add(ThreatUDPBlock, 0.8, "direct UDP, QUIC and HTTP/3 all failed")
		}
	case everyBlocked && (tcp == "timeout" || tcp == "unreachable"):
		add(ThreatServerBlocked, 0.92, "every transport failed, including TLS on port 443", "a plain TCP connection to the server "+map[string]string{"timeout": "timed out", "unreachable": "was unreachable"}[tcp])
	case everyBlocked:
		add(ThreatServerBlocked, 0.8, "every transport failed, including TLS on port 443", "the server's address may be blocked or the server is down")
	case allUDPBlocked && tlsPresent:
		conf := 0.65
		ev := []string{"direct UDP, QUIC and HTTP/3 all failed"}
		if e.worksNow("tls") {
			conf = 0.9
			ev = append(ev, "TLS over TCP gets through")
		}
		add(ThreatUDPBlock, conf, ev...)
	default:
		// Connections cut by a kill timer also look "blocked"; the timer
		// explains them, so no protocol block is read from those cuts.
		if e.has("direct") && e.blockedNow("direct") && (e.worksNow("quic") || e.worksNow("http3") || e.worksNow("tls")) && !e.timerExplains("direct") {
			add(ThreatVPNProtocol, 0.85, "plain VPN traffic failed on the main and spare ports", "the same server is reachable through a disguised transport")
		}
		if (e.has("quic") || e.has("http3")) && (!e.has("quic") || e.blockedNow("quic")) && (!e.has("http3") || e.blockedNow("http3")) && !allUDPBlocked {
			if e.worksNow("direct") || e.worksNow("tls") {
				add(ThreatQUICBlock, 0.7, "QUIC and HTTP/3 failed while another transport works")
			}
		}
	}
	killT, killN, killOK := e.killTimer()
	timerExplains := killOK && killN >= 3
	if e.onSpare && !e.blockedNow("direct") && !timerExplains {
		add(ThreatPortBlock, 0.75, "the main VPN port stopped answering", "a spare port works")
	}
	// A confirmed kill timer also produces resets, lost probes and failed
	// sessions; those are not separate threats.
	timerConfirmed := killOK && killN >= 3
	resets := int(math.Round(e.model.Rungs["tls"].resetsOr0()))
	switch {
	case timerConfirmed:
		// the timer explains TLS cuts
	case resets >= 2:
		add(ThreatTLSInterfere, math.Min(0.9, 0.4+0.15*float64(resets)), fmt.Sprintf("%d TLS connection resets or refusals", resets))
	case tlsPresent && e.blockedNow("tls") && tcp == "open" && !everyBlocked:
		add(ThreatTLSInterfere, 0.8, "a plain TCP connection to port 443 opens", "but the TLS session to the server fails")
	}
	var inspected []string
	for _, r := range e.ladder {
		if e.reachFail[r] && !e.works[r] {
			inspected = append(inspected, r)
		}
	}
	if len(inspected) > 0 && !everyBlocked && !timerConfirmed {
		add(ThreatDeepInspect, math.Min(0.85, 0.55+0.15*float64(len(inspected))),
			fmt.Sprintf("connections over %s opened, but the tunnel traffic inside was dropped", strings.Join(inspected, ", ")))
	}
	if t, n, ok := killT, killN, killOK; ok {
		// Two similar cuts can be coincidence; act from the third.
		conf := 0.4
		switch {
		case n >= 4:
			conf = 0.85
		case n >= 3:
			conf = 0.7
		}
		h := Hypothesis{Kind: ThreatKillTimer, Confidence: conf, Timer: t,
			Evidence: []string{fmt.Sprintf("%d connections were cut after about %s each", n, roundDur(t))}}
		hs = append(hs, h)
	}
	if e.active != "" && e.works[e.active] && !timerConfirmed {
		if l := e.live[e.active]; l != nil {
			n, loss, rtt := l.quality()
			base := e.model.Rungs[e.active].rttOr0()
			switch {
			case n >= minQualityObs && loss >= 0.25 && loss < 0.95:
				add(ThreatThrottling, math.Min(0.9, 0.3+loss), fmt.Sprintf("%.0f%% of probes on %s are lost", loss*100, e.active))
			case n >= minQualityObs && base > 0 && rtt > 3*base && rtt > 150:
				add(ThreatThrottling, 0.6, fmt.Sprintf("round trips on %s rose from %.0f ms to %.0f ms", e.active, base, rtt))
			}
		}
	}
	if n := e.degradedUDP(); n >= 2 && !timerConfirmed {
		found := false
		for i := range hs {
			if hs[i].Kind == ThreatThrottling {
				hs[i].Evidence = append(hs[i].Evidence, fmt.Sprintf("%d UDP transports were degraded the same way", n))
				hs[i].Confidence = math.Max(hs[i].Confidence, 0.8)
				found = true
			}
		}
		if !found {
			add(ThreatThrottling, 0.8, fmt.Sprintf("%d UDP transports were degraded the same way", n))
		}
	}
	if h, ok := e.bandwidthCap(); ok {
		hs = append(hs, h)
		if h.Confidence >= 0.6 {
			e.capped[e.active] = e.rates[e.active].plateau
		}
	}
	if h, ok := e.worsening(); ok && !timerConfirmed {
		hs = append(hs, h)
	}
	sort.SliceStable(hs, func(i, j int) bool { return hs[i].Confidence > hs[j].Confidence })
	a := Assessment{Hypotheses: hs}
	a.Threat, a.Summary = summarize(hs)
	return a
}

func (r *RungStats) resetsOr0() float64 {
	if r == nil {
		return 0
	}
	return r.Resets
}

func (r *RungStats) rttOr0() float64 {
	if r == nil {
		return 0
	}
	return r.RTTms
}

// timerExplains reports whether a transport's failures are cuts that match
// a confirmed kill timer (it was established before each failure).
func (e *Engine) timerExplains(r string) bool {
	_, n, ok := e.killTimer()
	rs := e.model.Rungs[r]
	return ok && n >= 3 && rs != nil && len(rs.Lifetimes) > 0
}

// killTimer finds a consistent connection lifetime across transports: at
// least two cuts within 30% of their median, between 5 s and 15 minutes.
func (e *Engine) killTimer() (time.Duration, int, bool) {
	var all []float64
	for _, r := range e.ladder {
		if rs := e.model.Rungs[r]; rs != nil {
			all = append(all, rs.Lifetimes...)
		}
	}
	if len(all) < 2 {
		return 0, 0, false
	}
	sort.Float64s(all)
	med := all[len(all)/2]
	if med < 5 || med > 900 {
		return 0, 0, false
	}
	var near []float64
	for _, v := range all {
		if math.Abs(v-med) <= 0.3*med {
			near = append(near, v)
		}
	}
	if len(near) < 2 {
		return 0, 0, false
	}
	return time.Duration(near[0] * float64(time.Second)), len(near), true
}

func roundDur(d time.Duration) time.Duration {
	if d >= time.Minute {
		return d.Round(time.Second)
	}
	return d.Round(100 * time.Millisecond)
}

func summarize(hs []Hypothesis) (int, string) {
	if len(hs) == 0 {
		return 0, "no interference detected"
	}
	level := map[string]int{
		ThreatServerBlocked: 4, ThreatUDPBlock: 3, ThreatKillTimer: 3, ThreatTLSInterfere: 3, ThreatDeepInspect: 3,
		ThreatVPNProtocol: 2, ThreatQUICBlock: 2, ThreatPortBlock: 2, ThreatThrottling: 1,
		ThreatBandwidthCap: 2, ThreatWorsening: 1,
	}
	text := map[string]string{
		ThreatServerBlocked: "nothing reaches the server: its address may be blocked or it is down",
		ThreatUDPBlock:      "all UDP traffic to the server is blocked",
		ThreatKillTimer:     "the network cuts each connection after a fixed time",
		ThreatTLSInterfere:  "TLS connections are being reset",
		ThreatVPNProtocol:   "plain VPN traffic is recognised and blocked",
		ThreatQUICBlock:     "QUIC and HTTP/3 are blocked",
		ThreatPortBlock:     "the main VPN port is blocked",
		ThreatThrottling:    "the connection is being throttled or degraded",
		ThreatDeepInspect:   "connections open, but the tunnel traffic inside them is being inspected and dropped",
		ThreatBandwidthCap:  "downloads are held to a speed limit",
		ThreatWorsening:     "the connection is slowly getting worse",
	}
	top, parts := 0, []string{}
	for _, h := range hs {
		if h.Confidence < 0.5 {
			continue
		}
		if level[h.Kind] > top {
			top = level[h.Kind]
		}
		parts = append(parts, text[h.Kind])
	}
	if len(parts) == 0 {
		return 1, "possible interference, gathering evidence"
	}
	return top, strings.Join(parts, "; ")
}

// Plan turns the assessment into countermeasures.
func (e *Engine) Plan(a Assessment) Plan {
	conf := map[string]float64{}
	var timer time.Duration
	for _, h := range a.Hypotheses {
		if h.Confidence > conf[h.Kind] {
			conf[h.Kind] = h.Confidence
		}
		if h.Kind == ThreatKillTimer {
			timer = h.Timer
		}
	}
	damp := func(p, c, factor float64) float64 { return p * (1 - c*(1-factor)) }
	type scored struct {
		name  string
		score float64
	}
	var list []scored
	for _, r := range e.ladder {
		t := info(r)
		rs := e.model.Rungs[r]
		alpha, beta := t.prior*2, (1-t.prior)*2
		if rs != nil {
			alpha += rs.Success
			beta += rs.Failure
		}
		p := alpha / (alpha + beta)
		if e.blocked[r] > 0 {
			p *= math.Pow(0.4, float64(e.blocked[r])) // failed in this very session
		}
		if t.udp {
			p = damp(p, conf[ThreatUDPBlock], 0.05)
		}
		if r == "direct" {
			p = damp(p, conf[ThreatVPNProtocol], 0.05)
		}
		if r == "quic" || r == "http3" {
			p = damp(p, conf[ThreatQUICBlock], 0.1)
		}
		if r == "tls" {
			p = damp(p, conf[ThreatTLSInterfere], 0.25)
		}
		if e.degraded[r] || e.capped[r] > 0 {
			p *= 0.5
		}
		if e.reach[r] > 0 && e.blocked[r] == 0 && !e.reachFail[r] {
			p = math.Min(0.99, p+0.08) // its connection opened recently
		}
		if r == "tls" {
			// Padded TLS hides packet sizes best: favoured under deep inspection.
			p = math.Min(0.99, p+0.15*conf[ThreatDeepInspect])
		}
		if t.udp && e.degradedUDP() >= 2 {
			p *= 0.3 // UDP as a whole is throttled: prefer TCP
		}
		list = append(list, scored{r, p - 0.03*float64(t.overhead)})
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].score > list[j].score })
	p := Plan{Posture: PostureNormal}
	for _, s := range list {
		p.Order = append(p.Order, s.name)
		p.Scores = append(p.Scores, math.Round(s.score*1000)/1000)
	}
	if conf[ThreatKillTimer] >= 0.5 && timer > 0 {
		p.RotateEvery = time.Duration(float64(timer) * 0.7)
		if p.RotateEvery < 4*time.Second {
			p.RotateEvery = 4 * time.Second
		}
		p.Actions = append(p.Actions, fmt.Sprintf("moving to a fresh connection every %s, before the network's %s cut-off", roundDur(p.RotateEvery), roundDur(timer)))
	}
	if a.Threat >= 2 {
		p.Posture = PostureDiversity
		p.Actions = append(p.Actions, "varying packet sizes and timing more strongly (Morph diversity)")
	}
	if conf[ThreatThrottling] >= 0.6 {
		if e.degradedUDP() >= 2 {
			p.Actions = append(p.Actions, "UDP is throttled on this network: preferring TLS over TCP")
		}
		if e.active != "" && e.works[e.active] {
			if e.losing(e.active) && e.lossEverywhere() {
				p.Actions = append(p.Actions, "every transport loses packets here: the connection itself is poor, so staying put")
			} else if e.losing(e.active) {
				p.LeaveActive = true
				p.Actions = append(p.Actions, "trying another transport to escape the throttling")
			}
		}
	}
	if conf[ThreatBandwidthCap] >= 0.6 && e.active != "" {
		ceiling := e.capped[e.active]
		if e.capEverywhere(ceiling) {
			p.Actions = append(p.Actions, fmt.Sprintf("every transport is held to about %s: the network itself is capped, so staying put", mbit(ceiling)))
		} else {
			p.LeaveActive = true
			p.Actions = append(p.Actions, fmt.Sprintf("%s is held to about %s: trying a transport the speed limit may not catch", e.active, mbit(ceiling)))
		}
	}
	if conf[ThreatWorsening] >= 0.5 {
		p.EarlyStandby = true
		p.Actions = append(p.Actions, "checking the next transport early: this one is slowly getting worse")
	}
	if e.shape != nil {
		sh, st, _ := e.Shape()
		p.Posture, p.Shape = PostureEvolve, &sh
		trials := st.Survived + st.Failed
		p.Actions = append(p.Actions, fmt.Sprintf("evolving the traffic shape against traffic classification: trying %s (it survived %.0f of %.0f trials here)", sh, st.Survived, trials))
	}
	if conf[ThreatUDPBlock] >= 0.6 {
		p.Actions = append(p.Actions, "skipping UDP transports and using TLS on port 443")
	} else if conf[ThreatVPNProtocol] >= 0.6 {
		p.Actions = append(p.Actions, "disguising the VPN as web traffic")
	}
	if conf[ThreatPortBlock] >= 0.6 {
		p.Actions = append(p.Actions, "using a spare port")
	}
	if conf[ThreatDeepInspect] >= 0.6 {
		p.Actions = append(p.Actions, "preferring padded TLS, which hides packet sizes, against traffic inspection")
	}
	if conf[ThreatServerBlocked] >= 0.6 {
		p.Actions = append(p.Actions, "keeping the kill switch on and retrying every transport with backoff")
	}
	return p
}
