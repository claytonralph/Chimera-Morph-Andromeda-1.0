// SPDX-License-Identifier: Apache-2.0

// Package autopilot is the decision layer of Chimera Autopilot: it watches the
// live tunnel and decides, tick by tick, which transport ("rung") to use and
// when to move. Chimera Intelligence (package intelligence) supplies the
// reading of the adversary and the countermeasures; this package supplies the
// health signal and the mechanics: probation for a new transport, failure
// thresholds, exponential backoff, trials of a cheaper transport after a
// stable period (and an immediate return if the trial fails), proactive
// rotation to a fresh connection before a learned kill timer fires, leaving a
// throttled transport, and a per-network memory of what Intelligence learned.
//
// It is pure: no network, no processes, no clock of its own. The caller feeds
// it one observation per tick and carries out the decision it returns, so
// every behaviour is reproducible in tests with a fake clock.
package autopilot

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/intelligence"
)

// Rung names, in default ladder order (cheapest first).
const (
	RungDirect    = "direct"
	RungQUIC      = "quic"
	RungHTTP3     = "http3"
	RungTLS       = "tls"
	RungMultipath = "multipath"
)

// LadderOrder is the default preference order (index 0 is cheapest).
var LadderOrder = []string{RungDirect, RungQUIC, RungHTTP3, RungTLS, RungMultipath}

// Probe is one round-trip probe result since the previous observation.
type Probe struct {
	RTT  time.Duration
	Lost bool
}

// Observation is one look at the live session.
type Observation struct {
	Now time.Time
	// LastHandshake is the newest authenticated handshake with the server
	// (zero if none since the session started).
	LastHandshake time.Time
	// Received is a cumulative count of authenticated data received from the
	// server through the tunnel (the caller probes the server every tick, so
	// it keeps moving while the tunnel works in both directions).
	Received uint64
	// TransportUp is false when the active carrier reports it has no
	// connection (always true for direct UDP).
	TransportUp bool
	// Probes are the round-trip probes completed since the last observation.
	Probes []Probe
	// CarrierError is the active carrier's latest local error, if any.
	CarrierError string
	// NetworkDown: the device has no default route (its own network is
	// gone). Nothing is learned from failures while it lasts.
	NetworkDown bool
	// Standby holds background connection checks completed since the last
	// observation.
	Standby []CarrierCheck
	// Diagnosis is the result of an active check requested by a Decision.
	Diagnosis *intelligence.Diagnosis
	// RxBytes and TxBytes are cumulative tunnel bytes from and to the server
	// (both zero when the caller cannot read them).
	RxBytes, TxBytes uint64
}

// CarrierCheck is the outcome of opening one carrier connection without
// putting the tunnel on it (a race entrant or a standby check).
type CarrierCheck struct {
	Rung      string
	Connected bool
	Err       string
}

// Config holds the tuning. Zero values take defaults.
type Config struct {
	Probation       time.Duration // carriers: time to carry traffic after activation
	DirectProbation time.Duration // direct UDP: longer, so mobility can try spare ports
	FailThreshold   int           // consecutive unhealthy ticks before an established rung is cut
	RxWindow        time.Duration // silence allowed before a tick counts as unhealthy
	HandshakeMaxAge time.Duration
	BackoffBase     time.Duration
	BackoffMax      time.Duration
	PreferredRetry  time.Duration // stable time before trying a cheaper transport
	StableRemember  time.Duration // stable time before the network memory is saved
	QualityDwell    time.Duration // healthy time before leaving a throttled transport
	QualityBackoff  time.Duration // how long a throttled transport sits out
	SpareProbation  time.Duration // direct UDP on a spare port: time to carry traffic
	// DirectEndpoints is how many server ports direct UDP can use (the main
	// one plus spares). Before giving up on direct UDP, Autopilot tries each.
	DirectEndpoints int
	// RaceCandidates is how many carriers are raced at once.
	RaceCandidates int
	// StandbyMin/StandbyMax bound the random interval between background
	// checks of the next-best transport while healthy.
	StandbyMin, StandbyMax time.Duration
	// HedgeAfter: direct UDP that stays completely silent this long after
	// starting is raced against the carriers instead of being waited for.
	HedgeAfter time.Duration
	// QuietLimit: silence that counts as a cut on a direct path that was
	// losing almost nothing.
	QuietLimit time.Duration
	// DirectTrial is how long a trial of direct UDP may interrupt a working
	// carrier.
	DirectTrial time.Duration
	// TimerCheckAfter is how long a kill-timer rotation runs before one
	// rotation is skipped on purpose to check the timer is still real.
	TimerCheckAfter time.Duration
	// Rand returns values in [0,1). Timings are randomised with it so that
	// Chimera's own behaviour forms no regular pattern. Nil: math/rand/v2.
	Rand func() float64
}

// Defaults returns the tuning used by the app.
func Defaults() Config {
	return Config{
		Probation: 25 * time.Second, DirectProbation: 20 * time.Second, SpareProbation: 8 * time.Second, FailThreshold: 3,
		RxWindow: 12 * time.Second, HandshakeMaxAge: 200 * time.Second,
		BackoffBase: 2 * time.Minute, BackoffMax: 30 * time.Minute,
		PreferredRetry: 10 * time.Minute, StableRemember: 20 * time.Second,
		QualityDwell: 30 * time.Second, QualityBackoff: 5 * time.Minute,
		RaceCandidates: 3, StandbyMin: 3 * time.Minute, StandbyMax: 7 * time.Minute,
		TimerCheckAfter: 5 * time.Minute,
		HedgeAfter:      4 * time.Second, QuietLimit: 7 * time.Second, DirectTrial: 8 * time.Second,
	}
}

func (c Config) withDefaults() Config {
	d := Defaults()
	set := func(v *time.Duration, def time.Duration) {
		if *v <= 0 {
			*v = def
		}
	}
	set(&c.Probation, d.Probation)
	set(&c.DirectProbation, d.DirectProbation)
	set(&c.RxWindow, d.RxWindow)
	set(&c.HandshakeMaxAge, d.HandshakeMaxAge)
	set(&c.BackoffBase, d.BackoffBase)
	set(&c.BackoffMax, d.BackoffMax)
	set(&c.PreferredRetry, d.PreferredRetry)
	set(&c.StableRemember, d.StableRemember)
	set(&c.QualityDwell, d.QualityDwell)
	set(&c.QualityBackoff, d.QualityBackoff)
	set(&c.SpareProbation, d.SpareProbation)
	if c.DirectEndpoints <= 0 {
		c.DirectEndpoints = 1
	}
	if c.RaceCandidates <= 0 {
		c.RaceCandidates = d.RaceCandidates
	}
	set(&c.StandbyMin, d.StandbyMin)
	set(&c.StandbyMax, d.StandbyMax)
	if c.StandbyMax < c.StandbyMin {
		c.StandbyMax = c.StandbyMin
	}
	set(&c.TimerCheckAfter, d.TimerCheckAfter)
	set(&c.HedgeAfter, d.HedgeAfter)
	set(&c.QuietLimit, d.QuietLimit)
	set(&c.DirectTrial, d.DirectTrial)
	if c.Rand == nil {
		c.Rand = rand.Float64
	}
	if c.FailThreshold <= 0 {
		c.FailThreshold = d.FailThreshold
	}
	return c
}

// Decision tells the caller what to do after an observation.
type Decision struct {
	Switch bool   // activate rung To
	To     string // rung name
	Rotate bool   // To is the active rung: move it to a fresh connection
	// Race: open all these carriers at once (To is the first) and put the
	// tunnel on the first that connects; report with RaceResult.
	Race []string
	// WithDirect: direct UDP takes part in the race. The tunnel stays on it,
	// moved to the server's next direct port, and it wins if it carries
	// anything before a carrier is chosen.
	WithDirect bool
	// Standby: open this carrier's connection in the background, without the
	// tunnel, and report the outcome in Observation.Standby.
	Standby string
	// Diagnose: run the active checks and report Observation.Diagnosis.
	Diagnose bool
	Reason   string
}

// RungState is a diagnostic snapshot of one rung.
type RungState struct {
	Name         string     `json:"name"`
	Active       bool       `json:"active"`
	Failures     int        `json:"failures"`
	BackoffUntil *time.Time `json:"backoff_until,omitempty"`
	Score        float64    `json:"score"`
}

// Status is the explainable state of the autopilot.
type Status struct {
	Active      string                    `json:"active"`
	Healthy     bool                      `json:"healthy"`
	Threat      int                       `json:"threat"`     // 0 none .. 4 severe
	Assessment  string                    `json:"assessment"` // plain-language reading of the network
	Hypotheses  []intelligence.Hypothesis `json:"hypotheses"`
	Actions     []string                  `json:"actions"`
	Posture     string                    `json:"posture"`
	RotateEvery time.Duration             `json:"rotate_every"`
	Probes      int                       `json:"probes"`     // probes in the live quality window
	ProbeLoss   float64                   `json:"probe_loss"` // share of them lost
	ProbeRTT    time.Duration             `json:"probe_rtt"`  // median round trip
	LastReason  string                    `json:"last_reason,omitempty"`
	Switches    int                       `json:"switches"`
	Remembered  string                    `json:"remembered,omitempty"` // rung memory chose to start on
	Rungs       []RungState               `json:"rungs"`
	RateKbps    float64                   `json:"rate_kbps"`       // latest download rate on the active transport
	Shape       *intelligence.Shape       `json:"shape,omitempty"` // the Morph shape in use while evolving
}

// postureHold is how long the diversity posture outlasts the evidence.
const postureHold = 5 * time.Minute

// Memory remembers, per network, what Intelligence learned there.
// Implementations store only opaque network keys and bounded data.
type Memory interface {
	Recall(network string) ([]byte, bool)
	Remember(network string, model []byte)
}

type rungState struct {
	failures     int
	backoffUntil time.Time
}

// Brain is not safe for concurrent use; one loop owns it.
type Brain struct {
	// serverTCP is the latest plain TCP check of the server's TLS port.
	serverTCP string
	cfg       Config
	names     []string
	mem       Memory
	netKey    string
	intel     *intelligence.Engine

	rungs map[string]*rungState
	cur   string

	// current activation
	activatedAt time.Time
	established bool
	firstRxAt   time.Time // first traffic on this connection
	lastRxAt    time.Time
	lastRx      uint64
	awaitBase   bool
	bad         int
	healthy     bool
	rotating    bool      // the current activation is a rotation
	stableSince time.Time // established on this rung (kept across rotations)
	waiting     bool      // every rung is cooling down
	trial       bool      // trying a cheaper or unthrottled rung; returnTo if it fails
	returnTo    string
	savedAt     time.Time
	// throughput accounting
	bytesAt          time.Time
	rxBytes, txBytes uint64
	earlyStandbyAt   time.Time
	switches         int
	lastReason       string
	remembered       string
	alertUntil       time.Time // keep the diversity posture at least until then
	// randomised timers and self-checks
	rotateIn      time.Duration // this connection's rotation interval (jittered)
	rotationSince time.Time     // when the current run of rotations began
	checkGap      time.Duration // rotation time before the next kill-timer check
	timerCheck    bool          // a rotation is being skipped to test the timer
	timerDeadline time.Time     // surviving past this disproves the timer
	retryIn       time.Duration // jittered PreferredRetry for this stable period
	nextStandby   time.Time
	offline       bool
	nextDiag      time.Time // while waiting: when to re-run the active checks
	spareTries    int       // spare ports tried in the current direct failure episode
	onSpare       bool      // direct UDP works only because Autopilot moved to a spare port
	spareAttempt  bool      // the current activation is a spare-port attempt
	assessment    intelligence.Assessment
	plan          intelligence.Plan
	pendingRotate bool
	// racing direct UDP against the carriers
	hedged  bool // done since direct UDP last worked
	hedging bool // a race with direct UDP is under way
	clean   bool // the active path was losing almost nothing when last healthy
	// trials of a cheaper transport
	trialWant    string // carrier being checked in the background first
	trialReady   string // carrier whose check succeeded
	directTrials int
	episode      episode
	proven       map[string]bool // transports that kept working here this session
	worked       map[string]bool // transports that carried traffic on this network this session
}

// New builds a brain for the given rungs (any order; they are sorted into
// ladder order, unknown names last). mem and network may be empty.
func New(rungs []string, cfg Config, mem Memory, network string) (*Brain, error) {
	if len(rungs) == 0 {
		return nil, fmt.Errorf("autopilot needs at least one rung")
	}
	seen := map[string]bool{}
	var names []string
	for _, r := range rungs {
		r = strings.ToLower(strings.TrimSpace(r))
		if r == "" || seen[r] {
			return nil, fmt.Errorf("autopilot rung %q empty or repeated", r)
		}
		seen[r] = true
		names = append(names, r)
	}
	rank := func(n string) int {
		for i, l := range LadderOrder {
			if l == n {
				return i
			}
		}
		return len(LadderOrder)
	}
	for i := 1; i < len(names); i++ { // insertion sort keeps it stable and dependency-free
		for j := i; j > 0 && rank(names[j]) < rank(names[j-1]); j-- {
			names[j], names[j-1] = names[j-1], names[j]
		}
	}
	b := &Brain{cfg: cfg.withDefaults(), names: names}
	b.enter(mem, network)
	return b, nil
}

// Rungs returns the ladder in preference order.
func (b *Brain) Rungs() []string { return append([]string(nil), b.names...) }

// jitter spreads d by ±spread (0.2 = ±20%).
func (b *Brain) jitter(d time.Duration, spread float64) time.Duration {
	return time.Duration(float64(d) * (1 - spread + 2*spread*b.cfg.Rand()))
}

func (b *Brain) refresh() {
	b.assessment = b.intel.Assess()
	b.plan = b.intel.Plan(b.assessment)
}

func (b *Brain) rank(n string) int {
	for i, r := range b.names {
		if r == n {
			return i
		}
	}
	return len(b.names)
}

// serverAnswers ends the TLS cool-down when the server's TLS port accepts
// TCP connections again after it refused them or did not answer: the
// failures behind that cool-down were the server being away (a restart, a
// reboot), not the network blocking TLS, and the check tests exactly TLS's
// path. UDP transports keep their cool-downs: a network can block them
// whether or not the server is up.
func (b *Brain) serverAnswers(now time.Time, tcp string) {
	prev := b.serverTCP
	if tcp != "" {
		b.serverTCP = tcp
	}
	if tcp != "open" || prev == "" || prev == "open" {
		return
	}
	if rs := b.rungs[RungTLS]; rs != nil && now.Before(rs.backoffUntil) {
		rs.backoffUntil, rs.failures = time.Time{}, 0
		b.lastReason = "the server's TLS port answers again: tls may be tried now"
	}
}

func (b *Brain) eligible(n string, now time.Time) bool {
	rs := b.rungs[n]
	return rs != nil && !now.Before(rs.backoffUntil)
}

// Start picks the first rung from Intelligence's plan: on a network it
// remembers, the transport that worked there; otherwise the cheapest.
func (b *Brain) Start(now time.Time) Decision {
	to := b.plan.Order[0]
	reason := "start with " + to
	if to != b.names[0] {
		b.remembered = to
		reason = "Intelligence remembers this network: starting on " + to
	}
	return b.switchTo(to, reason, false)
}

func (b *Brain) switchTo(to, reason string, rotate bool) Decision {
	b.trialWant, b.trialReady = "", ""
	if to != b.cur {
		b.switches++
		b.stableSince = time.Time{}
		b.onSpare, b.spareTries = false, 0
	}
	b.cur = to
	b.lastReason = reason
	b.pendingRotate = rotate
	return Decision{Switch: true, To: to, Rotate: rotate, Reason: reason}
}

// Activated must be called once the chosen rung is running (or has been
// moved to a fresh connection); its probation starts now.
func (b *Brain) Activated(now time.Time) {
	b.activatedAt = now
	b.rotateIn = 0
	b.bad = 0
	b.waiting = false
	b.rotating = b.pendingRotate
	b.pendingRotate = false
	if b.rotating && b.established {
		// Same transport, fresh connection: the session stays established
		// and healthy as long as the new connection carries traffic within
		// the usual window. Its lifetime is measured from now.
		b.firstRxAt = now
		b.intel.Rotated(b.cur)
		return
	}
	b.spareAttempt = b.rotating // a rotation of a broken connection is a spare-port attempt
	b.established = false
	b.firstRxAt, b.lastRxAt = time.Time{}, time.Time{}
	b.awaitBase = true
	b.intel.Activated(b.cur)
}

// ActivationFailed records that the chosen rung could not even start (for
// example a carrier failed synchronously). It returns the next choice.
func (b *Brain) ActivationFailed(now time.Time) Decision {
	b.intel.NeverConnected(b.cur)
	return b.fail(now, b.cur+" could not start")
}

func (b *Brain) probation() time.Duration {
	if b.spareAttempt {
		return b.cfg.SpareProbation
	}
	if b.cur == RungDirect {
		if b.trial {
			return b.cfg.DirectTrial
		}
		return b.cfg.DirectProbation
	}
	return b.cfg.Probation
}

// Observe feeds one look at the session and returns what to do.
func (b *Brain) Observe(o Observation) Decision {
	now := o.Now
	for _, c := range o.Standby {
		if c.Connected {
			b.intel.CarrierReachable(c.Rung)
		} else {
			b.intel.CarrierUnreachable(c.Rung, c.Err)
		}
		if c.Rung == b.trialWant {
			b.trialWant = ""
			if c.Connected {
				b.trialReady = c.Rung
			} else {
				b.cool(c.Rung, now)
			}
		}
	}
	if o.Diagnosis != nil {
		b.intel.Diagnosed(*o.Diagnosis)
		b.diagnosed(now, *o.Diagnosis)
		b.serverAnswers(now, o.Diagnosis.ServerTCP)
	}
	if o.NetworkDown {
		if !b.offline {
			b.offline = true
			b.intel.Diagnosed(intelligence.Diagnosis{LocalNetwork: false})
			b.lastReason = "this device's own network is down: waiting, nothing is held against any transport"
		}
		b.healthy = false
		b.refresh()
		return Decision{}
	}
	if b.offline {
		b.offline = false
		b.intel.Diagnosed(intelligence.Diagnosis{LocalNetwork: true})
		b.refresh()
		// The old connection died with the network; start it afresh.
		b.established, b.hedged = false, false
		return b.switchTo(b.cur, "network is back: reconnecting "+b.cur, false)
	}
	if b.awaitBase {
		// The first look after an activation only sets the baseline: data
		// counted before the switch must not vouch for the new rung.
		b.awaitBase, b.lastRx = false, o.Received
	} else if o.Received != b.lastRx {
		if o.Received > b.lastRx {
			b.lastRxAt = now
			if b.firstRxAt.IsZero() {
				b.firstRxAt = now
			}
		}
		b.lastRx = o.Received
	}
	fresh := !o.LastHandshake.IsZero() && now.Sub(o.LastHandshake) <= b.cfg.HandshakeMaxAge
	receiving := !b.lastRxAt.IsZero() && now.Sub(b.lastRxAt) <= b.cfg.RxWindow
	b.healthy = o.TransportUp && fresh && receiving && !(b.established && b.cut(now))

	b.intel.CarrierError(b.cur, o.CarrierError)
	if b.established {
		for _, p := range o.Probes {
			b.intel.Probe(b.cur, p.RTT, p.Lost)
		}
	}
	b.throughput(o)
	if b.cur == RungDirect {
		// Only a move Autopilot made because the main port failed counts as
		// a port block; mobility also moves on heavy loss.
		b.intel.DirectOnSpare(b.onSpare && b.healthy)
	}

	if b.healthy {
		b.bad = 0
		if !b.established {
			b.established, b.hedged = true, false
			b.settle(now)
			b.worked[b.cur] = true
			b.intel.Established(b.cur)
			b.rungs[b.cur].failures, b.rungs[b.cur].backoffUntil = 0, time.Time{}
			if b.spareAttempt {
				b.onSpare, b.spareAttempt = true, false
			}
			b.spareTries = 0
			if b.stableSince.IsZero() || !b.rotating {
				b.stableSince = now
				b.retryIn = b.jitter(b.cfg.PreferredRetry, 0.2)
				b.nextStandby = now.Add(b.cfg.StandbyMin + time.Duration(b.cfg.Rand()*float64(b.cfg.StandbyMax-b.cfg.StandbyMin)))
			}
			if b.trial {
				b.trial, b.returnTo = false, ""
			}
		}
		if n, loss, _ := b.intel.Quality(b.cur); n > 0 && now.Sub(b.lastRxAt) < 4*time.Second {
			b.clean = n >= 8 && loss <= 0.07
		}
		b.refresh()
		if b.intel.ShapeTick(now, b.assessment, b.cfg.Rand) {
			b.refresh()
		}
		if !b.proven[b.cur] && now.Sub(b.stableSince) >= b.cfg.StableRemember {
			b.proven[b.cur] = true
			b.intel.Proven(b.cur)
			b.refresh()
		}
		// The memory is saved once the connection has been stable for a
		// while, then every few minutes, as throughput peaks and traffic
		// shapes are learned during the session.
		if b.mem != nil && b.netKey != "" && now.Sub(b.stableSince) >= b.cfg.StableRemember &&
			(b.savedAt.IsZero() || now.Sub(b.savedAt) >= rememberEvery) {
			b.remember()
			b.savedAt = now
		}
		return b.whenHealthy(now)
	}

	b.refresh()
	if b.waiting {
		if next := b.next(now, ""); next != "" {
			d := b.choose(now, "", "a cooled-down transport is due")
			d.Diagnose = true
			return d
		}
		if now.After(b.nextDiag) {
			// Nothing to try yet: keep the reading current (a server that
			// went fully unreachable, a network that came back).
			b.nextDiag = now.Add(b.jitter(b.diagEvery(), 0.3))
			return Decision{Diagnose: true}
		}
		return Decision{}
	}
	if b.established {
		b.bad++
		if b.bad >= b.cfg.FailThreshold || b.cut(now) {
			life := time.Duration(0)
			if !b.firstRxAt.IsZero() && b.lastRxAt.After(b.firstRxAt) {
				life = b.lastRxAt.Sub(b.firstRxAt)
			}
			b.beginEpisode()
			b.intel.Died(b.cur, life)
			b.failed(b.cur)
			b.established = false
			return b.fail(now, fmt.Sprintf("%s stopped carrying traffic after %s", b.cur, life.Round(time.Second)))
		}
		return Decision{}
	}
	if b.cur == RungDirect && b.canHedge(now) && b.lastRxAt.IsZero() {
		// Nothing at all has come back. Rather than waiting out the whole
		// probation, put the carriers in play while direct UDP keeps trying.
		wait := b.cfg.HedgeAfter
		if !o.LastHandshake.IsZero() && !o.LastHandshake.Before(b.activatedAt) {
			wait *= 2 // the server answered: data may only be slow
		}
		if now.Sub(b.activatedAt) >= wait {
			return b.hedge(now, fmt.Sprintf("direct has been silent for %s", now.Sub(b.activatedAt).Round(time.Second)))
		}
	}
	if now.Sub(b.activatedAt) >= b.probation() {
		b.intel.NeverConnected(b.cur)
		b.failed(b.cur)
		return b.fail(now, fmt.Sprintf("%s carried no traffic within %s", b.cur, b.probation()))
	}
	return Decision{}
}

// rememberEvery is how often a stable session saves what it learned.
const rememberEvery = 5 * time.Minute

// throughput feeds the bytes moved since the last observation to
// Intelligence, for the transport that carried them.
func (b *Brain) throughput(o Observation) {
	if o.RxBytes == 0 && o.TxBytes == 0 {
		return
	}
	prevAt, prevRx, prevTx := b.bytesAt, b.rxBytes, b.txBytes
	b.bytesAt, b.rxBytes, b.txBytes = o.Now, o.RxBytes, o.TxBytes
	if prevAt.IsZero() || o.RxBytes < prevRx || o.TxBytes < prevTx || !b.established {
		return // first look, a counter reset, or nothing established to credit
	}
	b.intel.Throughput(b.cur, o.RxBytes-prevRx, o.TxBytes-prevTx, o.Now.Sub(prevAt))
}

func (b *Brain) remember() {
	m := b.intel.Model()
	if b.episode.open {
		m = b.episode.before // unresolved: what is failing now may not be this network's doing
	}
	if raw, err := json.Marshal(m); err == nil {
		b.mem.Remember(b.netKey, raw)
	}
}

func (b *Brain) whenHealthy(now time.Time) Decision {
	if b.timerCheck && b.lastRxAt.After(b.timerDeadline) {
		// The connection outlived the supposed cut-off by a wide margin.
		b.timerCheck = false
		b.intel.TimerDisproved()
		b.refresh()
		b.rotationSince = time.Time{}
		b.checkGap = b.cfg.TimerCheckAfter
		b.lastReason = "a connection outlived the supposed cut-off: the kill timer was coincidence, rotation stopped"
	}
	if p := b.plan.RotateEvery; p > 0 && !b.timerCheck {
		if b.rotationSince.IsZero() {
			b.rotationSince = now
		}
		if b.rotateIn == 0 {
			b.rotateIn = b.jitter(p, 0.2) // no fixed rhythm for a censor to spot
		}
		if now.Sub(b.activatedAt) >= b.rotateIn {
			if now.Sub(b.rotationSince) >= b.jitter(b.checkGap, 0.3) {
				// Self-check: skip this rotation and see whether the
				// connection really gets cut.
				timer := time.Duration(float64(p) / 0.7)
				b.timerCheck = true
				// Measured lifetimes run short of the real cut-off (traffic is
				// seen in 2 s ticks), so the deadline leaves a wide margin and
				// only traffic received after it disproves the timer.
				margin := timer
				if margin < 20*time.Second {
					margin = 20 * time.Second
				}
				b.timerDeadline = b.activatedAt.Add(timer + margin)
				b.rotationSince = now
				b.checkGap *= 2
				b.lastReason = fmt.Sprintf("checking whether the network still cuts connections after about %s (skipping one rotation)", timer.Round(time.Second))
				return Decision{Reason: b.lastReason}
			}
			return b.switchTo(b.cur, fmt.Sprintf("moving %s to a fresh connection before the network's cut-off", b.cur), true)
		}
	} else if p == 0 {
		b.rotationSince = time.Time{}
	}
	if b.plan.LeaveActive && now.Sub(b.stableSince) >= b.cfg.QualityDwell {
		// Record the degradation first so the choice of the next transport
		// already knows about it (two degraded UDP transports: go to TCP).
		b.intel.Degraded(b.cur)
		b.refresh()
		if now.Sub(b.lastRxAt) > b.cfg.QuietLimit {
			// Not slow but silent: do not bet on one transport.
			b.rungs[b.cur].backoffUntil = now.Add(b.cfg.QualityBackoff)
			b.established = false
			d := b.choose(now, b.cur, b.cur+" has gone silent")
			d.Diagnose = true
			return d
		}
		if next := b.next(now, b.cur); next != "" {
			rs := b.rungs[b.cur]
			rs.backoffUntil = now.Add(b.cfg.QualityBackoff)
			b.trial, b.returnTo = true, b.cur
			return b.switchTo(next, fmt.Sprintf("%s is degraded (throttling suspected): trying %s", b.cur, next), false)
		}
	}
	if n := b.trialReady; n != "" {
		b.trialReady = ""
		if b.eligible(n, now) && b.rank(n) < b.rank(b.cur) {
			b.trial, b.returnTo = true, b.cur
			b.stableSince = now
			return b.switchTo(n, n+" connects again and is cheaper: trying it", false)
		}
	}
	if b.retryIn > 0 && now.Sub(b.stableSince) >= b.retryIn {
		// Exploration: a cheaper transport that is not cooling down gets a
		// trial even if it failed earlier, because blocks get lifted. Which
		// one is drawn from what Intelligence knows (Thompson sampling).
		for _, n := range b.intel.SampleOrder(b.plan, b.cfg.Rand) {
			if b.rank(n) >= b.rank(b.cur) {
				continue
			}
			if !b.eligible(n, now) {
				continue
			}
			b.stableSince = now // one trial per stable period
			reason := fmt.Sprintf("stable on %s for %s: checking whether %s works again", b.cur, b.retryIn.Round(time.Second), n)
			if n != RungDirect {
				// Open its connection in the background first, so a carrier
				// that is still blocked costs the user nothing.
				b.trialWant = n
				return Decision{Standby: n, Reason: reason}
			}
			// Direct UDP is the tunnel itself and has to be tried in place:
			// briefly, one port at a time, main and spare in turn.
			b.trial, b.returnTo = true, b.cur
			b.established = false
			spare := b.directTrials%2 == 1 && b.cfg.DirectEndpoints > 1
			b.directTrials++
			return b.switchTo(n, reason, spare)
		}
	}
	early := b.plan.EarlyStandby && !now.Before(b.earlyStandbyAt)
	if early || (!b.nextStandby.IsZero() && !now.Before(b.nextStandby)) {
		// Warm standby: quietly check that the next-best carrier still
		// connects, so a failover already knows where to go. A transport
		// that is slowly getting worse has it checked early.
		b.nextStandby = now.Add(b.cfg.StandbyMin + time.Duration(b.cfg.Rand()*float64(b.cfg.StandbyMax-b.cfg.StandbyMin)))
		if early {
			b.earlyStandbyAt = now.Add(2 * time.Minute)
		}
		for _, n := range b.intel.SampleOrder(b.plan, b.cfg.Rand) {
			if n != b.cur && n != RungDirect && b.eligible(n, now) {
				reason := "warm standby: checking that " + n + " still connects"
				if early {
					reason = "checking early that " + n + " still connects: " + b.cur + " is slowly getting worse"
				}
				return Decision{Standby: n, Reason: reason}
			}
		}
	}
	return Decision{}
}

// next returns the most promising eligible rung other than skip.
func (b *Brain) next(now time.Time, skip string) string {
	for _, n := range b.plan.Order {
		if n != skip && b.eligible(n, now) {
			return n
		}
	}
	return ""
}

func (b *Brain) fail(now time.Time, reason string) Decision {
	if b.cur == RungDirect && b.cfg.DirectEndpoints > 1 && b.canHedge(now) {
		return b.hedge(now, reason)
	}
	if b.cur == RungDirect && !b.trial && b.spareTries < b.cfg.DirectEndpoints-1 {
		// Port hopping: try the next server port before leaving direct UDP.
		b.spareTries++
		b.established = false
		return b.switchTo(RungDirect, fmt.Sprintf("%s; trying spare port %d of %d", reason, b.spareTries, b.cfg.DirectEndpoints-1), true)
	}
	b.spareTries = 0
	if b.timerCheck {
		// Cut during the check: the timer is real (its lifetime was just
		// recorded); rotation resumes and the next check comes later.
		b.timerCheck = false
		reason += " (the kill timer is confirmed)"
	}
	b.cool(b.cur, now)
	b.refresh()
	if b.trial && b.returnTo != "" && b.returnTo != b.cur {
		back := b.returnTo
		b.trial, b.returnTo = false, ""
		b.rungs[back].backoffUntil = time.Time{}
		d := b.switchTo(back, reason+"; returning to "+back, false)
		d.Diagnose = true
		return d
	}
	b.trial, b.returnTo = false, ""
	d := b.choose(now, b.cur, reason)
	d.Diagnose = true
	return d
}

// choose picks what to activate next: direct UDP alone, or a race between
// the most promising carriers.
func (b *Brain) choose(now time.Time, skip, reason string) Decision {
	var race []string
	for _, n := range b.intel.SampleOrder(b.plan, b.cfg.Rand) {
		if n == skip || !b.eligible(n, now) {
			continue
		}
		if n == RungDirect {
			if len(race) == 0 {
				return b.switchTo(n, reason+"; Intelligence picks direct UDP", false)
			}
			continue // direct cannot be raced: it is the tunnel itself
		}
		race = append(race, n)
		if len(race) == b.cfg.RaceCandidates {
			break
		}
	}
	switch len(race) {
	case 0:
		b.waiting = true
		b.nextDiag = now.Add(b.jitter(b.diagEvery(), 0.3))
		b.lastReason = reason + "; every transport is cooling down, staying on " + b.cur
		return Decision{Reason: b.lastReason}
	case 1:
		return b.switchTo(race[0], reason+"; Intelligence picks "+race[0], false)
	}
	d := b.switchTo(race[0], reason+"; racing "+strings.Join(race, ", "), false)
	d.Race = race
	return d
}

// RaceResult reports a race: which carrier the tunnel was put on (empty if
// none connected) and the outcome of every entrant. Call Activated after it
// when there is a winner.
func (b *Brain) RaceResult(now time.Time, winner string, checks []CarrierCheck) Decision {
	hedging := b.hedging
	b.hedging = false
	if hedging && winner == RungDirect {
		// Carriers that were still connecting prove nothing.
		for _, c := range checks {
			if c.Connected && c.Rung != RungDirect {
				b.intel.CarrierReachable(c.Rung)
			}
		}
		b.pendingRotate = b.cfg.DirectEndpoints > 1 // it answered on the next port
		b.established = false
		b.lastReason = "direct answered during the race"
		b.refresh()
		return Decision{}
	}
	checked := checks
	checks = nil
	for _, c := range checked {
		if c.Rung != RungDirect {
			checks = append(checks, c)
		}
	}
	for _, c := range checks {
		if c.Connected {
			b.intel.CarrierReachable(c.Rung)
			continue
		}
		b.intel.CarrierUnreachable(c.Rung, c.Err)
		b.failed(c.Rung)
		b.cool(c.Rung, now)
	}
	if hedging {
		if !b.episode.failed[RungDirect] {
			b.intel.NeverConnected(RungDirect)
			b.failed(RungDirect)
		}
		if winner == "" {
			return b.fail(now, "neither direct nor any raced carrier carried traffic")
		}
		b.cool(RungDirect, now)
		b.switches++
		b.stableSince = time.Time{}
		b.onSpare, b.spareTries = false, 0
	}
	b.refresh()
	if winner != "" {
		b.cur = winner
		b.lastReason = fmt.Sprintf("race won by %s", winner)
		return Decision{}
	}
	d := b.choose(now, "", "no raced carrier connected")
	d.Diagnose = true
	return d
}

// Status returns the explainable state at now.
func (b *Brain) Status(now time.Time) Status {
	s := Status{Active: b.cur, Healthy: b.healthy, Threat: b.assessment.Threat, Assessment: b.assessment.Summary,
		Hypotheses: b.assessment.Hypotheses, Actions: b.plan.Actions, Posture: b.plan.Posture, RotateEvery: b.plan.RotateEvery,
		LastReason: b.lastReason, Switches: b.switches, Remembered: b.remembered}
	// The shaping posture is sticky: once an adversary has shown itself,
	// diversity stays on for a while instead of flapping with each tick.
	if b.plan.Posture == intelligence.PostureDiversity {
		b.alertUntil = now.Add(postureHold)
	} else if b.plan.Posture == intelligence.PostureEvolve {
		s.Shape = b.plan.Shape
	} else if now.Before(b.alertUntil) {
		s.Posture = intelligence.PostureDiversity
	}
	s.RateKbps = b.intel.Rate(b.cur)
	s.Probes, s.ProbeLoss, s.ProbeRTT = b.intel.Quality(b.cur)
	if s.Hypotheses == nil {
		s.Hypotheses = []intelligence.Hypothesis{}
	}
	if s.Actions == nil {
		s.Actions = []string{}
	}
	if !b.healthy && s.Threat == 0 && b.cur != "" && len(b.assessment.Hypotheses) == 0 {
		s.Assessment = "checking the connection"
	}
	score := map[string]float64{}
	for i, n := range b.plan.Order {
		score[n] = b.plan.Scores[i]
	}
	for _, n := range b.names {
		rs := b.rungs[n]
		st := RungState{Name: n, Active: n == b.cur, Failures: rs.failures, Score: score[n]}
		if now.Before(rs.backoffUntil) {
			t := rs.backoffUntil
			st.BackoffUntil = &t
		}
		s.Rungs = append(s.Rungs, st)
	}
	return s
}
