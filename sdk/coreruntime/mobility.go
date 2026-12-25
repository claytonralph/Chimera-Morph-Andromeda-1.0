// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package coreruntime

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/dataplaneengine/trafficguard"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/devicepolicy"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/mobilityengine"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/mobilityengine/mobilityruntime"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/transportcontrol"
)

// MobilityMode selects exactly one operator-provisioned mobility policy. The
// Mobility Engine treats them as mutually exclusive.
type MobilityMode uint8

const (
	MobilityOff                MobilityMode = iota
	MobilityPortHop                         // CH-F01 scheduled UDP port hopping
	MobilityIPHop                           // CH-F02 scheduled configured-IP hopping
	MobilityFailover                        // CH-F03 automatic endpoint failover
	MobilityVerifiedIPFailover              // CH-F02 verified configured-IP failover
)

// MobilityPolicy is one peer's endpoint mobility configuration. Candidates are
// operator-provisioned server endpoints; Chimera never discovers endpoints.
type MobilityPolicy struct {
	Peer       contracts.PeerID
	Allowed    []netip.Prefix
	Home       netip.AddrPort
	Candidates []netip.AddrPort
	Mode       MobilityMode
	// Interval for MobilityPortHop/MobilityIPHop: 30s..1h.
	Interval time.Duration
	// ConfirmWindow is how long a moved endpoint has to produce a fresh
	// authenticated handshake before Chimera rolls back. Zero selects 15s.
	ConfirmWindow time.Duration
	// StaleAfter marks the path unhealthy when the latest authenticated
	// handshake is older than this. Zero selects 135s.
	StaleAfter time.Duration
	Entropy    io.Reader
}

// HandshakeSource returns the latest authenticated handshake time for the
// policy's peer in generation g. It is read-only backend evidence.
type HandshakeSource func(ctx context.Context, g contracts.Generation) (time.Time, error)

// MobilityStatus is a redacted controller snapshot.
type MobilityStatus struct {
	Current             netip.AddrPort
	State               string // devicepolicy.Mobility* or "" when idle
	Switches, Rollbacks uint64
	Confirmed, Failures uint64
	LastResult          string
}

type pendingMove struct {
	previous netip.AddrPort
	started  time.Time
	index    int
	rxStart  uint64
	rxKnown  bool
}

// ReceiveCounter returns the backend's authenticated receive byte counter for
// the policy's peer. Backends count only authenticated packets, so growth
// after a move proves the new endpoint carries the session even before the
// next handshake (a roaming session keeps its keys).
type ReceiveCounter func(ctx context.Context, g contracts.Generation) (uint64, error)

// MobilityController executes Chimera mobility through contracts.PeerManager.
// It owns scheduling, admission, selection, confirmation and rollback; the
// backend only applies a PeerSpec endpoint change it is asked to make.
type MobilityController struct {
	mu         sync.Mutex
	peers      contracts.PeerManager
	generation contracts.Generation
	handshakes HandshakeSource
	receive    ReceiveCounter
	policy     MobilityPolicy
	pool       []string
	current    netip.AddrPort
	selected   int
	lastSwitch time.Time
	nextTick   time.Time
	staleTicks uint32
	pending    *pendingMove
	sched      mobilityruntime.SchedulerState
	errors     trafficguard.SendErrorLogLimiter
	status     MobilityStatus
	logf       func(string, ...any)
}

var errMobility = errors.New("chimera mobility policy rejected")

// ValidateMobilityPolicy applies the Mobility Engine admission rules to p
// without a backend, so hosts can refuse a profile before creating a device.
func ValidateMobilityPolicy(p MobilityPolicy) error {
	_, _, _, err := admitMobility(p)
	return err
}

// NewMobilityController validates p with the Mobility Engine admission rules
// and requires a backend that advertises CapabilityPeers.
func NewMobilityController(b contracts.Backend, g contracts.Generation, p MobilityPolicy, hs HandshakeSource, logf func(string, ...any)) (*MobilityController, error) {
	if err := contracts.CheckCapabilities(b, contracts.CapabilityPeers); err != nil {
		return nil, err
	}
	pm, _ := b.(contracts.PeerManager)
	if g == 0 || hs == nil {
		return nil, errMobility
	}
	p, pool, home, err := admitMobility(p)
	if err != nil {
		return nil, err
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	m := &MobilityController{peers: pm, generation: g, handshakes: hs, policy: p, pool: pool,
		current: p.Home, selected: home, logf: logf}
	m.status.Current = p.Home
	return m, nil
}

// admitMobility normalises p and returns its candidate pool and home index.
func admitMobility(p MobilityPolicy) (MobilityPolicy, []string, int, error) {
	if p.Peer == "" || len(p.Allowed) == 0 || !p.Home.IsValid() {
		return p, nil, 0, errMobility
	}
	pool := make([]string, 0, len(p.Candidates))
	home := -1
	for i, c := range p.Candidates {
		if !c.IsValid() || slices.Contains(pool, c.String()) {
			return p, nil, 0, errMobility
		}
		if c == p.Home {
			home = i
		}
		pool = append(pool, c.String())
	}
	if home < 0 {
		return p, nil, 0, errors.New("mobility candidates must include the home endpoint")
	}
	if err := mobilityengine.ValidateEndpointSelectionIndex(home, len(pool)); err != nil {
		return p, nil, 0, err
	}
	if p.ConfirmWindow == 0 {
		p.ConfirmWindow = 15 * time.Second
	}
	if p.StaleAfter == 0 {
		p.StaleAfter = 135 * time.Second
	}
	if p.ConfirmWindow < time.Second || p.StaleAfter < p.ConfirmWindow {
		return p, nil, 0, errMobility
	}
	if err := validateMobilityMode(p, pool); err != nil {
		return p, nil, 0, err
	}
	return p, pool, home, nil
}

func validateMobilityMode(p MobilityPolicy, pool []string) error {
	home := p.Home.String()
	var port, ip time.Duration
	switch p.Mode {
	case MobilityOff:
		return nil
	case MobilityPortHop:
		port = p.Interval
		if port == 0 {
			return errMobility
		}
	case MobilityIPHop:
		ip = p.Interval
		if ip == 0 {
			return errMobility
		}
	case MobilityFailover, MobilityVerifiedIPFailover:
		if p.Interval != 0 {
			return errMobility
		}
	default:
		return errMobility
	}
	if err := mobilityengine.ValidatePortSchedule(mobilityengine.PortSchedule{Interval: port, Current: home, Candidates: pool, IPHopInterval: ip}); err != nil {
		return err
	}
	if err := mobilityengine.ValidateIPSchedule(mobilityengine.IPSchedule{Interval: ip, Current: home, Candidates: pool, HopInterval: port}); err != nil {
		return err
	}
	if err := mobilityengine.ValidateEndpointFailover(mobilityengine.EndpointFailover{Enable: p.Mode == MobilityFailover, CandidateCount: len(pool), HopInterval: port, IPHopInterval: ip, VerifiedIP: p.Mode == MobilityVerifiedIPFailover}); err != nil {
		return err
	}
	return mobilityengine.ValidateVerifiedIPFailover(mobilityengine.VerifiedIPFailover{Enable: p.Mode == MobilityVerifiedIPFailover, Current: home, Candidates: pool, Failover: p.Mode == MobilityFailover, HopInterval: port, IPHopInterval: ip})
}

// SetReceiveCounter adds authenticated receive evidence for confirming moves.
func (m *MobilityController) SetReceiveCounter(rc ReceiveCounter) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.receive = rc
}

// Status returns a snapshot.
func (m *MobilityController) Status() MobilityStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

// Tick advances the controller once. Call it periodically (for example every
// second). It performs at most one endpoint change per call.
func (m *MobilityController) Tick(ctx context.Context, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	latest, err := m.handshakes(ctx, m.generation)
	if err != nil {
		return err
	}
	recent := !latest.IsZero() && now.Sub(latest) >= 0 && now.Sub(latest) < m.policy.StaleAfter
	if recent {
		m.staleTicks = 0
	} else if m.staleTicks < ^uint32(0) {
		m.staleTicks++
	}

	if m.pending != nil {
		return m.resolvePending(ctx, now, latest)
	}
	if m.policy.Mode == MobilityOff {
		return nil
	}
	if m.nextTick.IsZero() {
		m.nextTick = now.Add(m.firstDelay())
		if m.policy.Mode == MobilityVerifiedIPFailover {
			// Opting in starts a fresh cooldown on the caller's clock.
			m.sched.ConfigureVerifiedIPFailover(true, m.selected, now)
		}
	}

	idx := -1
	if (m.policy.Mode == MobilityPortHop || m.policy.Mode == MobilityIPHop) && !recent {
		// A scheduled hop target that stopped authenticating falls back home.
		if idx = m.retryTarget(now, recent); idx >= 0 && m.pool[idx] != m.current.String() {
			return m.move(ctx, now, idx)
		}
		idx = -1
	}
	switch m.policy.Mode {
	case MobilityPortHop:
		if now.Before(m.nextTick) {
			return nil
		}
		d := mobilityruntime.SelectScheduledPort(mobilityruntime.ScheduledSelection{Current: m.current.String(), Candidates: m.pool, HasSession: recent, Entropy: m.policy.Entropy})
		m.noteDecision(d.Status)
		idx = d.Index
		if idx >= 0 {
			if err := mobilityengine.ValidatePortHopStart(mobilityengine.PortHopStart{Index: idx, Current: m.current.String(), Candidates: m.pool, Scheduled: true,
				HasPortGeneration: true, RequestedPortGeneration: uint64(m.generation), CurrentPortGeneration: uint64(m.generation),
				HopInterval: m.policy.Interval, Running: true, HasSession: recent}); err != nil {
				m.noteDecision("rejected")
				idx = -1
			}
		}
		m.nextTick = now.Add(m.policy.Interval)
	case MobilityIPHop:
		if now.Before(m.nextTick) {
			return nil
		}
		d := mobilityruntime.SelectScheduledIP(mobilityruntime.ScheduledIPSelection{Current: m.current.String(), Candidates: m.pool,
			ExpectedGeneration: uint64(m.generation), ActiveGeneration: uint64(m.generation), Interval: m.policy.Interval,
			PeerRunning: true, HasSession: recent, Entropy: m.policy.Entropy})
		m.noteDecision(d.Status)
		idx = d.Index
		m.nextTick = now.Add(m.policy.Interval)
	case MobilityFailover, MobilityVerifiedIPFailover:
		idx = m.retryTarget(now, recent)
	}
	if idx < 0 || m.pool[idx] == m.current.String() {
		return nil
	}
	return m.move(ctx, now, idx)
}

// firstDelay jitters the first scheduled tick so peers do not synchronise.
func (m *MobilityController) firstDelay() time.Duration {
	if m.policy.Interval <= 0 {
		return 0
	}
	if d, err := devicepolicy.Jitter(m.policy.Interval, m.policy.Entropy); err == nil && d > 0 {
		return d
	}
	return m.policy.Interval
}

// retryTarget arbitrates verified-IP, home fallback and endpoint failover in
// the TransportControl order. Stale handshake ticks stand in for retries.
func (m *MobilityController) retryTarget(now time.Time, recent bool) int {
	target := -1
	failover := m.policy.Mode == MobilityFailover
	verified := m.policy.Mode == MobilityVerifiedIPFailover
	transportcontrol.ArbitrateRetry(transportcontrol.RetryOperations{
		VerifiedIP: func() bool {
			if !verified {
				return false
			}
			i := m.sched.SelectVerifiedIPFailover(mobilityruntime.VerifiedIPFailoverSnapshot{Now: now, RetryCount: m.staleTicks, TimersActive: true,
				RecentAuthenticated: recent, VerifiedIPEnabled: true, Current: m.current.String(), Selected: m.selected, Candidates: m.pool})
			if i >= 0 {
				target = i
				m.sched.RecordVerifiedIPRetryStart(i, now)
				return true
			}
			return false
		},
		HomeFallback: func() bool {
			if target >= 0 {
				return false
			}
			i := mobilityruntime.HomeFallbackIndex(mobilityruntime.HomeFallbackSnapshot{Now: now, Retries: m.staleTicks, TimersActive: true,
				Interval: m.policy.Interval, Home: m.policy.Home.String(), Current: m.current.String(), LastSwitch: m.lastSwitch, Candidates: m.pool})
			if i >= 0 {
				target = i
				return true
			}
			return false
		},
		EndpointFailover: func() bool {
			if target >= 0 || !failover {
				return false
			}
			i := mobilityruntime.SelectAutomaticEndpointFailover(mobilityruntime.EndpointFailoverSnapshot{Now: now, LastSwitch: m.lastSwitch,
				RetryCount: m.staleTicks, TimersActive: true, RecentAuthenticated: recent, FailoverEnabled: true,
				Selected: m.selected, Current: m.current.String(), Candidates: m.pool})
			if i >= 0 {
				target = i
				return true
			}
			return false
		},
	})
	return target
}

func (m *MobilityController) move(ctx context.Context, now time.Time, idx int) error {
	if err := mobilityengine.ValidateEndpointSelectionIndex(idx, len(m.pool)); err != nil {
		return err
	}
	target, err := netip.ParseAddrPort(m.pool[idx])
	if err != nil {
		return err
	}
	var rx uint64
	rxKnown := false
	if m.receive != nil {
		if n, err := m.receive(ctx, m.generation); err == nil {
			rx, rxKnown = n, true
		}
	}
	if err := m.put(ctx, now, target); err != nil {
		return err
	}
	m.pending = &pendingMove{previous: m.current, started: now, index: idx, rxStart: rx, rxKnown: rxKnown}
	m.current, m.selected, m.lastSwitch, m.staleTicks = target, idx, now, 0
	m.status.Current, m.status.State = target, devicepolicy.MobilityProbing
	m.status.Switches++
	return nil
}

func (m *MobilityController) put(ctx context.Context, now time.Time, endpoint netip.AddrPort) error {
	err := m.peers.PutPeer(ctx, m.generation, contracts.PeerSpec{ID: m.policy.Peer, Endpoint: endpoint, Allowed: slices.Clone(m.policy.Allowed)})
	if err != nil {
		if emit, suppressed, _ := m.errors.Failure(now, err.Error()); emit {
			m.logf("chimera mobility: endpoint update failed (%d similar suppressed): %v", suppressed, err)
		}
		m.status.Failures++
		m.status.LastResult = devicepolicy.MobilityFailed
		return err
	}
	if n, _ := m.errors.Recovery(); n > 0 {
		m.logf("chimera mobility: endpoint updates recovered after %d suppressed failures", n)
	}
	return nil
}

// resolvePending confirms a move on a handshake newer than the move, or rolls
// back to the previous endpoint after ConfirmWindow.
func (m *MobilityController) resolvePending(ctx context.Context, now, latest time.Time) error {
	p := m.pending
	received := false
	if p.rxKnown && m.receive != nil {
		if n, err := m.receive(ctx, m.generation); err == nil && n > p.rxStart {
			received = true
		}
	}
	if latest.After(p.started) || received {
		m.pending = nil
		m.status.State, m.status.LastResult = devicepolicy.MobilityConfirmed, devicepolicy.MobilityConfirmed
		m.status.Confirmed++
		return nil
	}
	if now.Sub(p.started) < m.policy.ConfirmWindow {
		return nil
	}
	m.status.LastResult = devicepolicy.MobilityFailed
	if m.policy.Mode == MobilityFailover || m.policy.Mode == MobilityVerifiedIPFailover {
		// The previous endpoint was already failing; stay and let the next
		// failover decision (after its cooldown) choose another candidate.
		m.pending = nil
		m.status.State = ""
		return nil
	}
	if err := m.put(ctx, now, p.previous); err != nil {
		return err // keep pending; retry rollback on the next tick
	}
	m.pending = nil
	m.current = p.previous
	if i := slices.Index(m.pool, p.previous.String()); i >= 0 {
		m.selected = i
	}
	m.status.Current, m.status.State, m.status.LastResult = p.previous, "", devicepolicy.MobilityFailed
	m.status.Rollbacks++
	return nil
}

func (m *MobilityController) noteDecision(status string) {
	if status != "" {
		m.status.LastResult = status
	}
}
