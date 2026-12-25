// SPDX-License-Identifier: Apache-2.0

// Package chimeramorph contains an operator-controlled, non-actuating survival
// diagnostics candidate for Project Chimera V10.2.
//
// This file is additive and uses V102-prefixed public identifiers to reduce
// collision risk. Do not assume it has been merged into the V10.1 source tree.
package chimeramorph

import (
	"errors"
	"sync"
	"time"
)

// V102Kind describes what the trusted event adapter actually observed.
// Local socket acceptance and inbound authenticated traffic DO NOT prove
// successful delivery of any locally sent packet.
type V102Kind string

const (
	V102AuthenticatedIncoming V102Kind = "authenticated_incoming"
	V102LocalSendAccepted     V102Kind = "local_send_accepted"
	V102LocalSendError        V102Kind = "local_send_error"
	V102VerifiedRemoteReceipt V102Kind = "verified_remote_receipt"
	V102VerifiedProbeExpired  V102Kind = "verified_probe_expired"
)

// V102Classification is descriptive only. It never authorizes network changes.
type V102Classification string

const (
	V102Insufficient            V102Classification = "insufficient_evidence"
	V102ReceiveOnly             V102Classification = "receive_only_evidence"
	V102UnconfirmedSend         V102Classification = "local_send_unconfirmed"
	V102SuspectedLocalFailure   V102Classification = "suspected_local_send_failure"
	V102SuspectedDeliveryIssue  V102Classification = "suspected_delivery_issue"
	V102SuspectedMultipleIssues V102Classification = "suspected_multiple_issues"
	V102Recovering              V102Classification = "recovery_under_observation"
	V102Recovered               V102Classification = "recovery_observed"
	V102Stable                  V102Classification = "delivery_evidence_stable"
	V102Contradictory           V102Classification = "contradictory_probe_evidence"
	V102Stale                   V102Classification = "stale_delivery_evidence"
)

var (
	ErrV102InvalidEvent = errors.New("v102: invalid event")
	ErrV102Order        = errors.New("v102: non-increasing event time or sequence")
	ErrV102Epoch        = errors.New("v102: wrong peer epoch")
	ErrV102PeerLimit    = errors.New("v102: peer capacity reached")
	ErrV102NoVerifier   = errors.New("v102: no independently verified probe adapter")
	ErrV102InvalidProof = errors.New("v102: probe evidence rejected by verifier")
	ErrV102Replay       = errors.New("v102: probe evidence replay")
)

// V102ProbeVerifier is an adapter boundary. The caller must implement genuine,
// independent per-peer/epoch/probe evidence verification and deadline checking.
// The candidate deliberately supplies NO permissive production verifier.
//
// VerifyReceipt must verify receipt of the named probe by the intended remote
// peer. VerifyExpiry must verify the probe was actually outstanding, that its
// deadline elapsed, and that no valid receipt was accepted by the adapter.
// Implementations must be thread-safe and must not call back into this engine.
// Their return values alone are not cryptographic proof unless their underlying
// implementation actually authenticates remote receipt evidence.
type V102ProbeVerifier interface {
	VerifyReceipt(peer string, epoch uint64, probeID string, at time.Time) bool
	VerifyExpiry(peer string, epoch uint64, probeID string, at time.Time) bool
}

type V102Event struct {
	Peer     string
	Epoch    uint64
	Sequence uint64
	At       time.Time
	Kind     V102Kind
	// ProbeID is mandatory only for verified probe events and forbidden
	// for every other event. Never use a token containing sensitive keys.
	ProbeID string
}

type V102Config struct {
	MaxPeers int
	// StaleAfter is the max age for a healthy/recovered assessment since
	// the most recent independently verified receipt. Defaults to 60 seconds.
	StaleAfter time.Duration
	// RecentProofs bounds deduplication history. Defaults to 128, capped at
	// 2048. The trusted adapter MUST also enforce durable replay protection.
	RecentProofs int
	Verifier     V102ProbeVerifier
}

type V102Assessment struct {
	Peer           string             `json:"peer"`
	Epoch          uint64             `json:"epoch"`
	LastSequence   uint64             `json:"last_sequence"`
	Classification V102Classification `json:"classification"`
	// Never denotes a real reconnect, route change or profile adjustment.
	Authority             string    `json:"authority"`
	LocalErrorStreak      int       `json:"local_error_streak"`
	ProbeTimeoutStreak    int       `json:"probe_timeout_streak"`
	VerifiedReceiptStreak int       `json:"verified_receipt_streak"`
	LastEventAt           time.Time `json:"last_event_at,omitempty"`
	LastReceiptAt         time.Time `json:"last_verified_receipt_at,omitempty"`
	// Meaningful fault status requires >=3 independently admitted failures.
	SuspectedLocal    bool `json:"suspected_local"`
	SuspectedDelivery bool `json:"suspected_delivery"`
}

type v102PeerState struct {
	epoch, sequence                      uint64
	lastAt, lastReceipt                  time.Time
	sawRx, sawSend                       bool
	localErrors, probeTimeouts, receipts int
	localFault, remoteFault              bool
	recovering, recovered, contradictory bool
	recoveryReceipts                     int
	acceptedSinceFault                   bool
	proofs                               map[string]V102Kind
	proofOrder                           []string
}

type V102Engine struct {
	mu    sync.Mutex
	cfg   V102Config
	peers map[string]*v102PeerState
}

func NewV102Engine(cfg V102Config) *V102Engine {
	if cfg.MaxPeers <= 0 {
		cfg.MaxPeers = 1024
	}
	if cfg.StaleAfter <= 0 {
		cfg.StaleAfter = time.Minute
	}
	if cfg.RecentProofs <= 0 {
		cfg.RecentProofs = 128
	}
	if cfg.RecentProofs > 2048 {
		cfg.RecentProofs = 2048
	}
	return &V102Engine{cfg: cfg, peers: make(map[string]*v102PeerState)}
}

func v102ValidateEvent(e V102Event) error {
	if e.Peer == "" || len(e.Peer) > 256 || e.Epoch == 0 || e.Sequence == 0 || e.At.IsZero() {
		return ErrV102InvalidEvent
	}
	switch e.Kind {
	case V102AuthenticatedIncoming, V102LocalSendAccepted, V102LocalSendError:
		if e.ProbeID != "" {
			return ErrV102InvalidEvent
		}
	case V102VerifiedRemoteReceipt, V102VerifiedProbeExpired:
		if e.ProbeID == "" || len(e.ProbeID) > 128 {
			return ErrV102InvalidEvent
		}
	default:
		return ErrV102InvalidEvent
	}
	return nil
}

// Observe processes one peer-local ordered event. An invalid/replayed event
// causes no mutation, except contradictory probe outcomes for the same ID,
// which fail closed and make the current epoch diagnostic-only until reset.
//
// Probe verification is intentionally outside the lock: verification adapters
// must be thread-safe and should ensure proof records cannot change between
// validation and acceptance. Sequence checks inside the lock reject races.
func (e *V102Engine) Observe(ev V102Event) (V102Assessment, error) {
	if err := v102ValidateEvent(ev); err != nil {
		return V102Assessment{}, err
	}
	if ev.Kind == V102VerifiedRemoteReceipt || ev.Kind == V102VerifiedProbeExpired {
		if e.cfg.Verifier == nil {
			return V102Assessment{}, ErrV102NoVerifier
		}
		var ok bool
		if ev.Kind == V102VerifiedRemoteReceipt {
			ok = e.cfg.Verifier.VerifyReceipt(ev.Peer, ev.Epoch, ev.ProbeID, ev.At)
		} else {
			ok = e.cfg.Verifier.VerifyExpiry(ev.Peer, ev.Epoch, ev.ProbeID, ev.At)
		}
		if !ok {
			return V102Assessment{}, ErrV102InvalidProof
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	state := e.peers[ev.Peer]
	if state == nil {
		if len(e.peers) >= e.cfg.MaxPeers {
			return V102Assessment{}, ErrV102PeerLimit
		}
		state = &v102PeerState{epoch: ev.Epoch, proofs: make(map[string]V102Kind)}
		e.peers[ev.Peer] = state
	}
	if ev.Epoch != state.epoch {
		return V102Assessment{}, ErrV102Epoch
	}
	if ev.Sequence <= state.sequence || (!state.lastAt.IsZero() && !ev.At.After(state.lastAt)) {
		return V102Assessment{}, ErrV102Order
	}
	// A mismatched outcome on the same probe is contradictory. Do not
	// silently transform a purportedly failed probe into a success.
	if ev.ProbeID != "" {
		if old, exists := state.proofs[ev.ProbeID]; exists {
			if old == ev.Kind {
				return V102Assessment{}, ErrV102Replay
			}
			state.sequence = ev.Sequence
			state.lastAt = ev.At
			state.contradictory = true
			return e.v102Snapshot(ev.Peer, state, ev.At), nil
		}
		state.proofs[ev.ProbeID] = ev.Kind
		state.proofOrder = append(state.proofOrder, ev.ProbeID)
		if len(state.proofOrder) > e.cfg.RecentProofs {
			delete(state.proofs, state.proofOrder[0])
			state.proofOrder[0] = ""
			state.proofOrder = state.proofOrder[1:]
		}
	}
	state.sequence = ev.Sequence
	state.lastAt = ev.At
	switch ev.Kind {
	case V102AuthenticatedIncoming:
		state.sawRx = true
		// An authenticated incoming packet proves only incoming activity.
	case V102LocalSendAccepted:
		state.sawSend = true
		state.localErrors = 0
		if state.localFault && !state.acceptedSinceFault {
			// Earlier remote receipts cannot be reused as recovery proof
			// for a newly accepted local send.
			state.recoveryReceipts = 0
			state.recovering = false
			state.acceptedSinceFault = true
		}
	case V102LocalSendError:
		state.localErrors++
		state.receipts = 0
		state.recovering = false
		state.recovered = false
		state.recoveryReceipts = 0
		state.acceptedSinceFault = false
		if state.localErrors >= 3 {
			if !state.localFault {
				state.recoveryReceipts = 0
				state.acceptedSinceFault = false
			}
			state.localFault = true
		}
	case V102VerifiedProbeExpired:
		state.probeTimeouts++
		state.receipts = 0
		state.recovering = false
		state.recovered = false
		state.recoveryReceipts = 0
		if state.probeTimeouts >= 3 {
			if !state.remoteFault {
				state.recoveryReceipts = 0
			}
			state.remoteFault = true
		}
	case V102VerifiedRemoteReceipt:
		state.lastReceipt = ev.At
		state.receipts++
		state.probeTimeouts = 0
		// A late receipt may belong to an older locally accepted send.
		// It must not clear a current consecutive local-write-error streak.
		if state.localFault || state.remoteFault {
			state.recoveryReceipts++
			state.recovering = true
			if state.recoveryReceipts >= 2 && (!state.localFault || state.acceptedSinceFault) {
				state.localFault = false
				state.remoteFault = false
				state.localErrors = 0
				state.recoveryReceipts = 0
				state.recovering = false
				state.recovered = true
			}
		} else if state.receipts >= 2 {
			state.recovered = false
		}
	}
	return e.v102Snapshot(ev.Peer, state, ev.At), nil
}

// ResetPeer is an explicit operator/path-generation action, never automatic.
// Rejecting unchanged or older epochs prevents stale evidence replay.
func (e *V102Engine) ResetPeer(peer string, newEpoch uint64) error {
	if peer == "" || len(peer) > 256 || newEpoch == 0 {
		return ErrV102InvalidEvent
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if old := e.peers[peer]; old != nil {
		if newEpoch <= old.epoch {
			return ErrV102Epoch
		}
	} else if len(e.peers) >= e.cfg.MaxPeers {
		return ErrV102PeerLimit
	}
	e.peers[peer] = &v102PeerState{epoch: newEpoch, proofs: make(map[string]V102Kind)}
	return nil
}

func (e *V102Engine) Read(peer string, now time.Time) (V102Assessment, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.peers[peer]
	if p == nil {
		return V102Assessment{}, false
	}
	if now.Before(p.lastAt) {
		now = p.lastAt
	}
	return e.v102Snapshot(peer, p, now), true
}

// Read-only UAPI adapters may JSON-marshal V102Assessment. Avoid publishing
// private peer identifiers to unauthorized callers and keep this separate from
// transport-setting UAPI keys.
func (e *V102Engine) v102Snapshot(peer string, p *v102PeerState, now time.Time) V102Assessment {
	c := V102Insufficient
	switch {
	case p.contradictory:
		c = V102Contradictory
	case p.localFault && p.remoteFault && !p.recovering:
		c = V102SuspectedMultipleIssues
	case p.recovering:
		c = V102Recovering
	case p.localFault:
		c = V102SuspectedLocalFailure
	case p.remoteFault:
		c = V102SuspectedDeliveryIssue
	case p.recovered:
		c = V102Recovered
	case p.receipts >= 2:
		c = V102Stable
	case p.sawSend:
		c = V102UnconfirmedSend
	case p.sawRx:
		c = V102ReceiveOnly
	}
	// Incomplete recovery cannot remain "recovering" indefinitely after its
	// last verified receipt has aged out.
	if (c == V102Recovered || c == V102Stable || c == V102Recovering) && !p.lastReceipt.IsZero() && now.Sub(p.lastReceipt) > e.cfg.StaleAfter {
		c = V102Stale
	}
	return V102Assessment{
		Peer: peer, Epoch: p.epoch, LastSequence: p.sequence, Classification: c,
		Authority: "read_only_no_transport_actuation", LocalErrorStreak: p.localErrors,
		ProbeTimeoutStreak: p.probeTimeouts, VerifiedReceiptStreak: p.receipts,
		LastEventAt: p.lastAt, LastReceiptAt: p.lastReceipt,
		SuspectedLocal: p.localFault, SuspectedDelivery: p.remoteFault,
	}
}
