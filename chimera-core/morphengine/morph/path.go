// SPDX-License-Identifier: Apache-2.0

// Package chimeramorph contains optional sender-only transport policies.
package chimeramorph

import (
	"errors"
	"runtime"
	"sync"
	"syscall"
	"time"
)

// PathReductionStep is a conservative reduction after a local EMSGSIZE.
// Kernel PMTU information may derive from a spoofed off-path ICMP. The
// learned bound is therefore temporary, and recovery is deliberately slow.
const (
	PathReductionStep         = 32
	PathRecoveryQuietPeriod   = 15 * time.Minute
	PathRecoveryProbeInterval = 30 * time.Second
	PathRecoveryProbeStep     = 32
	// Unverified socket EMSGSIZE is not independent evidence of an MTU.
	// At most one learning reduction is permitted per guard re-arm period.
	PathReductionRearmPeriod = time.Hour
)

// IsMessageTooLarge accepts wrapped OS errno values from the supported
// platforms. In particular, Windows may return a raw WSAEMSGSIZE (10040).
// Only a specific size error may change the PathController; timeouts and
// generic network failures cannot be interpreted as MTU evidence.
func IsMessageTooLarge(err error) bool {
	var code syscall.Errno
	if !errors.As(err, &code) {
		return false
	}
	// Prefer the native platform errno for ABIs not in our explicit map.
	// The map also recognizes raw WSAEMSGSIZE from Windows socket bindings.
	return errors.Is(err, syscall.EMSGSIZE) || isMessageTooLargeOnOS(runtime.GOOS, code)
}

// isMessageTooLargeOnOS is separated from runtime.GOOS for cross-platform
// regression coverage without requiring Android/iOS test runners.
func isMessageTooLargeOnOS(goos string, code syscall.Errno) bool {
	switch goos {
	case "linux", "android":
		return code == 90 // Linux-family EMSGSIZE
	case "windows":
		return code == 10040 // WSAEMSGSIZE
	case "darwin", "ios", "freebsd", "openbsd", "netbsd", "dragonfly":
		return code == 40 // EMSGSIZE on BSD-style platforms
	default:
		return false
	}
}

// PathController changes ONLY optional Chimera padding. A quiet-period lease
// and bounded upward probes avoid indefinite poisoning by a single false MTU
// report. Probes permit a small amount of extra padding on subsequent normal
// data sends; they do not transmit separate probe packets. This controller
// must not be copied after use.
type PathController struct {
	mu                sync.Mutex
	maxPayload        int // 0 means no learned clamp
	reductions        uint64
	ambiguousOversize uint64 // EMSGSIZE on a batch without attributable optional padding
	lastReduction     time.Time
	nextReduction     time.Time
	nextProbe         time.Time
	// ProbeBaseline remembers the pre-probe ceiling until the learning re-arm.
	// A subsequent local size error may undo an unconfirmed upward probe, but
	// cannot ratchet below this baseline during the same cooldown.
	probeBaseline int
}

func (p *PathController) Clamp(configuredPayloadLimit int) int {
	return p.ClampAt(time.Now(), configuredPayloadLimit)
}

// ClampAt permits at most one upward probe per normal send opportunity, even
// if an endpoint was idle for hours. The configured ceiling remains absolute.
func (p *PathController) ClampAt(now time.Time, configuredPayloadLimit int) int {
	if configuredPayloadLimit <= 0 {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.probeLocked(now, configuredPayloadLimit)
	if p.maxPayload > 0 && p.maxPayload < configuredPayloadLimit {
		return p.maxPayload
	}
	return configuredPayloadLimit
}

func (p *PathController) probeLocked(now time.Time, configuredPayloadLimit int) {
	if p.maxPayload == 0 || p.lastReduction.IsZero() || now.Before(p.nextProbe) ||
		now.Before(p.lastReduction.Add(PathRecoveryQuietPeriod)) {
		return
	}
	if p.maxPayload >= configuredPayloadLimit {
		p.maxPayload = 0 // The pre-error configured ceiling has been restored.
		p.nextProbe = time.Time{}
		return
	}
	if p.probeBaseline == 0 && now.Before(p.nextReduction) {
		p.probeBaseline = p.maxPayload
	}
	p.maxPayload += PathRecoveryProbeStep
	if p.maxPayload >= configuredPayloadLimit {
		p.maxPayload = 0
		p.nextProbe = time.Time{}
		return
	}
	p.nextProbe = now.Add(PathRecoveryProbeInterval)
}

// ObserveTooLarge reacts to the maximum attempted UDP payload in a failed
// send batch. The kernel does not identify the offending datagram in a batch.
// If a subsequent error is at or below the current bound, back off again.
// The last reduction may leave zero optional padding; real packets remain
// unchanged. A later quiet-period step-up is *not* a claim of delivery.
func (p *PathController) ObserveTooLarge(maxAttemptedPayload int) bool {
	return p.ObserveTooLargeAt(time.Now(), maxAttemptedPayload)
}

func (p *PathController) ObserveTooLargeAt(now time.Time, maxAttemptedPayload int) bool {
	return p.ObserveTooLargeWithFloorAt(now, maxAttemptedPayload, 1)
}

// ObserveTooLargeWithFloorAt handles locally attributable EMSGSIZE as weak,
// unverified PMTU evidence. Limit learned reductions to one per hour, do not
// extend recovery on rejected reports, and never lower the ceiling below the
// largest unpadded datagram in the failed group. Genuine socket errors still
// flow to the caller. A floor is not proof of delivery or a safe path MTU.
func (p *PathController) ObserveTooLargeWithFloorAt(now time.Time, attempted, baseFloor int) bool {
	if attempted <= 0 || baseFloor <= 0 || baseFloor > attempted {
		return false
	}
	candidate := attempted - PathReductionStep
	if candidate < baseFloor {
		candidate = baseFloor
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.lastReduction.IsZero() && !now.After(p.lastReduction) {
		return false
	}
	if !p.nextReduction.IsZero() && now.Before(p.nextReduction) {
		// A second local EMSGSIZE after an upward probe is negative evidence
		// for that UNCONFIRMED probe, not permission for another 32-byte
		// unverified reduction. Revert once to the earlier conservative bound.
		// Protects recovery from a real MTU decrease without making spoofed
		// reports a way to ratchet the ceiling down indefinitely.
		if p.probeBaseline > 0 && attempted > p.probeBaseline {
			p.maxPayload = p.probeBaseline
			p.nextProbe = p.nextReduction
			p.probeBaseline = 0
		}
		return false
	}
	if p.maxPayload > 0 && candidate >= p.maxPayload {
		candidate = p.maxPayload - PathReductionStep
		if candidate < baseFloor {
			candidate = baseFloor
		}
	}
	// An error cannot reduce a bound that is already at the unpadded floor.
	if p.maxPayload != 0 && candidate >= p.maxPayload {
		return false
	}
	p.maxPayload = candidate
	p.lastReduction = now
	p.nextReduction = now.Add(PathReductionRearmPeriod)
	p.nextProbe = now.Add(PathRecoveryQuietPeriod)
	p.probeBaseline = 0
	p.reductions++
	return true
}

// PathBatchEvidence makes the provenance of an EMSGSIZE explicit. UDP and
// GSO batch sends do not identify the offending datagram. We permit optional
// path-ceiling learning only when every datagram actually included optional
// Chimera padding. This does not authenticate an ICMP PMTU message.
type PathBatchEvidence struct {
	MaxAttempted int
	LargestBase  int // largest packet size excluding optional Chimera padding
	Packets      int
	Ambiguous    bool
}

// Observe is called on prepared, encrypted datagrams before pooled outbound
// elements are released. Values are local accounting, not remote acknowledgments.
func (e *PathBatchEvidence) Observe(attemptedPayload, optionalPadding int) {
	e.Packets++
	if attemptedPayload <= 0 || optionalPadding <= 0 || optionalPadding > attemptedPayload {
		e.Ambiguous = true
	}
	if optionalPadding > 0 && attemptedPayload >= optionalPadding && attemptedPayload-optionalPadding > e.LargestBase {
		e.LargestBase = attemptedPayload - optionalPadding
	}
	if attemptedPayload > e.MaxAttempted {
		e.MaxAttempted = attemptedPayload
	}
}

func (e PathBatchEvidence) LearningCandidate() (int, bool) {
	return e.MaxAttempted, e.Packets > 0 && !e.Ambiguous && e.MaxAttempted > 0
}

// OversizePaddingAttributable is a conservative attribution rule shared by
// the path learner and the OPTIONAL padding safety gate. An EMSGSIZE in a
// mixed batch is real, but does not prove Chimera padding was responsible.
// This is NOT ICMP authentication or verified end-to-end path-MTU discovery.
func OversizePaddingAttributable(e PathBatchEvidence) bool {
	_, ok := e.LearningCandidate()
	return ok
}

func (p *PathController) ObserveAmbiguousOversize() {
	p.mu.Lock()
	p.ambiguousOversize++
	p.mu.Unlock()
}

// AmbiguousOversizeCount counts failure batches excluded from path learning.
// The independent safety guard still records these EMSGSIZE observations.
func (p *PathController) AmbiguousOversizeCount() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ambiguousOversize
}

// PathRecoverySnapshot describes only local optional-padding state. It is
// observational: reading it never advances a probe, performs I/O, or alters
// safety decisions. The learned limit may not bind the configured MTU ceiling.
type PathRecoverySnapshot struct {
	LearnedCeiling    int
	Reductions        uint64
	AmbiguousOversize uint64
	Pending           bool
	NextProbeIn       time.Duration
}

// RecoverySnapshotAt permits deterministic tests of the quiet period. Its
// deadline is conservative when the caller's time predates the last event.
// Only ClampAt, on an ordinary send opportunity, can progress recovery.
func (p *PathController) RecoverySnapshotAt(now time.Time) PathRecoverySnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	snapshot := PathRecoverySnapshot{
		LearnedCeiling:    p.maxPayload,
		Reductions:        p.reductions,
		AmbiguousOversize: p.ambiguousOversize,
		Pending:           p.maxPayload != 0,
	}
	if !snapshot.Pending {
		return snapshot
	}
	deadline := p.lastReduction.Add(PathRecoveryQuietPeriod)
	if p.nextProbe.After(deadline) {
		deadline = p.nextProbe
	}
	if now.Before(deadline) {
		snapshot.NextProbeIn = deadline.Sub(now)
	}
	return snapshot
}

func (p *PathController) RecoverySnapshot() PathRecoverySnapshot {
	return p.RecoverySnapshotAt(time.Now())
}

func (p *PathController) Snapshot() (maxPayload int, reductions uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.maxPayload, p.reductions
}

func (p *PathController) Reset() {
	p.mu.Lock()
	p.maxPayload = 0
	p.reductions = 0
	p.ambiguousOversize = 0
	p.lastReduction = time.Time{}
	p.nextReduction = time.Time{}
	p.nextProbe = time.Time{}
	p.probeBaseline = 0
	p.mu.Unlock()
}
