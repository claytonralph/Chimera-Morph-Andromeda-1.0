// SPDX-License-Identifier: Apache-2.0

// Package transportcontrol owns Chimera's authenticated liveness event policy
// and timer effect admission. It does not own WireGuard timers, Noise state,
// or any operating-system resources.
package transportcontrol

import (
	morph "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine/morph"
	"time"
)

// TimerPlan is a value-only command interpreted by the device timer adapter.
// A planned action cannot manufacture remote acknowledgment evidence.
type TimerPlan struct {
	MarkPending            bool
	ArmNewHandshake        bool
	ArmKeepalive           bool
	DeferKeepalive         bool
	CancelKeepalive        bool
	CancelNewHandshake     bool
	CancelRetransmit       bool
	ArmZeroKeyMaterial     bool
	ArmPersistentKeepalive bool
}

type RetryMode uint8

const (
	RetryInitiate RetryMode = iota
	RetryExhausted
)

func DecideRetransmit(attempts, max uint32) RetryMode {
	if attempts > max {
		return RetryExhausted
	}
	return RetryInitiate
}

// RetryOperations owns ordered admission of the three failover strategies.
// The adapter supplies live device actions. A verified-IP attempt preempts
// ordinary retransmission; otherwise home fallback precedes endpoint failover.
type RetryOperations struct {
	VerifiedIP       func() bool
	HomeFallback     func() bool
	EndpointFailover func() bool
}

func ArbitrateRetry(ops RetryOperations) bool {
	if ops.VerifiedIP != nil && ops.VerifiedIP() {
		return true
	}
	if ops.HomeFallback != nil {
		ops.HomeFallback()
	}
	if ops.EndpointFailover != nil {
		ops.EndpointFailover()
	}
	return false
}

// ObserveRetry and ObserveSessionEstablished own cross-engine adaptation
// dispatch. Only verified handshakes can report bidirectional session success.
func ObserveRetry(config *morph.DeviceConfig, peer *morph.PeerRuntime, now time.Time) {
	if config.Enabled.Load() && config.Adaptive.Load() {
		peer.Feedback.Observe(now, morph.SignalHandshakeRetry)
	}
}
func ObserveSessionEstablished(config *morph.DeviceConfig, peer *morph.PeerRuntime, now time.Time) {
	if config.Enabled.Load() && config.Adaptive.Load() {
		peer.Feedback.Observe(now, morph.SignalSessionEstablished)
	}
}
