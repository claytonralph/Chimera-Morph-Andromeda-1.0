// SPDX-License-Identifier: Apache-2.0

// V8.8 THE ADAPTIVE ORGANISM: offline, bounded, paired-outcome learning.
// No sockets, remote control, persistent identifiers, device mutation, or actuator.
package chimeramorph

import (
	"errors"
)

const (
	V88MaxPairs                        = 32
	V88MaxSeenEvents                   = 2048 // Separate bounded replay history within TTL
	V88MinPairs                        = 8
	V88WindowTTLSeconds         uint64 = 600
	V88MaxObservationLagSeconds uint64 = 5
	V88MinMeanAdvantage                = 80 // points on a 0..1000 bounded quality scale
)

var ErrV88Rejected = errors.New("biocore v88 rejected evidence")

// V88Outcome is a LOCAL measured result from a controlled comparison.
// The same offered payload/traffic class must be used for both arms.
// Values are capped before score arithmetic. Scores are proxies, NOT
// probabilities, censorship evidence, or proof of actual peer delivery.
type V88Outcome struct {
	OfferedBytes         uint32
	DeliveredBytes       uint32
	DurationMillis       uint32
	P95LatencyMicros     uint32
	OptionalPaddingBytes uint32
}

type V88Pair struct {
	Network      V75NetworkID
	Event        V75EventID
	SessionEpoch uint64
	TrafficClass uint8 // 1 interactive, 2 medium, 3 bulk
	Candidate    ShapingProfile
	ObservedSec  uint64
	Baseline     V88Outcome
	Trial        V88Outcome
}

// V88Decision does not permit a live policy switch. Even positive findings
// require human review and independently validated networking tests.
type V88Decision struct {
	Samples              uint8
	Wins                 uint8
	BaselineMean         uint16
	CandidateMean        uint16
	WouldPreferCandidate bool
	Reason               string
	LiveAuthority        string
}

func v88Authorized(a V73Authority) bool {
	return a.OperatorApproved && a.Enabled && a.AuthorizedPeer && a.PathVerified && !a.GuardActive
}
func v88Quality(x V88Outcome) (uint16, bool) {
	if x.OfferedBytes < 10000 || x.OfferedBytes > 100000000 ||
		x.DeliveredBytes > x.OfferedBytes || x.DurationMillis < 100 || x.DurationMillis > 60000 ||
		x.P95LatencyMicros > 60000000 || x.OptionalPaddingBytes > x.OfferedBytes {
		return 0, false
	}
	// All multiplication is widened to uint64 before executing.
	delivery := uint64(x.DeliveredBytes) * 1000 / uint64(x.OfferedBytes)
	latency := uint64(x.P95LatencyMicros) / 1000
	if latency > 300 {
		latency = 300
	}
	overhead := uint64(x.OptionalPaddingBytes) * 1000 / uint64(x.OfferedBytes)
	if overhead > 300 {
		overhead = 300
	}
	if latency+overhead >= delivery {
		return 0, true
	}
	return uint16(delivery - latency - overhead), true
}
func v88Comparable(a, b V88Outcome) bool {
	if a.OfferedBytes != b.OfferedBytes || a.DurationMillis == 0 || b.DurationMillis == 0 {
		return false
	}
	// Paired windows must have durations within 10%; otherwise the
	// comparison risks mistaking load variation for policy improvement.
	long, short := a.DurationMillis, b.DurationMillis
	if long < short {
		long, short = short, long
	}
	return uint64(long)*10 <= uint64(short)*11
}
