// SPDX-License-Identifier: Apache-2.0

// Package mobilityruntime owns Chimera-specific scheduling and endpoint
// selection decisions without depending on the WireGuard/Amnezia device.
// It does not operate sockets, mutate peers, or establish authenticated proof.
// Origin and licensing require separate per-file verification.
package mobilityruntime

import (
	"errors"
	"math"
	"net/netip"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/devicepolicy"
)

// Candidates classifies numeric, configured endpoints relative to the active
// destination. Strict mode is used for UAPI preflight. Timer callbacks use
// non-strict mode so a stale/malformed candidate is simply ineligible.
func Candidates(current string, pool []string, strict bool) (ports, ips []int, err error) {
	active, err := netip.ParseAddrPort(current)
	if err != nil {
		return nil, nil, err
	}
	for i, raw := range pool {
		candidate, parseErr := netip.ParseAddrPort(raw)
		if parseErr != nil {
			if strict {
				return nil, nil, parseErr
			}
			continue
		}
		if candidate.Addr() != active.Addr() {
			ips = append(ips, i)
		} else if candidate.Port() != active.Port() {
			ports = append(ports, i)
		}
	}
	return ports, ips, nil
}

// Backoff computes a bounded timer interval before entropy-based jitter is
// applied. Reject overflow rather than arming a negative or immediate timer.
func Backoff(base time.Duration, failures uint64) (time.Duration, error) {
	if base <= 0 {
		return 0, errors.New("nonpositive mobility interval")
	}
	factor := int64(1)
	if failures >= 2 {
		factor = 4
	} else if failures == 1 {
		factor = 2
	}
	if int64(base) > math.MaxInt64/factor {
		return 0, errors.New("mobility backoff overflow")
	}
	return base * time.Duration(factor), nil
}

// HomeFallbackSnapshot is taken under the endpoint lock. A decision never
// switches a path by itself, and the adapter rechecks identity and parses the
// approved candidate before changing the live endpoint.
type HomeFallbackSnapshot struct {
	Now          time.Time
	Retries      uint32
	TimersActive bool
	Interval     time.Duration
	Home         string
	Current      string
	LastSwitch   time.Time
	ProbePending bool
	HopState     string
	Candidates   []string
}

const (
	FallbackRetries = 2
	FallbackHoldoff = 10 * time.Second
)

func HomeFallbackIndex(s HomeFallbackSnapshot) int {
	if s.Retries < FallbackRetries || !s.TimersActive || s.Interval == 0 || s.Home == "" || s.Current == "" || s.Home == s.Current ||
		(!s.LastSwitch.IsZero() && s.Now.Sub(s.LastSwitch) < FallbackHoldoff) || s.ProbePending ||
		s.HopState == devicepolicy.MobilityPreparing || s.HopState == devicepolicy.MobilityProbing || s.HopState == devicepolicy.MobilityReady {
		return -1
	}
	for i, raw := range s.Candidates {
		if raw == s.Home {
			return i
		}
	}
	return -1
}
