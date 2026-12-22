// SPDX-License-Identifier: Apache-2.0

// Package devicepolicy implements Chimera-specific, device-independent policy.
package devicepolicy

import (
	"fmt"
	"net/netip"
	"strings"
)

// ParseEndpointPool accepts numeric, explicit unicast endpoints only.
func ParseEndpointPool(value string, max int) ([]string, error) {
	if value == "" {
		return nil, nil
	}
	raw := strings.Split(value, ",")
	if len(raw) > max {
		return nil, fmt.Errorf("too many endpoint candidates (max %d)", max)
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]bool, len(raw))
	for _, item := range raw {
		ap, err := netip.ParseAddrPort(item)
		if err != nil || !ap.IsValid() || ap.Port() == 0 || ap.Addr().IsUnspecified() || ap.Addr().IsMulticast() {
			return nil, fmt.Errorf("invalid candidate endpoint %q (numeric unicast IP and nonzero port required)", item)
		}
		normalized := ap.String()
		if seen[normalized] {
			return nil, fmt.Errorf("duplicate candidate %q", normalized)
		}
		seen[normalized] = true
		out = append(out, normalized)
	}
	return out, nil
}

// PreferredFailoverCandidate prefers an alternate server IP over another
// port on the failed IP, preserving operator order within each tier.
func PreferredFailoverCandidate(candidates []string, selected int, current string) int {
	if len(candidates) < 2 {
		return -1
	}
	start := selected
	if start < -1 || start >= len(candidates) {
		start = -1
	}
	currentAP, currentErr := netip.ParseAddrPort(current)
	sameIPFallback := -1
	for offset := 1; offset <= len(candidates); offset++ {
		i := (start + offset + len(candidates)) % len(candidates)
		if candidates[i] == current {
			continue
		}
		other, err := netip.ParseAddrPort(candidates[i])
		if err != nil {
			continue
		}
		if currentErr != nil || currentAP.Addr() != other.Addr() {
			return i
		}
		if sameIPFallback < 0 {
			sameIPFallback = i
		}
	}
	return sameIPFallback
}

// CrossIPRetryCandidate chooses the first valid, different-IP candidate,
// rotating from the current retry cursor. No probing or endpoint update here.
func CrossIPRetryCandidate(candidates []string, selected int, current string) int {
	ap, err := netip.ParseAddrPort(current)
	if err != nil || len(candidates) == 0 {
		return -1
	}
	start := selected
	if start < -1 || start >= len(candidates) {
		start = -1
	}
	for n := 1; n <= len(candidates); n++ {
		i := (start + n) % len(candidates)
		other, e := netip.ParseAddrPort(candidates[i])
		if e == nil && other.Addr() != ap.Addr() {
			return i
		}
	}
	return -1
}

func PoolHasSameIPPorts(pool []string) bool {
	for i, raw := range pool {
		a, err := netip.ParseAddrPort(raw)
		if err != nil {
			continue
		}
		for _, next := range pool[i+1:] {
			b, err := netip.ParseAddrPort(next)
			if err == nil && a.Addr() == b.Addr() && a.Port() != b.Port() {
				return true
			}
		}
	}
	return false
}
func PoolHasDifferentIP(pool []string) bool {
	if len(pool) < 2 {
		return false
	}
	a, err := netip.ParseAddrPort(pool[0])
	if err != nil {
		return false
	}
	for _, raw := range pool[1:] {
		b, e := netip.ParseAddrPort(raw)
		if e == nil && a.Addr() != b.Addr() {
			return true
		}
	}
	return false
}
