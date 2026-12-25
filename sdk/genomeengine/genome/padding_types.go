// SPDX-License-Identifier: Apache-2.0

package genome

// These are the canonical values shared by Genome policy and Morph shaping.
// Morph exposes type aliases for source compatibility, with no implementation
// duplication.
type Profile uint8

const (
	ProfileSparse Profile = iota
	ProfileBalanced
	ProfileWide
)

type TrafficState uint8

const (
	TrafficIdleGap TrafficState = iota
	TrafficInteractive
	TrafficBulk
)

const MaxPaddingConfig = 256

// SelectLivePadding returns padding bytes and never exceeds headroom, buffer
// space, or the profile's configured cap. packetSize includes all existing
// obfuscation, upstream padding, transport framing, and encryption overhead.
// wireLimit is the permitted outer VPN payload size, NOT the raw TUN MTU.
func SelectLivePadding(packetSize, wireLimit, bufferMax, maxExtra int, profile Profile, sample uint32) int {
	if packetSize < 0 || wireLimit <= 0 || bufferMax <= 0 || maxExtra <= 0 {
		return 0
	}
	if maxExtra > MaxPaddingConfig {
		maxExtra = MaxPaddingConfig
	}
	limit := wireLimit - packetSize
	if available := bufferMax - packetSize; available < limit {
		limit = available
	}
	if limit <= 0 {
		return 0
	}
	if maxExtra < limit {
		limit = maxExtra
	}
	switch profile {
	case ProfileSparse:
		if limit > 16 {
			limit = 16
		}
	case ProfileBalanced:
		if limit > 48 {
			limit = 48
		}
	case ProfileWide:
		// Configured max.
	default:
		// Unexpected profile is fail-closed (no optional padding).
		return 0
	}
	return int(sample % uint32(limit+1))
}

// maxInt is a local bounded-policy arithmetic helper.
func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
