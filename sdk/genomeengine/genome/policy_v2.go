// SPDX-License-Identifier: Apache-2.0

package genome

// Policy V2 is an opt-in, sender-only distribution policy. It changes only
// optional authenticated data padding. It does not alter WireGuard framing,
// handshakes, keys, replay checks or timing. Weight rows sum to 100.
import ()

const PolicyVersion2 uint8 = 2
const (
	PolicyLegacy uint32 = iota
	PolicyBalanced
	PolicyEconomical
)

type PaddingPolicyV2 struct {
	Version uint8
	Weights [3][4]uint8 // traffic state x: no pad, small, medium, large
}

func ValidPolicyMode(mode uint32) bool {
	return mode <= PolicyEconomical
}

// basePaddingPolicyV2 is a small, explicit set of research candidates.
// Neither preset was fitted against external traffic or validated against DPI.
func basePaddingPolicyV2(mode uint32) PaddingPolicyV2 {
	switch mode {
	case PolicyEconomical:
		return PaddingPolicyV2{Version: PolicyVersion2, Weights: [3][4]uint8{
			{80, 12, 6, 2}, {40, 35, 20, 5}, {85, 12, 2, 1},
		}}
	default:
		return PaddingPolicyV2{Version: PolicyVersion2, Weights: [3][4]uint8{
			{65, 18, 12, 5}, {15, 30, 35, 20}, {60, 25, 10, 5},
		}}
	}
}

// derivePaddingPolicyV2 draws a small per-peer variation from an independent
// Genome CSPRNG seed, never from cryptographic transport session keys.
func derivePaddingPolicyV2(seed [32]byte, generation uint64, mode uint32) PaddingPolicyV2 {
	p := basePaddingPolicyV2(mode)
	data := genomePRF(seed, "policy-v2-weights", generation)
	for row := range p.Weights {
		// Transfer 0..4 percentage points from a nonempty bucket to another,
		// keeping the row normalized. A candidate never requires receiver sync.
		src := int(data[row*4]) % 4
		dst := (src + 1 + int(data[row*4+1])%3) % 4
		move := int(data[row*4+2]) % 5
		if move > int(p.Weights[row][src]) {
			move = int(p.Weights[row][src])
		}
		p.Weights[row][src] -= uint8(move)
		p.Weights[row][dst] += uint8(move)
	}
	return p
}

// advancePolicyWeights transfers at most 8 percentage points PER ROW and
// transition, never losing/gaining probability mass or exceeding a target.
func advancePolicyWeights(current, target PaddingPolicyV2) PaddingPolicyV2 {
	if current.Version != PolicyVersion2 || target.Version != PolicyVersion2 {
		return current
	}
	for row := range current.Weights {
		remaining := 8
		for from := range current.Weights[row] {
			for to := range current.Weights[row] {
				if remaining == 0 {
					break
				}
				excess := int(current.Weights[row][from]) - int(target.Weights[row][from])
				deficit := int(target.Weights[row][to]) - int(current.Weights[row][to])
				if excess <= 0 || deficit <= 0 {
					continue
				}
				n := excess
				if deficit < n {
					n = deficit
				}
				if remaining < n {
					n = remaining
				}
				current.Weights[row][from] -= uint8(n)
				current.Weights[row][to] += uint8(n)
				remaining -= n
			}
		}
	}
	return current
}

// SelectBehavioralPaddingV2 shares the legacy bounded range sampler but
// selects its range using explicitly validated policy weights.
func SelectBehavioralPaddingV2(packetSize, wireLimit, bufferMax, operatorCap, genomeCap int, state TrafficState, sample uint32, weights [4]uint8) int {
	sum := 0
	for _, w := range weights {
		sum += int(w)
	}
	if sum != 100 {
		return 0
	}
	if state > TrafficBulk {
		return 0
	}
	if packetSize < 0 || wireLimit <= 0 || bufferMax <= 0 || operatorCap <= 0 || genomeCap <= 0 {
		return 0
	}
	if operatorCap > MaxPaddingConfig {
		operatorCap = MaxPaddingConfig
	}
	limit := wireLimit - packetSize
	if free := bufferMax - packetSize; free < limit {
		limit = free
	}
	if genomeCap < limit {
		limit = genomeCap
	}
	if operatorCap < limit {
		limit = operatorCap
	}
	if limit <= 0 {
		return 0
	}
	r := sample % 100
	bucket := 0
	for i, w := range weights {
		if r < uint32(w) {
			bucket = i
			break
		}
		r -= uint32(w)
	}
	if bucket == 0 {
		return 0
	}
	x := sample ^ (sample >> 16)
	x *= 0x7feb352d
	x ^= x >> 15
	x *= 0x846ca68b
	x ^= x >> 16
	lo, hi := 1, limit
	switch bucket {
	case 1:
		hi = maxInt(1, limit/3)
	case 2:
		lo = maxInt(1, limit/4)
		hi = maxInt(lo, (2*limit)/3)
	case 3:
		lo = maxInt(1, limit/2)
	}
	if lo > limit {
		lo = limit
	}
	if hi > limit {
		hi = limit
	}
	if hi < lo {
		hi = lo
	}
	return lo + int(x%uint32(hi-lo+1))
}
