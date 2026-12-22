// SPDX-License-Identifier: Apache-2.0

// BIOCORE V7.3: THE INSTINCTS. An isolated policy/sandbox prototype.
// Its decisions never touch sockets, packets, crypto or the live V7 policy.
package chimeramorph

// V73Action is a closed set. Unknown and zero-valued actions are denied.
type V73Action uint8

const (
	V73ActionSelectProfile V73Action = 1
	V73ActionProbe         V73Action = 2
)

// V73Limits are immutable after construction: all members are private and
// no mutable references are handed to callers. This is NOT a tamper-resistant
// boundary against arbitrary code execution within the same process.
type V73Limits struct {
	valid                 bool
	allowedProfiles       [4]bool
	maxPaddingBytes       uint32
	maxDelayMicros        uint32
	maxProbeBytes         uint32
	probeWindowBytes      uint32
	minSwitchIntervalSecs uint64
}

// V73DefaultLimits is intentionally conservative. Limits govern only the
// standalone V7.3 sandbox. They do not constrain any legacy traffic path.
func V73DefaultLimits() V73Limits {
	return V73Limits{
		valid:                 true,
		allowedProfiles:       [4]bool{true, true, true, false},
		maxPaddingBytes:       128,
		maxDelayMicros:        2000,
		maxProbeBytes:         64,
		probeWindowBytes:      256,
		minSwitchIntervalSecs: 30,
	}
}

// V73Authority is supplied by an authenticated local controller in a future
// integration. Never populate these fields from untrusted network telemetry.
type V73Authority struct {
	OperatorApproved bool
	AuthorizedPeer   bool
	Enabled          bool
	PathVerified     bool
	GuardActive      bool
}

// V73Proposal is declarative only. No method in this file executes proposals.
type V73Proposal struct {
	Action                V73Action
	Profile               ShapingProfile
	OptionalPaddingBytes  uint32
	BaseDatagramBytes     uint32 // Required with optional padding; base excludes optional padding.
	ProposedDatagramBytes uint32
	VerifiedOuterMTU      uint32
	AddedDelayMicros      uint32
	ProbeBytes            uint32
}

// V73Verdict makes denials explicit. Approved means "sandbox-admissible",
// never "executed" or "network delivered".
type V73Verdict struct {
	Approved bool
	Reason   string
}

func v73Deny(reason string) V73Verdict { return V73Verdict{false, reason} }

// V73Review is a pure, fail-closed constraint check with no side effects.
func V73Review(l V73Limits, a V73Authority, p V73Proposal) V73Verdict {
	if !l.valid {
		return v73Deny("invalid_rules")
	}
	if !a.OperatorApproved || !a.Enabled {
		return v73Deny("operator_not_enabled")
	}
	if !a.AuthorizedPeer {
		return v73Deny("peer_not_authenticated")
	}
	if a.GuardActive {
		return v73Deny("network_guard_active")
	}
	if p.OptionalPaddingBytes > l.maxPaddingBytes || p.AddedDelayMicros > l.maxDelayMicros {
		return v73Deny("resource_limit")
	}
	switch p.Action {
	case V73ActionSelectProfile:
		if p.ProbeBytes != 0 {
			return v73Deny("mixed_action")
		}
		if !ValidShapingProfile(uint32(p.Profile)) || !l.allowedProfiles[p.Profile] {
			return v73Deny("profile_not_allowed")
		}
		if p.OptionalPaddingBytes > 0 {
			// Do not trust a caller's claimed total. Validate a nonzero base
			// and recompute the expected total with overflow-safe subtraction.
			// Base and MTU must come from trusted local packetization/path evidence.
			if !a.PathVerified || p.VerifiedOuterMTU == 0 || p.BaseDatagramBytes == 0 ||
				p.BaseDatagramBytes > p.VerifiedOuterMTU ||
				p.OptionalPaddingBytes > p.VerifiedOuterMTU-p.BaseDatagramBytes ||
				p.ProposedDatagramBytes != p.BaseDatagramBytes+p.OptionalPaddingBytes {
				return v73Deny("unverified_path_mtu")
			}
		} else if p.BaseDatagramBytes != 0 || p.ProposedDatagramBytes != 0 || p.VerifiedOuterMTU != 0 {
			// Zero-padding profile selections must not smuggle inconsistent
			// size metadata through the reviewer.
			return v73Deny("mixed_action")
		}
	case V73ActionProbe:
		if p.ProbeBytes == 0 || p.ProbeBytes > l.maxProbeBytes {
			return v73Deny("probe_limit")
		}
		if p.OptionalPaddingBytes != 0 || p.AddedDelayMicros != 0 || p.BaseDatagramBytes != 0 || p.ProposedDatagramBytes != 0 || p.VerifiedOuterMTU != 0 || p.Profile != ShapingLegacy {
			return v73Deny("mixed_action")
		}
		if !a.PathVerified {
			return v73Deny("unverified_path_mtu")
		}
	default:
		return v73Deny("unknown_action")
	}
	return V73Verdict{true, "permitted_sandbox_only"}
}

// V73Snapshot is a copy of the in-memory trial state. It has no live-actuator
// references and cannot modify the sandbox or the VPN.
type V73Snapshot struct {
	Stopped          bool
	CurrentProfile   ShapingProfile
	PreviousProfile  ShapingProfile
	CanRollback      bool
	ProbeWindowBytes uint32
}
