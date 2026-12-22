// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package ordinarypolicy

import "errors"

// ProtectionRequirements is the user's explicit minimum startup contract.
// This type conveys no credentials, backend syntax or permission to act.
type ProtectionRequirements struct {
	FullTunnel, Netguard, DNS, ContinuousPQ bool
}

func (r ProtectionRequirements) Any() bool {
	return r.FullTunnel || r.Netguard || r.DNS || r.ContinuousPQ
}

// ProtectionIntent describes requested capabilities, not applied protection.
// A platform can decline to own protected networking without granting an
// alternate owner or weakening its admission gates.
type ProtectionIntent struct {
	NetworkProtectionAvailable, FullTunnel, DNSRequested, PQRequested, PQAvailable bool
}

type ProtectionIntentFailure uint8

const (
	ProtectionIntentOK ProtectionIntentFailure = iota
	ProtectionPlatformUnavailable
	ProtectionFullTunnelRequired
	ProtectionDNSRequired
	ProtectionPQRequired
	ProtectionPQUnavailable
)

// CheckProtectionIntent is the preflight half of the same startup contract.
// The host remains responsible for complete profile parsing and validation.
func CheckProtectionIntent(r ProtectionRequirements, p ProtectionIntent) ProtectionIntentFailure {
	if !r.Any() {
		return ProtectionIntentOK
	}
	if (r.FullTunnel || r.Netguard || r.DNS) && !p.NetworkProtectionAvailable {
		return ProtectionPlatformUnavailable
	}
	if (r.FullTunnel || r.Netguard) && !p.FullTunnel {
		return ProtectionFullTunnelRequired
	}
	if r.DNS && (!p.FullTunnel || !p.DNSRequested) {
		return ProtectionDNSRequired
	}
	if r.ContinuousPQ && !p.PQRequested {
		return ProtectionPQRequired
	}
	if p.PQRequested && !p.PQAvailable {
		return ProtectionPQUnavailable
	}
	return ProtectionIntentOK
}

// ProtectionReadback describes current local startup evidence only. A PQ
// runtime may be waiting for its first key; that is not an authenticated
// connection and does not permit traffic through its existing closed gate.
type ProtectionReadback struct {
	Live, FullTunnel, KillSwitch, VPNDNSConfigured, PQRuntime bool
}

// ConfirmProtection refuses a successful startup response when an explicitly
// requested protection is not evidenced. The existing owner must compensate
// on failure. This does not independently attest native packet filtering.
func ConfirmProtection(r ProtectionRequirements, s ProtectionReadback) error {
	if !r.Any() {
		return nil
	}
	if !s.Live {
		return errors.New("requested protection: current backend startup evidence unavailable")
	}
	if (r.FullTunnel || r.Netguard || r.DNS) && (!s.FullTunnel || !s.KillSwitch) {
		return errors.New("requested full-tunnel protection not confirmed")
	}
	if r.DNS && !s.VPNDNSConfigured {
		return errors.New("requested VPN DNS configuration not confirmed")
	}
	if r.ContinuousPQ && !s.PQRuntime {
		return errors.New("requested continuous PQ runtime not confirmed")
	}
	return nil
}
