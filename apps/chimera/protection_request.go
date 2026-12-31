// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"runtime"

	profilecompat "chimera.dev/chimeraapp/offline/profileimport"
	"chimera.dev/configengine/ordinarypolicy"
)

// Post-quantum key renewal is built into every session that carries a
// preshared key; the profile decides whether it is on.
var continuousPQAvailable = func() bool { return true }

var errContinuousPQUnavailable = errors.New("post-quantum protection requested but this profile has no preshared key to renew")

func requestedProtection(req connectionRequest) ordinarypolicy.ProtectionRequirements {
	return ordinarypolicy.ProtectionRequirements{
		FullTunnel: req.RequireFullTunnel, Netguard: req.RequireNetguard,
		DNS: req.RequireDNSProtection, ContinuousPQ: req.RequireContinuousPQ,
	}
}

// The host translates adapter profile syntax and local platform availability
// into Core intent policy. User-facing instructions stay in the application.
func unmetProtectionRequest(req connectionRequest) string {
	requirements := requestedProtection(req)
	if !requirements.Any() {
		return ""
	}
	cfg, err := profilecompat.ParseConfig(req.Config)
	if err != nil {
		return "invalid profile: " + err.Error()
	}
	intent := ordinarypolicy.ProtectionIntent{
		NetworkProtectionAvailable: runtime.GOOS == "linux" || runtime.GOOS == "darwin" || runtime.GOOS == "android",
		FullTunnel:                 cfg.RequestsFullTunnel() && cfg.Interface.Carrier.Role != "server",
		DNSRequested:               len(cfg.Interface.DNS) != 0,
		PQRequested:                cfg.Interface.ChimeraPQ,
		PQAvailable:                continuousPQAvailable(),
	}
	switch ordinarypolicy.CheckProtectionIntent(requirements, intent) {
	case ordinarypolicy.ProtectionIntentOK:
		return ""
	case ordinarypolicy.ProtectionPlatformUnavailable:
		return "this platform does not provide the requested network protection"
	case ordinarypolicy.ProtectionFullTunnelRequired:
		return "full tunnel / kill switch requested but the profile does not route AllowedIPs = 0.0.0.0/0 as a client"
	case ordinarypolicy.ProtectionDNSRequired:
		return "DNS protection requested but the profile is not full tunnel with DNS servers"
	case ordinarypolicy.ProtectionPQRequired:
		return "continuous PQ requested but the profile does not set ChimeraPQ = true"
	case ordinarypolicy.ProtectionPQUnavailable:
		return errContinuousPQUnavailable.Error()
	default:
		return "requested protection unavailable"
	}
}

// Only the application host translates adapter evidence into neutral policy.
func (a *appServer) confirmRequestedProtection(req connectionRequest, s applicationStatus) error {
	return ordinarypolicy.ConfirmProtection(requestedProtection(req), ordinarypolicy.ProtectionReadback{
		Live:       s.Active && s.RuntimeEvidenceAvailable && s.Carrier.Running && !s.Carrier.StoppedUnexpectedly && s.Readiness.Lifecycle == "available",
		FullTunnel: s.FullTunnel, KillSwitch: s.KillSwitch, VPNDNSConfigured: s.VPNDNSConfigured,
		PQRuntime: s.ContinuousPQ == "active" || s.ContinuousPQ == "starting",
	})
}
