// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution relocated from the legacy profile adapter.
package profile

import (
	"fmt"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
)

// ValidateNativeApplication validates a parsed model's native route and DNS intent.
// It does not grant activation or authorise a protected network owner.
func (cfg Config) ValidateNativeApplication() error {
	for _, peer := range cfg.Peers {
		for _, prefix := range peer.AllowedIPs {
			if prefix.Addr().Is6() && DefaultLikePrefix(prefix) {
				return fmt.Errorf("IPv6 full-tunnel routing is unavailable")
			}
		}
	}
	if len(cfg.Interface.DNS) != 0 {
		if !cfg.RequestsFullTunnel() || cfg.Interface.Carrier.Role == "server" {
			return fmt.Errorf("VPN DNS requires a supported full-tunnel client owner")
		}
		for _, server := range cfg.Interface.DNS {
			if !server.Is4() || server.IsUnspecified() || server.IsMulticast() {
				return fmt.Errorf("VPN DNS requires a valid IPv4 resolver")
			}
		}
	}
	if err := contracts.ValidateNetworkPlan(cfg.NetworkPlan("chimera0")); err != nil {
		return fmt.Errorf("native network plan: %w", err)
	}
	return nil
}

// RestrictedNetworkPlan preserves the ordinary worker's admission boundaries.
func (cfg Config) RestrictedNetworkPlan(iface string) (contracts.NetworkPlan, error) {
	if !ValidInterfaceName(iface) || len(cfg.Interface.DNS) != 0 || cfg.Interface.FwMark != 0 {
		return contracts.NetworkPlan{}, fmt.Errorf("unsupported restricted-worker network profile")
	}
	for _, peer := range cfg.Peers {
		for _, prefix := range peer.AllowedIPs {
			if DefaultLikePrefix(prefix) {
				return contracts.NetworkPlan{}, fmt.Errorf("default-like routes require a protected network owner")
			}
		}
	}
	plan := cfg.NetworkPlan(iface)
	if err := contracts.ValidateNetworkPlan(plan); err != nil {
		return contracts.NetworkPlan{}, err
	}
	return plan, nil
}

func ValidInterfaceName(s string) bool {
	if len(s) == 0 || len(s) > 15 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}
