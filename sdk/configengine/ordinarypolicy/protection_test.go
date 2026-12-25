// SPDX-License-Identifier: Apache-2.0

package ordinarypolicy

import "testing"

func TestProtectionReadback(t *testing.T) {
	live := ProtectionReadback{Live: true, FullTunnel: true, KillSwitch: true, VPNDNSConfigured: true, PQRuntime: true}
	all := ProtectionRequirements{FullTunnel: true, Netguard: true, DNS: true, ContinuousPQ: true}
	if ConfirmProtection(all, live) != nil || ConfirmProtection(ProtectionRequirements{}, ProtectionReadback{}) != nil {
		t.Fatal("valid startup refused")
	}
	for _, tc := range []struct {
		name  string
		alter func(*ProtectionReadback)
	}{
		{"no live evidence", func(s *ProtectionReadback) { s.Live = false }},
		{"no full tunnel", func(s *ProtectionReadback) { s.FullTunnel = false }},
		{"no kill switch", func(s *ProtectionReadback) { s.KillSwitch = false }},
		{"no DNS configuration", func(s *ProtectionReadback) { s.VPNDNSConfigured = false }},
		{"no PQ runtime", func(s *ProtectionReadback) { s.PQRuntime = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := live
			tc.alter(&s)
			if ConfirmProtection(all, s) == nil {
				t.Fatal("protection silently downgraded")
			}
		})
	}
	if ConfirmProtection(ProtectionRequirements{FullTunnel: true}, ProtectionReadback{Live: true, FullTunnel: true, KillSwitch: true}) != nil {
		t.Fatal("optional DNS or PQ made mandatory")
	}
	if ConfirmProtection(ProtectionRequirements{ContinuousPQ: true}, ProtectionReadback{Live: true, PQRuntime: true}) != nil {
		t.Fatal("ordinary PQ scope expanded")
	}
}

func TestProtectionIntent(t *testing.T) {
	all := ProtectionRequirements{FullTunnel: true, Netguard: true, DNS: true, ContinuousPQ: true}
	supported := ProtectionIntent{NetworkProtectionAvailable: true, FullTunnel: true, DNSRequested: true, PQRequested: true, PQAvailable: true}
	for _, tc := range []struct {
		name   string
		change func(*ProtectionIntent)
		want   ProtectionIntentFailure
	}{
		{"supported", func(*ProtectionIntent) {}, ProtectionIntentOK},
		{"platform", func(p *ProtectionIntent) { p.NetworkProtectionAvailable = false }, ProtectionPlatformUnavailable},
		{"full tunnel", func(p *ProtectionIntent) { p.FullTunnel = false }, ProtectionFullTunnelRequired},
		{"DNS", func(p *ProtectionIntent) { p.DNSRequested = false }, ProtectionDNSRequired},
		{"PQ intent", func(p *ProtectionIntent) { p.PQRequested = false }, ProtectionPQRequired},
		{"PQ availability", func(p *ProtectionIntent) { p.PQAvailable = false }, ProtectionPQUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := supported
			tc.change(&p)
			if got := CheckProtectionIntent(all, p); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
	if CheckProtectionIntent(ProtectionRequirements{ContinuousPQ: true}, ProtectionIntent{PQRequested: true, PQAvailable: true}) != ProtectionIntentOK {
		t.Fatal("ordinary PQ acquired a protected routing requirement")
	}
	if CheckProtectionIntent(ProtectionRequirements{}, ProtectionIntent{}) != ProtectionIntentOK {
		t.Fatal("ordinary request rejected")
	}
}
