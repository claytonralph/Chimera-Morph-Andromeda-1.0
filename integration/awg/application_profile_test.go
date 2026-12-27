// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"fmt"
	"strings"
	"testing"
)

func TestApplicationProfileAcceptsDNS(t *testing.T) {
	base := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.203.71.2/24\n%s\n[Peer]\nPublicKey = " + testKey(65) + "\nAllowedIPs = 0.0.0.0/0\n"
	requested := strings.Replace(base, "%s", "DNS = 192.0.2.53", 1)
	cfg, err := ValidateApplicationProfile(requested)
	if err != nil {
		t.Fatal("DNS profile must be admitted; the full-tunnel owner applies it", err)
	}
	if len(cfg.Interface.DNS) != 1 || !ProfileRequestsFullTunnel(cfg) {
		t.Fatal("DNS or full-tunnel intent lost")
	}
}

func TestApplicationAndWorkerShareNativeAddressAdmission(t *testing.T) {
	profile := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.203.71.2/24, 10.203.71.2/32\n[Peer]\nPublicKey = " + testKey(65) + "\nAllowedIPs = 10.203.71.1/32\n"
	if _, err := ValidateApplicationProfile(profile); err == nil || !strings.Contains(err.Error(), "duplicate native interface address") {
		t.Fatal("application accepted duplicate address", err)
	}
	if _, err := NetworkPlanForProfile(profile, "chimera0"); err == nil || !strings.Contains(err.Error(), "duplicate native interface address") {
		t.Fatal("worker accepted duplicate address", err)
	}
	m := NewManager(nil)
	if err := m.Connect(profile, "chimera0"); err == nil || !strings.Contains(err.Error(), "duplicate native interface address") {
		t.Fatal("runtime accepted duplicate address", err)
	}
	if m.Status().Active {
		t.Fatal("invalid profile reported active")
	}
}

func TestOrdinaryApplicationLocalObservationDefaults(t *testing.T) {
	base := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.203.71.2/24\n%s\n[Peer]\nPublicKey = " + testKey(65) + "\nAllowedIPs = 10.203.71.1/32\n"
	for _, tc := range []struct {
		name, options                        string
		observer, survival, memory, mobility bool
	}{
		{"legacy", "", true, true, true, true},
		{"explicit-off", "ChimeraObserver = false\nChimeraMobility = false", false, false, false, false},
		{"partial-opt-out", "ChimeraMemory = false", true, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := strings.Replace(base, "%s", tc.options, 1)
			raw, err := ParseConfig(text)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := ValidateApplicationProfile(text)
			if err != nil {
				t.Fatal(err)
			}
			i := cfg.Interface
			if i.ChimeraObserver != tc.observer || i.ChimeraSurvival != tc.survival || i.ChimeraMemory != tc.memory || i.ChimeraMobility != tc.mobility {
				t.Fatal("wrong local observation defaults")
			}
			engines := i.ChimeraMorph && i.ChimeraGenome && i.ChimeraTiming && i.ChimeraTransportControl && i.ChimeraSafety && i.ChimeraEvolution
			if cfg.UAPI != raw.UAPI || engines != (tc.options == "") || (tc.options != "" && (i.ChimeraMorph || i.ChimeraGenome)) {
				t.Fatal("engine defaults wrong: a plain profile is fully on, an explicit one keeps its choice")
			}
		})
	}
	invalid := strings.Replace(base, "%s", "ChimeraSurvival = true", 1)
	if _, err := ValidateApplicationProfile(invalid); err == nil {
		t.Fatal("invalid explicit configuration silently repaired")
	}
}

func TestApplicationRejectsUnsupportedNetworkIntent(t *testing.T) {
	base := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.203.71.2/24\n%s\n[Peer]\nPublicKey = " + testKey(65) + "\nAllowedIPs = %s\n"
	for _, tc := range []struct{ name, options, routes, want string }{
		{"ipv6-default", "", "::/0", "routing all IPv6 through"},
		{"ipv6-low-half", "", "::/1", "routing all IPv6 through"},
		{"ipv6-high-half", "", "8000::/1", "routing all IPv6 through"},
		{"mixed-default", "", "0.0.0.0/0, ::/0", "routing all IPv6 through"},
		{"split-dns", "DNS = 192.0.2.53", "10.203.71.1/32", "VPN DNS requires"},
		{"ipv6-dns", "DNS = 2001:db8::53", "0.0.0.0/0", "valid IPv4 resolver"},
		{"mixed-dns", "DNS = 192.0.2.53, 2001:db8::53", "0.0.0.0/0", "valid IPv4 resolver"},
		{"unspecified-dns", "DNS = 0.0.0.0", "0.0.0.0/0", "valid IPv4 resolver"},
		{"multicast-dns", "DNS = 224.0.0.1", "0.0.0.0/0", "valid IPv4 resolver"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := fmt.Sprintf(base, tc.options, tc.routes)
			if _, err := ValidateApplicationProfile(profile); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validation: %v", err)
			}
			m := NewManager(nil)
			if err := m.Connect(profile, "chimera0"); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("manager: %v", err)
			}
			if m.Status().Active {
				t.Fatal("unsupported profile reported active")
			}
		})
	}
	for _, route := range []string{"0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "::/0", "::/1", "8000::/1"} {
		t.Run("restricted-"+route, func(t *testing.T) {
			if _, err := NetworkPlanForProfile(fmt.Sprintf(base, "", route), "chimera0"); err == nil || !strings.Contains(err.Error(), "protected network owner") {
				t.Fatalf("restricted plan: %v", err)
			}
		})
	}
	// Ordinary dual-stack split selectors remain admissible.
	profile := fmt.Sprintf(base, "", "10.203.71.1/32, 2001:db8::/64")
	if _, err := ValidateApplicationProfile(profile); err != nil {
		t.Fatal(err)
	}
	if _, err := NetworkPlanForProfile(profile, "chimera0"); err != nil {
		t.Fatal(err)
	}
}

func TestOrdinaryProfileTextAndLists(t *testing.T) {
	second, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	base := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.203.71.2/24\n[Peer]\nPublicKey = " + testKey(65) + "\nAllowedIPs = 10.203.71.1/32\n"
	for _, tc := range []struct {
		name, profile string
		valid         bool
	}{
		{"windows-utf8-bom", "\ufeff" + strings.ReplaceAll(base, "\n", "\r\n"), true},
		{"invalid-utf8-comment", "# \xff\n" + base, false},
		{"nul-comment", "# \x00\n" + base, false},
		{"empty-address-entry", strings.Replace(base, "10.203.71.2/24", "10.203.71.2/24, ,", 1), false},
		{"empty-peer-entry", strings.Replace(base, "10.203.71.1/32", "10.203.71.1/32,", 1), false},
		{"empty-dns-list", strings.Replace(base, "[Peer]", "DNS = , ,\n[Peer]", 1), false},
		{"empty-repeated-address", strings.Replace(base, "[Peer]", "Address = ,\n[Peer]", 1), false},
		{"duplicate-peer-prefix", base + "[Peer]\nPublicKey = " + second.PublicKey + "\nAllowedIPs = 10.203.71.1/32\n", false},
		{"valid-dual-peer", base + "[Peer]\nPublicKey = " + second.PublicKey + "\nAllowedIPs = 10.203.71.3/32\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateApplicationProfile(tc.profile)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v, error=%v", tc.valid, err)
			}
		})
	}
}

func TestOrdinaryImportDefaultsAgreeWithManager(t *testing.T) {
	profile := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.203.71.2/24\n[Peer]\nPublicKey = " + testKey(65) + "\nAllowedIPs = 10.203.71.1/32\n"
	ordinary, err := ValidateOrdinaryApplicationProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	m := NewManagerWithoutObservationDefaults(nil)
	cfg, err := m.validateProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []Config{ordinary, cfg} {
		// Everything is on by default in every entry point.
		if !v.Interface.ChimeraObserver || !v.Interface.ChimeraSurvival || !v.Interface.ChimeraMemory || !v.Interface.ChimeraMobility || !v.Interface.ChimeraMorph || v.UAPI != ordinary.UAPI {
			t.Fatal("ordinary profile defaults disagree")
		}
	}
	standard, err := NewManager(nil).validateProfile(profile)
	if err != nil || !standard.Interface.ChimeraObserver {
		t.Fatal("existing manager defaults changed", err)
	}
	explicit := strings.Replace(profile, "[Interface]", "[Interface]\nChimeraObserver = true", 1)
	cfg, err = m.validateProfile(explicit)
	if err != nil || !cfg.Interface.ChimeraObserver {
		t.Fatal("explicit profile setting was erased", err)
	}
}
