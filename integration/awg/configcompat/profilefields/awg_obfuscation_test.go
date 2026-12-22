// SPDX-License-Identifier: Apache-2.0

package profilefields

import (
	"strings"
	"testing"

	"chimera.dev/configengine/ordinarypolicy"
	core "chimera.dev/configengine/profile"
)

// disguisedProfile is a full-tunnel profile like the ones setup writes, with
// AmneziaWG obfuscation in [Interface].
func disguisedProfile(t *testing.T, extra string) string {
	t.Helper()
	a, err := core.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	b, err := core.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return "[Interface]\nPrivateKey = " + a.PrivateKey + "\nAddress = 10.203.71.2/24\nMTU = 1420\nDNS = 10.203.71.1\n" +
		"Jc = 4\nJmin = 50\nJmax = 600\nS1 = 77\nS2 = 30\nS3 = 41\nS4 = 24\n" +
		"H1 = 100000-199999\nH2 = 300000-399999\nH3 = 500000-599999\nH4 = 700000-4294967295\n" +
		"HeaderProtectionKey = " + strings.Repeat("5a", 32) + "\n" + extra +
		"\n[Peer]\nPublicKey = " + b.PublicKey + "\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n"
}

func TestObfuscationIsAdmittedInOrdinaryProfiles(t *testing.T) {
	text := disguisedProfile(t, "")
	cfg, err := ParseFields(text, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Interface.AWG["h4"]; got != "700000-4294967295" {
		t.Fatalf("H4 not kept: %q", got)
	}
	if cfg.Interface.AWG["header_protection_key"] == "" || cfg.Interface.AWG["s4"] != "24" {
		t.Fatal("header protection or S4 not kept")
	}
	if !HasObfuscation(cfg.Interface.AWG) {
		t.Fatal("obfuscation not reported")
	}
	model := cfg.Model()
	if model.BackendExtensions {
		t.Fatal("obfuscation counted as a backend extension")
	}
	if err := ordinarypolicy.ValidateFullTunnel(model.OrdinaryPolicy(), true); err != nil {
		t.Fatalf("full tunnel refused a disguised profile: %v", err)
	}
}

func TestOtherAmneziaSettingsStayExtensions(t *testing.T) {
	for _, extra := range []string{"DisableCookies = true\n", "RekeyAfterTime = 60\n", "I1 = <b 0x0102><r 16>\n"} {
		cfg, err := ParseFields(disguisedProfile(t, extra), false)
		if err != nil {
			t.Fatalf("%q: %v", extra, err)
		}
		if !cfg.Model().BackendExtensions {
			t.Fatalf("%q not treated as a backend extension", extra)
		}
	}
}

func TestObfuscationValuesAreChecked(t *testing.T) {
	for name, tc := range map[string]struct{ old, new, want string }{
		"too many junk packets":  {"Jc = 4", "Jc = 129", "Jc"},
		"oversized junk":         {"Jmax = 600", "Jmax = 1281", "junk"},
		"junk min above max":     {"Jmin = 50", "Jmin = 700", "Jmin"},
		"overlapping headers":    {"H2 = 300000-399999", "H2 = 150000-399999", "overlap"},
		"backwards range":        {"H1 = 100000-199999", "H1 = 199999-100000", "backwards"},
		"header not a number":    {"H3 = 500000-599999", "H3 = abc", "LOW-HIGH"},
		"header beyond 32 bits":  {"H4 = 700000-4294967295", "H4 = 700000-4294967296", "LOW-HIGH"},
		"default header overlap": {"H1 = 100000-199999", "H1 = 2", "overlap"},
		"protection without S4":  {"S4 = 24\n", "", "S4 of at least 12"},
		"protection, short S2":   {"S2 = 30", "S2 = 11", "S2 of at least 12"},
		"short protection key":   {"HeaderProtectionKey = " + strings.Repeat("5a", 32), "HeaderProtectionKey = 5a5a", "32 bytes"},
	} {
		text := strings.Replace(disguisedProfile(t, ""), tc.old, tc.new, 1)
		if name == "default header overlap" {
			text = strings.Replace(text, "H2 = 300000-399999\n", "", 1)
		}
		_, err := ParseFields(text, false)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error about %s", name, err, tc.want)
		}
	}
}

func TestObfChainFormat(t *testing.T) {
	for _, good := range []string{"<b 0x0102>", "<b 0xc700000001><r 16><t>", " <rc 8> <rd 4> "} {
		if err := validateObfChain(good); err != nil {
			t.Errorf("%q refused: %v", good, err)
		}
	}
	for _, bad := range []string{"", "0102", "<b 0x01", "<zz 1>", "<>", "<b 1 2>", "x<r 4>"} {
		if err := validateObfChain(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
