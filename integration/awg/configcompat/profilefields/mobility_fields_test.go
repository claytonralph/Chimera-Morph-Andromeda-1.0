// SPDX-License-Identifier: Apache-2.0

package profilefields

import (
	"encoding/base64"
	"strings"
	"testing"
)

func mobilityProfile(iface, peer string) string {
	return "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.8.0.2/24\nChimeraMobility = true\n" + iface +
		"\n[Peer]\nPublicKey = " + testPublic(2) + "\nEndpoint = 198.51.100.1:443\nAllowedIPs = 10.8.0.1/32\n" + peer + "\n"
}

func TestMobilityProfileFields(t *testing.T) {
	out, err := ParseFields(mobilityProfile("ChimeraMobilityMode = porthop\nChimeraHopInterval = 60", "EndpointPool = 198.51.100.1:8443, 198.51.100.1:8443, 198.51.100.1:51820"), false)
	if err != nil {
		t.Fatal(err)
	}
	if out.Interface.MobilityMode != "porthop" || out.Interface.MobilityIntervalSeconds != 60 || len(out.Peers[0].EndpointPool) != 2 {
		t.Fatalf("parsed %+v %+v", out.Interface.InterfaceConfig, out.Peers[0])
	}
	if m := out.Model(); len(m.Peers[0].EndpointPool) != 2 || m.Interface.MobilityMode != "porthop" {
		t.Fatal("model lost mobility")
	}
	if strings.Contains(out.Model().Peers[0].Endpoint, "8443") {
		t.Fatal("home endpoint changed")
	}
	for name, p := range map[string]string{
		"pool without mode":     mobilityProfile("", "EndpointPool = 198.51.100.1:8443"),
		"mode without pool":     mobilityProfile("ChimeraMobilityMode = failover", ""),
		"hostname in pool":      mobilityProfile("ChimeraMobilityMode = failover", "EndpointPool = vpn.example:443"),
		"private pool entry ok": "",
		"port zero":             mobilityProfile("ChimeraMobilityMode = failover", "EndpointPool = 198.51.100.2:0"),
		"hop without interval":  mobilityProfile("ChimeraMobilityMode = porthop", "EndpointPool = 198.51.100.1:8443"),
		"interval too long":     mobilityProfile("ChimeraMobilityMode = porthop\nChimeraHopInterval = 9000", "EndpointPool = 198.51.100.1:8443"),
		"unknown mode":          mobilityProfile("ChimeraMobilityMode = warp", "EndpointPool = 198.51.100.1:8443"),
	} {
		if p == "" {
			continue
		}
		if _, err := ParseFields(p, false); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	noMobility := strings.Replace(mobilityProfile("ChimeraMobilityMode = failover", "EndpointPool = 203.0.113.5:443"), "ChimeraMobility = true\n", "ChimeraMobility = false\n", 1)
	if _, err := ParseFields(noMobility, false); err == nil {
		t.Fatal("mode accepted without ChimeraMobility")
	}
}

func testKey(b byte) string {
	k := make([]byte, 32)
	for i := range k {
		k[i] = b + byte(i)
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return base64.StdEncoding.EncodeToString(k)
}

func testPublic(b byte) string { return testKey(b + 100) }

func TestMorphShapingControlFields(t *testing.T) {
	base := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.8.0.2/24\nChimeraMorph = true\nChimeraTiming = true\nChimeraGenome = true\nChimeraEvolution = true\n%s\n[Peer]\nPublicKey = " + testPublic(2) + "\nAllowedIPs = 10.8.0.1/32\n"
	out, err := ParseFields(strings.Replace(base, "%s", "ChimeraPathIntelligence = true\nChimeraBulkHeadroom = true\nChimeraLivingPolicy = true\nChimeraShapingProfile = diversity\nChimeraOuterMTU = 1400\nChimeraTimingMinSleepUS = 50\nChimeraTimingSpinUS = 20\nChimeraEvolutionSeconds = 900", 1), false)
	if err != nil {
		t.Fatal(err)
	}
	i := out.Interface
	if !i.ChimeraPathIntelligence || !i.ChimeraBulkHeadroom || !i.ChimeraLivingPolicy || i.ChimeraShapingProfile != 3 || i.ChimeraOuterMTU != 1400 || i.TimingMinSleepUS != 50 || i.TimingPrecisionSpinUS != 20 || i.ChimeraEvolutionSeconds != 900 {
		t.Fatalf("parsed %+v", i.InterfaceConfig)
	}
	for _, bad := range []string{"ChimeraShapingProfile = turbo", "ChimeraOuterMTU = 100", "ChimeraTimingSpinUS = 9999", "ChimeraEvolutionSeconds = 5", "ChimeraPathIntelligence = maybe"} {
		if _, err := ParseFields(strings.Replace(base, "%s", bad, 1), false); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	all := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.8.0.2/24\nChimeraAllRuntime = true\nChimeraMaxPadding = 64\nChimeraHourlyBudget = 1048576\n[Peer]\nPublicKey = " + testPublic(2) + "\nAllowedIPs = 10.8.0.1/32\n"
	out, err = ParseFields(all, false)
	if err != nil {
		t.Fatal(err)
	}
	if i := out.Interface; !i.ChimeraPathIntelligence || !i.ChimeraLivingPolicy || i.ChimeraShapingProfile != 1 {
		t.Fatalf("ChimeraAllRuntime left shaping controls off: %+v", i.InterfaceConfig)
	}
}

func TestTimingWithoutValuesGetsDefaults(t *testing.T) {
	p := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.8.0.2/24\nChimeraMorph = true\nChimeraTiming = true\n%s[Peer]\nPublicKey = " + testPublic(2) + "\nAllowedIPs = 10.8.0.1/32\n"
	out, err := ParseFields(strings.Replace(p, "%s", "", 1), false)
	if err != nil || out.Interface.TimingJitterUS != 100 || out.Interface.TimingGapUS != 250 {
		t.Fatalf("defaults not applied: %v %+v", err, out.Interface.InterfaceConfig)
	}
	out, err = ParseFields(strings.Replace(p, "%s", "ChimeraTimingJitterUS = 0\n", 1), false)
	if err != nil || out.Interface.TimingJitterUS != 0 || out.Interface.TimingGapUS != 0 {
		t.Fatal("explicit value overridden")
	}
}

func TestEverythingOnByDefault(t *testing.T) {
	plain := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.8.0.2/24\n%s[Peer]\nPublicKey = " + testPublic(2) + "\nAllowedIPs = 10.8.0.1/32\n"
	out, err := ParseFields(strings.Replace(plain, "%s", "", 1), false)
	if err != nil {
		t.Fatal(err)
	}
	i := out.Interface
	if !(i.ChimeraMorph && i.ChimeraGenome && i.ChimeraEvolution && i.ChimeraTiming && i.ChimeraSafety && i.ChimeraObserver &&
		i.ChimeraSurvival && i.ChimeraMemory && i.ChimeraMobility && i.ChimeraTransportControl && i.ChimeraPathIntelligence && i.ChimeraLivingPolicy) ||
		i.ChimeraMaxPadding != DefaultMaxPadding || i.ChimeraHourlyBudget != DefaultHourlyBudget || i.TimingJitterUS == 0 || i.ChimeraShapingProfile != 1 {
		t.Fatalf("plain profile not fully on: %+v", i.InterfaceConfig)
	}
	out, err = ParseFields(strings.Replace(plain, "%s", "ChimeraAllRuntime = false\n", 1), false)
	if err != nil || out.Interface.ChimeraMorph || out.Interface.ChimeraObserver {
		t.Fatal("explicit opt-out ignored")
	}
	out, err = ParseFields(strings.Replace(plain, "%s", "ChimeraObserver = true\n", 1), false)
	if err != nil || out.Interface.ChimeraMorph || !out.Interface.ChimeraObserver {
		t.Fatal("explicit engine choice not respected")
	}
	out, err = ParseFields(strings.Replace(plain, "%s", "ChimeraMaxPadding = 32\n", 1), false)
	if err != nil || !out.Interface.ChimeraMorph || out.Interface.ChimeraMaxPadding != 32 {
		t.Fatal("explicit padding cap not respected under defaults")
	}
}

func TestSpareEndpointsTurnOnFailoverByDefault(t *testing.T) {
	pooled := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.8.0.2/24\n%s[Peer]\nPublicKey = " + testPublic(2) + "\nEndpoint = 192.0.2.1:51820\nEndpointPool = 192.0.2.2:51820\nAllowedIPs = 10.8.0.1/32\n"
	out, err := ParseFields(strings.Replace(pooled, "%s", "", 1), false)
	if err != nil || out.Interface.MobilityMode != "failover" || !out.Interface.MobilityActive() {
		t.Fatalf("pooled profile not on failover: %q %v", out.Interface.MobilityMode, err)
	}
	if err := out.Interface.InterfaceConfig.ValidateFeatureDependencies(); err != nil {
		t.Fatal("default failover profile invalid:", err)
	}
	if _, err = ParseFields(strings.Replace(pooled, "%s", "ChimeraMobilityMode = off\n", 1), false); err == nil {
		t.Fatal("explicit mobility off with a pool must stay an error")
	}
	plain := strings.Replace(strings.Replace(pooled, "EndpointPool = 192.0.2.2:51820\n", "", 1), "%s", "", 1)
	if out, err = ParseFields(plain, false); err != nil || out.Interface.MobilityActive() {
		t.Fatal("single endpoint must leave mobility on standby")
	}
}
